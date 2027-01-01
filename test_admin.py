import os
from concurrent.futures import ThreadPoolExecutor

import main

SITE = "https://site.netlify.app"
PW, PW2 = "first-password-1", "second-password-2"


def setup(c, name="owner", key=None, pw=PW):
    return c.post("/api/admin/setup", json={"username": name, "password": pw,
                                             "setup_key": key or os.environ["ADMIN_SETUP_KEY"]})


def login(c, name="owner", pw=PW):
    r = c.post("/api/admin/login", json={"username": name, "password": pw})
    if r.status_code == 200:
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return r


def recover(c, key=None, name="owner", pw=PW2):
    return c.post("/api/admin/recovery", json={"username": name, "new_password": pw,
                                               "recovery_key": key or os.environ["ADMIN_RECOVERY_KEY"]})


def admins():
    with main.Session(main.engine) as s:
        return {a.username: a.password for a in s.query(main.Admin)}


def test_setup_only_with_key_and_only_once(new_client):
    c = new_client()
    assert setup(c, key="wrong" * 10).status_code == 401
    assert admins() == {}
    assert setup(c).status_code == 201
    assert setup(c, name="intruder").status_code == 403
    assert list(admins()) == ["owner"]
    assert PW not in admins()["owner"] and "$" in admins()["owner"]


def test_parallel_setup_creates_one_admin(new_client):
    with ThreadPoolExecutor(4) as pool:
        codes = list(pool.map(lambda i: setup(new_client(), name=f"user{i}").status_code, range(4)))
    assert sorted(codes) == [201, 403, 403, 403] and len(admins()) == 1


def test_short_or_unset_secrets_disable_endpoints(new_client, monkeypatch):
    for value in ("", "short"):
        monkeypatch.setenv("ADMIN_SETUP_KEY", value)
        monkeypatch.setenv("ADMIN_RECOVERY_KEY", value)
        assert setup(new_client(), key="x").status_code == 503
        assert recover(new_client(), key="x").status_code == 503


def test_create_more_admins(new_client):
    c = new_client(); setup(c)
    body = {"username": "second", "password": PW}
    assert c.post("/api/admin/users", json=body).status_code == 401
    login(c)
    assert c.post("/api/admin/users", json=body).status_code == 201
    assert c.post("/api/admin/users", json={**body, "username": "SECOND"}).status_code == 409
    assert c.post("/api/admin/users", json={"username": "a b", "password": "short"}).status_code == 422
    assert set(admins()) == {"owner", "second"}


def test_csrf_and_origin(new_client):
    c = new_client(); setup(c); login(c)
    body = {"username": "second", "password": PW}
    token = c.headers.pop("X-CSRF-Token")
    assert c.post("/api/admin/users", json=body).status_code == 403
    assert c.post("/api/admin/users", json=body, headers={"X-CSRF-Token": "bad"}).status_code == 403
    assert c.post("/api/admin/logout").status_code == 403
    assert c.post("/api/admin/users", json=body,
                  headers={"X-CSRF-Token": token, "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/admin/users", json=body, headers={"X-CSRF-Token": token, "Origin": SITE}).status_code == 201
    assert c.get("/api/admin/data").json()["csrf_token"] == token
    assert c.post("/api/admin/login", json=body, headers={"Origin": "https://evil.example"}).status_code == 403


def test_cookies_cors_logout(new_client):
    c = new_client(); setup(c)
    cookie = login(c).headers["set-cookie"].lower()
    assert all(x in cookie for x in ("httponly", "secure", "samesite=none", "path=/"))
    ok = c.options("/api/admin/users", headers={"Origin": SITE, "Access-Control-Request-Method": "POST",
                                                 "Access-Control-Request-Headers": "content-type,x-csrf-token"})
    assert ok.status_code == 200 and ok.headers["access-control-allow-origin"] == SITE
    bad = c.options("/api/admin/users", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in bad.headers
    token = c.cookies["ec_session"]
    out = c.post("/api/admin/logout").headers["set-cookie"].lower()
    assert all(x in out for x in ("httponly", "secure", "samesite=none", "max-age=0"))
    c.cookies.set("ec_session", token)  # a replayed cookie must not work
    assert c.get("/api/admin/data").status_code == 401


def test_password_change_revokes_only_that_admins_sessions(new_client):
    a, b, other = new_client(), new_client(), new_client()
    setup(a); login(a); login(b)
    a.post("/api/admin/users", json={"username": "second", "password": PW}); login(other, "second")
    body = {"current_password": "wrong-password", "new_password": PW2}
    assert a.post("/api/admin/password", json=body).status_code == 400
    assert a.post("/api/admin/password", json={**body, "current_password": PW}).status_code == 200
    assert a.get("/api/admin/data").status_code == 401
    assert b.get("/api/admin/data").status_code == 401
    assert other.get("/api/admin/data").status_code == 200
    assert login(new_client()).status_code == 401
    assert login(new_client(), pw=PW2).status_code == 200
    assert PW2 not in admins()["owner"]


def test_recovery(new_client):
    c = new_client(); setup(c); login(c)
    assert recover(new_client(), key="wrong" * 10).status_code == 401
    assert recover(new_client(), key=os.environ["ADMIN_SETUP_KEY"]).status_code == 401
    assert recover(new_client(), name="nobody").status_code == 400
    assert c.get("/api/admin/data").status_code == 200
    assert recover(new_client()).status_code == 200
    assert c.get("/api/admin/data").status_code == 401
    assert login(new_client(), pw=PW2).status_code == 200
    assert list(admins()) == ["owner"] and PW2 not in admins()["owner"]


def test_secrets_never_echoed(new_client, caplog):
    c = new_client()
    replies = [setup(c, pw="tiny-pw"), recover(c, pw="tiny-pw"), setup(c), recover(c, key="wrong" * 10)]
    text = caplog.text + "".join(r.text for r in replies)
    for secret in (os.environ["ADMIN_SETUP_KEY"], os.environ["ADMIN_RECOVERY_KEY"], "tiny-pw", PW):
        assert secret not in text


def test_rate_limit(new_client):
    c = new_client()
    codes = [recover(c, key="wrong" * 10).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
