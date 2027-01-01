import os

import main
from test_admin import setup, login

FORM = {"full_name": "Asha Rao", "email": "asha@example.com", "phone": "+91 99999 00000",
        "service": "Web Development", "description": "A booking site."}


def leads():
    with main.Session(main.engine) as s:
        return [(l.full_name, l.email_status) for l in s.query(main.Lead)]


def test_contact_saves_and_sends_once(new_client, email):
    c = new_client()
    r = c.post("/api/contact", json=FORM)
    assert r.status_code == 200 and r.json()["ok"]
    c.post("/api/contact", json=FORM)  # double submit
    assert leads() == [("Asha Rao", "owner: sent")] and len(email.calls) == 1
    call = email.calls[0]; sent = call["json"]
    assert call["url"] == "https://api.resend.com/emails" and call["timeout"] == 10
    assert sent["to"] == ["expertsscoder@gmail.com"] and sent["reply_to"] == FORM["email"]
    assert sent["from"] == os.environ["EMAIL_FROM"]
    assert sent["subject"] == "New Project Enquiry \u2013 Experts Coder"
    assert all(v in sent["text"] for v in FORM.values()) and "Submitted:" in sent["text"]
    assert call["headers"]["Idempotency-Key"].startswith("lead-1-")
    main.notify_new_lead(1)
    assert len(email.calls) == 1


def test_failures_keep_the_enquiry_and_hide_secrets(new_client, email, monkeypatch, caplog):
    c = new_client()
    for i, status in enumerate((403, "timeout", "no key")):
        email.status = status
        if status == "no key":
            monkeypatch.delenv("RESEND_API_KEY")
        assert c.post("/api/contact", json={**FORM, "description": f"case {i}"}).status_code == 200
    statuses = [s for _, s in leads()]
    assert len(statuses) == 3 and all(s.startswith("owner: failed") for s in statuses)
    assert "SECRET_VALUE" not in caplog.text and "owner@x.com" not in caplog.text


def test_invalid_and_spam_submissions(new_client, email):
    c = new_client()
    assert c.post("/api/contact", json={**FORM, "email": "nope"}).status_code == 422
    assert c.post("/api/contact", json={**FORM, "website": "spam"}).status_code == 200
    assert leads() == [] and email.calls == []


def test_test_email_endpoint(new_client, email):
    c = new_client()
    assert c.post("/api/admin/test-email").status_code == 401
    setup(c); login(c)
    ok = c.post("/api/admin/test-email")
    assert ok.status_code == 200 and len(email.calls) == 1
    email.status = 403
    bad = c.post("/api/admin/test-email")
    assert bad.status_code == 502 and "SECRET_VALUE" not in ok.text + bad.text


def test_existing_admin_enquiry_features(new_client):
    c = new_client(); c.post("/api/contact", json=FORM); setup(c); login(c)
    assert c.post("/api/visit", json={"visitor": "v1", "path": "/"}).status_code == 200
    data = c.get("/api/admin/data").json()
    assert data["total"] == 1 and data["views"] == 1
    assert c.patch("/api/admin/leads/1", json={"status": "Contacted", "remark": "Called"}).status_code == 200
    assert c.get("/api/admin/leads/1/activity").json()[0]["to_status"] == "Contacted"
    assert "asha@example.com" in c.get("/api/admin/export").text
