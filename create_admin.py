from getpass import getpass
from main import engine, Session, Admin, Login, hash_pw, func

user = input("Admin username: ").strip()
pw = getpass("Password (10+ characters, typing is hidden): ")
if not user or len(pw) < 10: raise SystemExit("Username required and password must be 10+ characters.")
with Session(engine) as s:
    existing = s.query(Admin).filter(func.lower(Admin.username) == user.lower()).first()
    if existing:  # reset only this account and its sessions; other admins are kept
        existing.password = hash_pw(pw)
        s.query(Login).filter_by(admin_id=existing.id).delete()
    else:
        s.add(Admin(username=user, password=hash_pw(pw)))
    s.commit()
print("Admin saved. Sign in at /admin")
