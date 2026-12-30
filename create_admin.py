from getpass import getpass
from main import engine, Session, Admin, Login, hash_pw

user = input("Admin username: ").strip()
pw = getpass("Password (10+ characters, typing is hidden): ")
if not user or len(pw) < 10: raise SystemExit("Username required and password must be 10+ characters.")
with Session(engine) as s:
    s.query(Admin).delete(); s.query(Login).delete()  # only one admin: you
    s.add(Admin(username=user, password=hash_pw(pw))); s.commit()
print("Admin saved. Sign in at /admin")
