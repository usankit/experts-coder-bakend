"""Saves the Resend settings in backend/.env (other lines are kept) and sends a test email."""
from getpass import getpass
from pathlib import Path

from dotenv import load_dotenv, set_key

env = Path(__file__).with_name(".env")
key = getpass("Resend API key (typing is hidden): ").strip()
sender = input("Send from [onboarding@resend.dev]: ").strip() or "onboarding@resend.dev"
to = input("Send enquiries to [usankit28@gmail.com]: ").strip() or "usankit28@gmail.com"
env.touch()
for name, value in (("RESEND_API_KEY", key), ("EMAIL_FROM", sender), ("NOTIFY_EMAIL", to)):
    set_key(env, name, value)
load_dotenv(env, override=True)

from email_service import EmailError, send_email

try:
    send_email(to, "Experts Coder test", "Email notifications are working.")
    print("Resend accepted the test email. Check the inbox and spam, then restart the server.")
except EmailError as error:
    print("Test failed:", error)
