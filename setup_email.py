"""Creates backend/.env and sends a test email."""
from getpass import getpass
from pathlib import Path

user = input("Gmail address that sends the emails: ").strip()
pw = getpass("Gmail App Password (typing is hidden): ").replace(" ", "")
to = input("Send enquiries to [expertsscoder@gmail.com]: ").strip() or "expertsscoder@gmail.com"
env = Path(__file__).with_name(".env")
env.write_text(f"SMTP_HOST=smtp.gmail.com\nSMTP_PORT=587\nSMTP_USER={user}\n"
               f"SMTP_PASSWORD={pw}\nNOTIFY_EMAIL={to}\n"
               "DATABASE_URL=sqlite:///./experts.db\nCOOKIE_SECURE=0\n", encoding="utf-8")

from main import send_email  # loads the new .env
try:
    send_email(to, "Experts Coder test", "Email notifications are working.")
    print("Test email sent. Check the inbox (and spam), then restart the server.")
except Exception as e:
    print("Test failed:", type(e).__name__, e)
