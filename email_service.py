"""Sends email through the Resend HTTPS API (Render's free tier blocks SMTP)."""
import os

import resend

TIMEOUT_SECONDS = 10


class EmailError(Exception):
    """Delivery failed. The message is safe to log and to show to an admin."""


def missing_settings():
    return [name for name in ("RESEND_API_KEY", "EMAIL_FROM") if not os.getenv(name)]


def send_email(to, subject, body, reply_to=None, idempotency_key=None):
    missing = missing_settings()
    if missing:
        raise EmailError(f"missing {', '.join(missing)}")

    resend.api_key = os.environ["RESEND_API_KEY"]
    resend.default_http_client = resend.RequestsClient(timeout=TIMEOUT_SECONDS)
    params = {"from": os.environ["EMAIL_FROM"], "to": [to], "subject": " ".join(subject.split()), "text": body}
    if reply_to:
        params["reply_to"] = reply_to
    options = {"idempotency_key": idempotency_key} if idempotency_key else None

    try:
        return resend.Emails.send(params, options)
    except Exception as error:
        # Keep only the error class and status: provider messages can contain addresses.
        code = getattr(error, "code", None)
        raise EmailError(type(error).__name__ + (f", HTTP {code}" if code else "")) from None
