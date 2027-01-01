import os, sys, tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# Set before importing the app so a local .env can never point tests at a real database or key.
_tmp = tempfile.mkdtemp()
os.environ.update({
    "DATABASE_URL": os.getenv("TEST_DATABASE_URL") or f"sqlite:///{_tmp}/test.db",
    "COOKIE_SECURE": "1",
    "FRONTEND_ORIGINS": "https://site.netlify.app",
    "ADMIN_SETUP_KEY": "setup-key-" + "s" * 40,
    "ADMIN_RECOVERY_KEY": "recovery-key-" + "r" * 40,
    "RESEND_API_KEY": "re_test_SECRET_VALUE",
    "EMAIL_FROM": "Experts Coder <hello@example.com>",
    "NOTIFY_EMAIL": "expertsscoder@gmail.com",
    "ADMIN_USERNAME": "", "ADMIN_PASSWORD": "", "ADMIN_RESET_PASSWORD": "",
})

import resend
from fastapi.testclient import TestClient
import main


class FakeResend(resend.HTTPClient):
    """Stands in for the network, so the real SDK builds the real request."""
    calls, status = [], 200

    def __init__(self, timeout=30):
        self.timeout = timeout

    def request(self, method, url, headers, json=None, **kwargs):
        FakeResend.calls.append({"url": url, "headers": headers, "json": json, "timeout": self.timeout})
        if FakeResend.status == "timeout":
            raise RuntimeError("Request failed: timed out")
        body = b'{"id":"1"}' if FakeResend.status == 200 else \
            b'{"statusCode":403,"name":"validation_error","message":"only your own address owner@x.com"}'
        return body, FakeResend.status, {"content-type": "application/json"}


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    main.Base.metadata.drop_all(main.engine)  # throwaway test database only
    main.Base.metadata.create_all(main.engine)
    main.hits.clear()
    FakeResend.calls, FakeResend.status = [], 200
    monkeypatch.setattr(resend, "RequestsClient", FakeResend)


@pytest.fixture
def email():
    return FakeResend


@pytest.fixture
def new_client():
    return lambda: TestClient(main.app, base_url="https://api.test")
