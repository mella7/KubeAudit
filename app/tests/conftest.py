import io
import json
import re

import pytest
from werkzeug.security import generate_password_hash

from kubeaudit.app import create_app
from kubeaudit.config import Settings

HMAC_KEY = b"test-hmac-key-0123456789abcdef0123456789"
PASSWORDS = {"alice": "alice-password-123", "bob": "bob-password-1234"}


@pytest.fixture
def settings():
    return Settings(
        environment="test",
        secret_key="test-secret",
        hmac_key=HMAC_KEY,
        users={
            "alice": {"password_hash": generate_password_hash(PASSWORDS["alice"]), "roles": ["admin"]},
            "bob": {"password_hash": generate_password_hash(PASSWORDS["bob"]), "roles": ["viewer"]},
        },
        heartbeat_seconds=0,
        max_failures=3,
        demo_routes=True,
    )


class AuditCapture(io.StringIO):
    def events(self):
        return [json.loads(line) for line in self.getvalue().splitlines() if line]

    def actions(self):
        return [e["event"]["action"] for e in self.events()]

    def find(self, action, **match):
        out = []
        for e in self.events():
            if e["event"]["action"] != action:
                continue
            if all(e["event"].get(k) == v for k, v in match.items()):
                out.append(e)
        return out


@pytest.fixture
def audit_stream():
    return AuditCapture()


@pytest.fixture
def app(settings, audit_stream):
    app = create_app(settings, audit_stream=audit_stream)
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_from(response) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
    assert match, "no csrf token in page"
    return match.group(1)


@pytest.fixture
def login(client):
    def _login(username, password=None, *, follow=False):
        token = csrf_from(client.get("/login"))
        return client.post(
            "/login",
            data={
                "username": username,
                "password": password or PASSWORDS.get(username, "x"),
                "csrf_token": token,
            },
            follow_redirects=follow,
        )

    return _login
