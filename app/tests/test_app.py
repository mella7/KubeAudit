import pytest

from kubeaudit.config import ConfigError, Settings
from kubeaudit.verify import verify

from .conftest import HMAC_KEY, csrf_from


def test_healthz_is_not_audited(client, audit_stream):
    before = len(audit_stream.events())
    assert client.get("/healthz").json == {"status": "ok"}
    assert client.get("/readyz").status_code == 200
    assert len(audit_stream.events()) == before


def test_security_headers_and_request_id(client):
    r = client.get("/", headers={"X-Request-ID": "abc12345-from-ingress"})
    assert r.headers["X-Request-ID"] == "abc12345-from-ingress"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_bogus_request_id_is_replaced(client):
    r = client.get("/", headers={"X-Request-ID": "bad id; <script>"})
    assert r.headers["X-Request-ID"] != "bad id; <script>"
    assert len(r.headers["X-Request-ID"]) == 32


def test_successful_login_is_recorded(login, audit_stream):
    r = login("alice")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    ok = audit_stream.find("user-login", outcome="success")
    assert len(ok) == 1
    assert ok[0]["user"]["name"] == "alice"
    assert ok[0]["user"]["roles"] == ["admin"]
    assert ok[0]["source"]["ip"] == "127.0.0.1"


def test_failed_login_never_logs_the_password(login, audit_stream):
    r = login("alice", "wrong-password-xyz")
    assert r.status_code == 401
    failed = audit_stream.find("user-login", outcome="failure")
    assert failed and failed[0]["event"]["reason"] == "bad-credentials"
    assert "wrong-password-xyz" not in audit_stream.getvalue()


def test_unknown_user_gets_the_same_answer(login):
    assert login("nobody", "whatever-password").status_code == 401


def test_lockout_after_max_failures(login, audit_stream):
    for _ in range(3):
        assert login("bob", "nope-nope-nope").status_code == 401
    lockouts = audit_stream.find("login-lockout")
    assert {e["kubeaudit"]["lockout"]["key"] for e in lockouts} == {"user:bob", "ip:127.0.0.1"}
    # even the right password is refused while locked
    r = login("bob")
    assert r.status_code == 429
    assert audit_stream.find("user-login", outcome="failure")[-1]["event"]["reason"] == "locked"


def test_post_without_csrf_is_rejected_and_recorded(client, audit_stream):
    client.get("/login")
    r = client.post("/login", data={"username": "alice", "password": "alice-password-123"})
    assert r.status_code == 400
    assert audit_stream.find("csrf-rejected")
    assert not audit_stream.find("user-login", outcome="success")


def test_viewer_cannot_open_admin_page(client, login, audit_stream):
    login("bob")
    r = client.get("/admin/events")
    assert r.status_code == 403
    denied = audit_stream.find("access-denied")
    assert denied and denied[0]["user"]["name"] == "bob"
    assert denied[0]["kubeaudit"]["required_role"] == "admin"


def test_admin_page_shows_intact_chain(client, login):
    login("alice")
    r = client.get("/admin/events")
    assert r.status_code == 200
    assert "intact" in r.get_data(as_text=True)


def test_dashboard_requires_login(client):
    r = client.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_open_redirect_is_blocked(client):
    token = csrf_from(client.get("/login"))
    r = client.post(
        "/login",
        data={
            "username": "alice",
            "password": "alice-password-123",
            "csrf_token": token,
            "next": "//evil.example",
        },
    )
    assert r.headers["Location"].endswith("/dashboard")


def test_logout_is_recorded(client, login, audit_stream):
    login("alice")
    token = csrf_from(client.get("/dashboard"))
    r = client.post("/logout", data={"csrf_token": token})
    assert r.status_code == 302
    assert audit_stream.find("user-logout")
    assert client.get("/dashboard").status_code == 302


def test_crash_is_recorded_without_leaking_details(client, audit_stream):
    r = client.get("/demo/error")
    assert r.status_code == 500
    body = r.get_data(as_text=True)
    assert "Traceback" not in body and "simulated failure" not in body
    err = audit_stream.find("application-error")
    assert err and "RuntimeError" in err[0]["error"]["stack_trace"]


def test_demo_routes_are_off_by_default(settings, audit_stream):
    from dataclasses import replace

    from kubeaudit.app import create_app

    app = create_app(replace(settings, demo_routes=False), audit_stream=audit_stream)
    assert app.test_client().get("/demo/error").status_code == 404


def test_access_events_are_signed_and_chain_verifies(client, login, audit_stream):
    client.get("/")
    login("alice")
    login("bob", "wrong-password-123")
    client.get("/does-not-exist")
    events = audit_stream.events()
    http = [e for e in events if e["event"]["action"] == "http-request"]
    assert any(e["http"]["response"]["status_code"] == 404 for e in http)
    reports = verify(events, HMAC_KEY)
    assert reports and all(r.ok for r in reports)


def test_production_requires_secrets():
    with pytest.raises(ConfigError):
        Settings.from_env({"KUBEAUDIT_ENV": "production"})


def test_users_from_env():
    s = Settings.from_env({"KUBEAUDIT_USERS": '{"a": {"password_hash": "h", "roles": ["admin"]}}'})
    assert s.users == {"a": {"password_hash": "h", "roles": ["admin"]}}
    assert set(s.generated_secrets) == {"SECRET_KEY", "AUDIT_HMAC_KEY"}


def test_bad_users_definition():
    with pytest.raises(ConfigError):
        Settings.from_env({"KUBEAUDIT_USERS": '{"a": {"roles": []}}'})
