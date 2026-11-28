"""Flask application factory for the KubeAudit portal.

The app itself is deliberately simple. What matters is the evidence it
produces: every authentication decision, access-control denial, error and HTTP
request becomes a signed ECS event that ends up in Elasticsearch.
"""

from __future__ import annotations

import time
import traceback
from datetime import timedelta

from flask import Flask, g, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from . import __version__, security
from .audit import AuditLogger
from .auth import LoginThrottle, UserStore
from .config import Settings

QUIET_PATHS = ("/healthz", "/readyz", "/static/", "/favicon.ico")


def create_app(settings: Settings | None = None, *, audit_stream=None) -> Flask:
    settings = settings or Settings.from_env()

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_NAME="kubeaudit_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=settings.secure_cookies,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=settings.session_minutes),
        MAX_CONTENT_LENGTH=16 * 1024,
        KUBEAUDIT_SETTINGS=settings,
    )
    if settings.trusted_proxies > 0:
        n = settings.trusted_proxies
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)  # type: ignore[method-assign]

    audit = AuditLogger(
        hmac_key=settings.hmac_key,
        service_version=__version__,
        environment=settings.environment,
        stream=audit_stream,
        file_path=settings.audit_log_file,
    )
    app.extensions["audit"] = audit
    app.extensions["users"] = UserStore(settings.users)
    app.extensions["throttle"] = LoginThrottle(
        settings.max_failures, settings.failure_window_seconds, settings.lockout_seconds
    )

    security.install(app)
    _install_access_log(app, audit)
    _install_error_handlers(app, audit)

    from .views import bp

    app.register_blueprint(bp)

    audit.emit(
        "service-start",
        message=f"kubeaudit {__version__} starting in {settings.environment} mode",
        category=("process",),
        type_=("start",),
        outcome="success",
        fields={"kubeaudit.users_configured": len(settings.users)},
    )
    for name in settings.generated_secrets:
        audit.emit(
            "insecure-config",
            message=f"KUBEAUDIT_{name} not set, using a random value for this process only",
            category=("configuration",),
            type_=("info",),
            outcome="unknown",
            level="warning",
        )
    audit.start_heartbeat(settings.heartbeat_seconds)
    return app


def client_ip() -> str | None:
    return request.remote_addr


def _access_types(status: int) -> tuple[str, ...]:
    if status < 400:
        return ("access",)
    if status in (401, 403, 429):
        return ("access", "denied")
    return ("access", "error")


def _install_access_log(app: Flask, audit: AuditLogger) -> None:
    @app.before_request
    def _start_timer() -> None:
        g.started = time.perf_counter()

    @app.after_request
    def _access_log(response):
        if request.path.startswith(QUIET_PATHS):
            return response
        took_ns = int((time.perf_counter() - g.get("started", time.perf_counter())) * 1e9)
        status = response.status_code
        audit.emit(
            "http-request",
            message=f"{request.method} {request.path} {status}",
            category=("web",),
            type_=_access_types(status),
            outcome="success" if status < 400 else "failure",
            level="info" if status < 500 else "error",
            fields={
                "http.request.method": request.method,
                "http.response.status_code": status,
                "url.path": request.path,
                "url.query": request.query_string.decode("utf-8", "replace")[:512] or None,
                "source.ip": client_ip(),
                "user_agent.original": (request.user_agent.string or "")[:512] or None,
                "user.name": g.get("audit_user"),
                "trace.id": g.get("request_id"),
                "event.duration": took_ns,
            },
        )
        return response


def _install_error_handlers(app: Flask, audit: AuditLogger) -> None:
    @app.errorhandler(HTTPException)
    def _http_error(exc: HTTPException):
        if exc.code == 400 and g.get("csrf_failed"):
            audit.emit(
                "csrf-rejected",
                message=f"rejected {request.method} {request.path}: missing or invalid CSRF token",
                category=("web", "intrusion_detection"),
                type_=("denied",),
                outcome="failure",
                level="warning",
                fields={
                    "source.ip": client_ip(),
                    "url.path": request.path,
                    "http.request.method": request.method,
                    "trace.id": g.get("request_id"),
                },
            )
        return render_template("error.html", code=exc.code, title=exc.name, detail=exc.description), exc.code

    @app.errorhandler(Exception)
    def _unhandled(exc: Exception):
        audit.emit(
            "application-error",
            message=f"unhandled {type(exc).__name__} on {request.method} {request.path}",
            category=("process",),
            type_=("error",),
            outcome="failure",
            level="error",
            fields={
                "error.type": type(exc).__name__,
                "error.message": str(exc)[:1024],
                "error.stack_trace": "".join(traceback.format_exception(exc))[-8192:],
                "url.path": request.path,
                "source.ip": client_ip(),
                "trace.id": g.get("request_id"),
            },
        )
        detail = f"Something went wrong. Reference: {g.get('request_id', 'n/a')}"
        return render_template("error.html", code=500, title="Internal Server Error", detail=detail), 500
