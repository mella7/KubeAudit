"""Pages and endpoints."""

from __future__ import annotations

import os
import socket
from datetime import UTC, datetime
from functools import wraps

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from . import __version__
from .audit import AuditLogger
from .auth import LoginThrottle, User, UserStore
from .verify import verify

bp = Blueprint("kubeaudit", __name__)


def _audit() -> AuditLogger:
    return current_app.extensions["audit"]


def _users() -> UserStore:
    return current_app.extensions["users"]


def _throttle() -> LoginThrottle:
    return current_app.extensions["throttle"]


def current_user() -> User | None:
    name = session.get("user")
    if not name:
        return None
    user = _users().get(name)
    if user is None:  # account removed while the session was alive
        session.clear()
    return user


@bp.before_app_request
def _load_user() -> None:
    g.user = current_user()
    g.audit_user = g.user.name if g.user else None


@bp.app_context_processor
def _template_globals():
    return {"user": g.get("user"), "version": __version__, "pod": socket.gethostname()}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("kubeaudit.login", next=request.path))
        return view(*args, **kwargs)

    return wrapper


def role_required(role: str):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapper(*args, **kwargs):
            if not g.user.has_role(role):
                _audit().emit(
                    "access-denied",
                    message=f"user {g.user.name} denied access to {request.path} (needs role {role})",
                    category=("iam", "web"),
                    type_=("denied",),
                    outcome="failure",
                    level="warning",
                    fields={
                        "user.name": g.user.name,
                        "user.roles": list(g.user.roles),
                        "url.path": request.path,
                        "source.ip": request.remote_addr,
                        "trace.id": g.get("request_id"),
                        "kubeaudit.required_role": role,
                    },
                )
                abort(403, description=f"This page needs the '{role}' role.")
            return view(*args, **kwargs)

        return wrapper

    return decorator


# --- health ---------------------------------------------------------------


@bp.get("/healthz")
def healthz():
    return jsonify(status="ok")


@bp.get("/readyz")
def readyz():
    return jsonify(status="ready", version=__version__)


# --- pages ----------------------------------------------------------------


@bp.get("/")
def index():
    return render_template("index.html", users_configured=len(_users()))


def _safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("kubeaudit.dashboard")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", next=request.args.get("next", ""))

    username = (request.form.get("username") or "").strip()[:64]
    password = request.form.get("password") or ""
    ip = request.remote_addr
    base_fields = {
        "user.name": username or None,
        "source.ip": ip,
        "user_agent.original": (request.user_agent.string or "")[:512] or None,
        "trace.id": g.get("request_id"),
        "http.request.method": "POST",
        "url.path": request.path,
    }
    audit = _audit()
    throttle = _throttle()

    locked = throttle.locked(username, ip)
    if locked:
        audit.emit(
            "user-login",
            message=f"login for {username!r} refused: {locked} is locked out",
            category=("authentication",),
            type_=("start", "denied"),
            outcome="failure",
            level="warning",
            fields={**base_fields, "event.reason": "locked"},
        )
        flash("Too many failed attempts. Try again later.", "error")
        return render_template("login.html", next=request.form.get("next", "")), 429

    user = _users().authenticate(username, password) if username and password else None
    if user is None:
        newly_locked = throttle.record_failure(username, ip)
        audit.emit(
            "user-login",
            message=f"failed login for {username!r} from {ip}",
            category=("authentication",),
            type_=("start",),
            outcome="failure",
            level="warning",
            fields={**base_fields, "event.reason": "bad-credentials"},
        )
        for key in newly_locked:
            audit.emit(
                "login-lockout",
                message=f"{key} locked for {throttle.lockout}s after {throttle.max_failures} failed logins",
                category=("authentication", "intrusion_detection"),
                type_=("info",),
                outcome="success",
                level="warning",
                fields={
                    **base_fields,
                    "kubeaudit.lockout.key": key,
                    "kubeaudit.lockout.seconds": throttle.lockout,
                },
            )
        flash("Invalid username or password.", "error")
        return render_template("login.html", next=request.form.get("next", "")), 401

    throttle.record_success(user.name)
    session.clear()  # new session on privilege change, no fixation
    session.permanent = True
    session["user"] = user.name
    session["login_at"] = datetime.now(UTC).isoformat(timespec="seconds")
    g.user, g.audit_user = user, user.name
    audit.emit(
        "user-login",
        message=f"user {user.name} logged in from {ip}",
        category=("authentication", "session"),
        type_=("start",),
        outcome="success",
        fields={**base_fields, "user.roles": list(user.roles)},
    )
    return redirect(_safe_next(request.form.get("next")))


@bp.post("/logout")
@login_required
def logout():
    _audit().emit(
        "user-logout",
        message=f"user {g.user.name} logged out",
        category=("authentication", "session"),
        type_=("end",),
        outcome="success",
        fields={"user.name": g.user.name, "source.ip": request.remote_addr, "trace.id": g.get("request_id")},
    )
    session.clear()
    flash("You are logged out.", "info")
    return redirect(url_for("kubeaudit.index"))


@bp.get("/dashboard")
@login_required
def dashboard():
    events = _audit().recent(25, user=g.user.name)
    return render_template("dashboard.html", events=events, login_at=session.get("login_at"))


@bp.get("/admin/events")
@role_required("admin")
def admin_events():
    audit = _audit()
    events = audit.recent(100)
    key = current_app.config["KUBEAUDIT_SETTINGS"].hmac_key
    # The in-memory buffer can have dropped the start of the chain, so this is
    # a partial check. The authoritative check runs on the Elasticsearch export.
    reports = verify(list(reversed(events)), key, allow_partial=True)
    return render_template(
        "admin.html", events=events, reports=reports, chain_id=audit.chain_id, pid=os.getpid()
    )


@bp.get("/demo/error")
def demo_error():
    if not current_app.config["KUBEAUDIT_SETTINGS"].demo_routes:
        abort(404)
    raise RuntimeError("simulated failure for the audit demo")
