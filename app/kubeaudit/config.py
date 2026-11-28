"""Runtime settings, read once from environment variables.

Everything the app needs to know comes from ``KUBEAUDIT_*`` variables so the
same image runs unchanged in Docker Compose, kind and the kubeadm lab.
"""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

PREFIX = "KUBEAUDIT_"


class ConfigError(RuntimeError):
    """Raised when the environment does not describe a usable configuration."""


def _get(env: Mapping[str, str], name: str, default: str | None = None) -> str | None:
    value = env.get(PREFIX + name)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = _get(env, name)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def _int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = _get(env, name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{PREFIX}{name} must be an integer, got {raw!r}") from exc


def _load_users(env: Mapping[str, str]) -> dict[str, dict]:
    """Users come from a mounted JSON file (Kubernetes Secret) or an env var.

    Format::

        {"alice": {"password_hash": "scrypt:...", "roles": ["admin"]}}
    """
    path = _get(env, "USERS_FILE")
    raw = _get(env, "USERS")
    if path:
        try:
            raw = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read users file {path}: {exc}") from exc
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"users definition is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("users definition must be a JSON object keyed by username")
    users: dict[str, dict] = {}
    for name, spec in data.items():
        if not isinstance(spec, dict) or "password_hash" not in spec:
            raise ConfigError(f"user {name!r} needs a password_hash")
        roles = spec.get("roles", ["viewer"])
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise ConfigError(f"user {name!r}: roles must be a list of strings")
        users[name] = {"password_hash": spec["password_hash"], "roles": roles}
    return users


@dataclass(frozen=True)
class Settings:
    environment: str = "development"
    secret_key: str = ""
    hmac_key: bytes = b""
    users: dict[str, dict] = field(default_factory=dict)
    audit_log_file: str | None = None
    heartbeat_seconds: int = 60
    trusted_proxies: int = 0
    secure_cookies: bool = False
    demo_routes: bool = False
    max_failures: int = 5
    failure_window_seconds: int = 900
    lockout_seconds: int = 900
    session_minutes: int = 30
    generated_secrets: tuple[str, ...] = ()

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        environment = _get(env, "ENV", "development")
        generated: list[str] = []

        secret_key = _get(env, "SECRET_KEY")
        hmac_key = _get(env, "AUDIT_HMAC_KEY")
        if environment == "production":
            missing = [n for n, v in (("SECRET_KEY", secret_key), ("AUDIT_HMAC_KEY", hmac_key)) if not v]
            if missing:
                raise ConfigError("production mode needs " + ", ".join(PREFIX + m for m in missing))
        if not secret_key:
            secret_key = secrets.token_hex(32)
            generated.append("SECRET_KEY")
        if not hmac_key:
            hmac_key = secrets.token_hex(32)
            generated.append("AUDIT_HMAC_KEY")
        if len(hmac_key) < 32:
            raise ConfigError(f"{PREFIX}AUDIT_HMAC_KEY must be at least 32 characters")

        return cls(
            environment=environment,
            secret_key=secret_key,
            hmac_key=hmac_key.encode(),
            users=_load_users(env),
            audit_log_file=_get(env, "AUDIT_LOG_FILE"),
            heartbeat_seconds=_int(env, "HEARTBEAT_SECONDS", 60),
            trusted_proxies=_int(env, "TRUSTED_PROXIES", 0),
            secure_cookies=_bool(env, "SECURE_COOKIES", environment == "production"),
            demo_routes=_bool(env, "DEMO_ROUTES", False),
            max_failures=_int(env, "MAX_LOGIN_FAILURES", 5),
            failure_window_seconds=_int(env, "FAILURE_WINDOW_SECONDS", 900),
            lockout_seconds=_int(env, "LOCKOUT_SECONDS", 900),
            session_minutes=_int(env, "SESSION_MINUTES", 30),
            generated_secrets=tuple(generated),
        )
