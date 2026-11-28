"""Authentication, brute-force throttling and role checks."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from werkzeug.security import check_password_hash, generate_password_hash

# Verified against when the username does not exist, so a wrong username and a
# wrong password take the same time to reject.
_DUMMY_HASH = generate_password_hash("kubeaudit-timing-equaliser")


@dataclass(frozen=True)
class User:
    name: str
    roles: tuple[str, ...]

    def has_role(self, role: str) -> bool:
        return role in self.roles or "admin" in self.roles


class UserStore:
    def __init__(self, users: dict[str, dict]):
        self._users = users

    def __len__(self) -> int:
        return len(self._users)

    def authenticate(self, username: str, password: str) -> User | None:
        spec = self._users.get(username)
        if spec is None:
            check_password_hash(_DUMMY_HASH, password)
            return None
        if not check_password_hash(spec["password_hash"], password):
            return None
        return User(name=username, roles=tuple(spec["roles"]))

    def get(self, username: str) -> User | None:
        spec = self._users.get(username)
        return User(name=username, roles=tuple(spec["roles"])) if spec else None


class LoginThrottle:
    """Locks a username or a source IP after too many failures in a time window.

    State is per process. With several replicas an attacker gets
    ``max_failures`` tries per pod, which is why the same signal is also
    detected centrally in Kibana (see docs/detections.md).
    """

    def __init__(self, max_failures: int, window_seconds: int, lockout_seconds: int, clock=time.monotonic):
        self.max_failures = max_failures
        self.window = window_seconds
        self.lockout = lockout_seconds
        self._clock = clock
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _keys(username: str, ip: str | None) -> list[str]:
        keys = [f"user:{username.lower()}"]
        if ip:
            keys.append(f"ip:{ip}")
        return keys

    def locked(self, username: str, ip: str | None) -> str | None:
        """Return the key that is locked ("user:..." / "ip:..."), or None."""
        now = self._clock()
        with self._lock:
            for key in self._keys(username, ip):
                until = self._locked_until.get(key)
                if until and until > now:
                    return key
                if until:
                    del self._locked_until[key]
        return None

    def record_failure(self, username: str, ip: str | None) -> list[str]:
        """Count a failure. Returns the keys that just became locked."""
        now = self._clock()
        newly_locked = []
        with self._lock:
            for key in self._keys(username, ip):
                q = self._failures[key]
                q.append(now)
                while q and q[0] < now - self.window:
                    q.popleft()
                if len(q) >= self.max_failures and key not in self._locked_until:
                    self._locked_until[key] = now + self.lockout
                    q.clear()
                    newly_locked.append(key)
        return newly_locked

    def record_success(self, username: str) -> None:
        with self._lock:
            self._failures.pop(f"user:{username.lower()}", None)
