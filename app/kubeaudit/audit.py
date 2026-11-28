"""Structured, tamper-evident audit events.

Every event is one JSON line using Elastic Common Schema (ECS) field names, so
Kibana understands it without custom mappings. Each worker process keeps its
own hash chain: an event carries its sequence number, the HMAC of the previous
event and its own HMAC. Editing, deleting or reordering an event after it left
the process breaks the chain, and ``python -m kubeaudit.verify`` reports where.

What the HMAC covers is a fixed set of fields (see ``SIGNED_FIELDS``), not the
whole document. Filebeat and Logstash add their own metadata on the way to
Elasticsearch, and that must not count as tampering.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import IO, Any

ECS_VERSION = "8.11.0"
GENESIS = "0" * 64

# Dotted paths of the fields the chain HMAC protects. Order matters: it is part
# of the canonical form. Add new fields at the end only.
SIGNED_FIELDS: tuple[str, ...] = (
    "kubeaudit.chain.id",
    "kubeaudit.chain.prev",
    "event.sequence",
    "event.created",
    "event.action",
    "event.category",
    "event.type",
    "event.outcome",
    "message",
    "user.name",
    "user.roles",
    "source.ip",
    "http.request.method",
    "http.response.status_code",
    "url.path",
    "trace.id",
)


def utc_now() -> str:
    """ISO-8601 UTC timestamp with millisecond precision, e.g. 2026-01-01T10:00:00.123Z."""
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def get_path(doc: dict, dotted: str) -> Any:
    """Read a field by dotted path. Accepts nested objects and flattened keys."""
    if dotted in doc:
        return doc[dotted]
    node: Any = doc
    parts = dotted.split(".")
    for i, part in enumerate(parts):
        if not isinstance(node, dict):
            return None
        if part in node:
            node = node[part]
            continue
        rest = ".".join(parts[i:])
        return node.get(rest) if isinstance(node, dict) else None
    return node


def _set_path(doc: dict, dotted: str, value: Any) -> None:
    node = doc
    parts = dotted.split(".")
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def canonical(doc: dict) -> bytes:
    """The exact bytes the chain HMAC is computed over."""
    record = [[name, get_path(doc, name)] for name in SIGNED_FIELDS]
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(doc: dict, key: bytes) -> str:
    return hmac.new(key, canonical(doc), hashlib.sha256).hexdigest()


class AuditLogger:
    """Writes ECS audit events to stdout (and optionally a file), chained with HMAC."""

    def __init__(
        self,
        *,
        hmac_key: bytes,
        service_name: str = "kubeaudit",
        service_version: str = "0.0.0",
        environment: str = "development",
        stream: IO[str] | None = None,
        file_path: str | None = None,
        ring_size: int = 500,
    ) -> None:
        self._key = hmac_key
        self._service = {"name": service_name, "version": service_version, "environment": environment}
        self._stream = stream if stream is not None else sys.stdout
        self._file_path = file_path
        self._lock = threading.Lock()
        self._recent: deque[dict] = deque(maxlen=ring_size)
        self._host = socket.gethostname()
        self._pid: int | None = None
        self._chain_id = ""
        self._seq = 0
        self._prev = GENESIS

    # -- chain state -------------------------------------------------------
    def _ensure_chain(self) -> bool:
        """(Re)start the chain when first used or after a fork. Caller holds the lock."""
        pid = os.getpid()
        if pid == self._pid:
            return False
        self._pid = pid
        self._chain_id = f"{self._host}/{pid}/{uuid.uuid4().hex[:8]}"
        self._seq = 0
        self._prev = GENESIS
        self._recent.clear()
        return True

    @property
    def chain_id(self) -> str:
        with self._lock:
            self._ensure_chain()
            return self._chain_id

    # -- emitting ----------------------------------------------------------
    def emit(
        self,
        action: str,
        *,
        message: str,
        category: Iterable[str] = ("process",),
        type_: Iterable[str] = ("info",),
        outcome: str = "unknown",
        level: str = "info",
        fields: dict[str, Any] | None = None,
    ) -> dict:
        """Write one event and return it.

        ``fields`` maps dotted ECS paths to values, e.g. ``{"user.name": "alice"}``.
        Values of ``None`` are dropped.
        """
        with self._lock:
            started = self._ensure_chain()
            if started:
                self._write_locked(
                    self._build_locked(
                        "chain-start",
                        message=f"audit chain {self._chain_id} started",
                        category=("process",),
                        type_=("start",),
                        outcome="success",
                        level="info",
                        fields={},
                    )
                )
            event = self._build_locked(
                action,
                message=message,
                category=category,
                type_=type_,
                outcome=outcome,
                level=level,
                fields=fields or {},
            )
            self._write_locked(event)
            return event

    def _build_locked(self, action, *, message, category, type_, outcome, level, fields) -> dict:
        self._seq += 1
        now = utc_now()
        event: dict[str, Any] = {
            "@timestamp": now,
            "message": message,
            "log": {"level": level, "logger": "kubeaudit.audit"},
            "ecs": {"version": ECS_VERSION},
            "service": dict(self._service),
            "host": {"name": self._host},
            "event": {
                "kind": "event",
                "dataset": "kubeaudit.app",
                "module": "kubeaudit",
                "action": action,
                "category": list(category),
                "type": list(type_),
                "outcome": outcome,
                "created": now,
                "sequence": self._seq,
            },
            "kubeaudit": {"chain": {"id": self._chain_id, "prev": self._prev}},
        }
        for name, value in fields.items():
            if value is None:
                continue
            _set_path(event, name, value)
        digest = sign(event, self._key)
        event["kubeaudit"]["chain"]["hmac"] = digest
        self._prev = digest
        return event

    def _write_locked(self, event: dict) -> None:
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        self._stream.write(line + "\n")
        self._stream.flush()
        if self._file_path:
            with open(self._file_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        self._recent.append(event)

    # -- reading back ------------------------------------------------------
    def recent(self, limit: int = 100, *, user: str | None = None) -> list[dict]:
        with self._lock:
            items = list(self._recent)
        if user is not None:
            items = [e for e in items if get_path(e, "user.name") == user]
        return list(reversed(items[-limit:])) if limit else []

    # -- heartbeat ---------------------------------------------------------
    def start_heartbeat(self, interval: int) -> threading.Thread | None:
        """Emit a periodic heartbeat so a silent gap at the end of a chain is visible.

        A deleted *tail* of a chain cannot be detected from the chain alone; a
        missing heartbeat can.
        """
        if interval <= 0:
            return None

        def run() -> None:
            while True:
                time.sleep(interval)
                self.emit(
                    "heartbeat",
                    message="audit heartbeat",
                    category=("process",),
                    type_=("info",),
                    outcome="success",
                    level="debug",
                )

        thread = threading.Thread(target=run, name="audit-heartbeat", daemon=True)
        thread.start()
        return thread
