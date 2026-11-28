"""Check the integrity of exported audit events.

Usage::

    python -m kubeaudit.verify events.ndjson [more.ndjson ...]
    python -m kubeaudit.verify --es-url https://elk:9200 --es-user auditor
    curl -s ... | python -m kubeaudit.verify -          # read stdin

Input is one JSON document per line: either the raw event as the app wrote it,
or an Elasticsearch hit (``{"_source": {...}}``). Events from several pods and
workers can be mixed; they are grouped by ``kubeaudit.chain.id``.

The HMAC key is read from ``KUBEAUDIT_AUDIT_HMAC_KEY`` (or ``--key-file``).
Exit code is 0 when every chain checks out, 1 when something is wrong.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import hmac as _hmac
import json
import os
import ssl
import sys
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import IO

from .audit import GENESIS, get_path, sign


@dataclass
class ChainReport:
    chain_id: str
    events: int = 0
    first_seq: int | None = None
    last_seq: int | None = None
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


class _Skipped:
    """Counts input lines that are not KubeAudit events (e.g. gunicorn warnings in `kubectl logs`)."""

    lines = 0


def _events(lines: Iterable[str]) -> Iterable[dict]:
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            _Skipped.lines += 1
            continue
        if not isinstance(doc, dict):
            _Skipped.lines += 1
            continue
        if isinstance(doc.get("_source"), dict):
            doc = doc["_source"]
        if get_path(doc, "kubeaudit.chain.id") is None:
            continue  # not one of ours (e.g. Kubernetes API audit records)
        yield doc


def fetch_from_elasticsearch(
    url: str, *, index: str, user: str | None, password: str | None, cacert: str | None, page: int = 1000
) -> Iterable[dict]:
    """Stream every KubeAudit event from Elasticsearch with a point-in-time + search_after."""
    ctx = ssl.create_default_context(cafile=cacert) if url.startswith("https") else None
    headers = {"Content-Type": "application/json"}
    if user:
        token = base64.b64encode(f"{user}:{password or ''}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"

    def call(method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url.rstrip("/") + path, data=data, method=method, headers=headers)  # noqa: S310
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:  # noqa: S310
            return json.loads(resp.read() or b"{}")

    pit = call("POST", f"/{index}/_pit?keep_alive=2m")["id"]
    search_after = None
    try:
        while True:
            body: dict = {
                "size": page,
                "pit": {"id": pit, "keep_alive": "2m"},
                "sort": [{"@timestamp": "asc"}, {"_shard_doc": "asc"}],
                "query": {"exists": {"field": "kubeaudit.chain.id"}},
            }
            if search_after:
                body["search_after"] = search_after
            result = call("POST", "/_search", body)
            pit = result.get("pit_id", pit)
            hits = result["hits"]["hits"]
            if not hits:
                return
            for hit in hits:
                yield hit["_source"]
            search_after = hits[-1]["sort"]
    finally:
        with contextlib.suppress(OSError):
            call("DELETE", "/_pit", {"id": pit})


def verify(docs: Iterable[dict], key: bytes, *, allow_partial: bool = False) -> list[ChainReport]:
    chains: dict[str, list[dict]] = {}
    for doc in docs:
        chains.setdefault(str(get_path(doc, "kubeaudit.chain.id")), []).append(doc)

    reports = []
    for chain_id, items in sorted(chains.items()):
        report = ChainReport(chain_id=chain_id, events=len(items))
        items.sort(key=lambda d: int(get_path(d, "event.sequence") or 0))
        prev_hmac: str | None = None
        prev_seq: int | None = None

        for doc in items:
            seq = int(get_path(doc, "event.sequence") or 0)
            claimed = str(get_path(doc, "kubeaudit.chain.hmac") or "")
            claimed_prev = str(get_path(doc, "kubeaudit.chain.prev") or "")
            expected = sign(doc, key)

            if prev_seq is not None and seq == prev_seq:
                if claimed == prev_hmac:
                    report.warnings.append(f"seq {seq}: delivered twice (identical copy)")
                else:
                    report.problems.append(f"seq {seq}: two different events share this sequence number")
                continue

            if not _hmac.compare_digest(claimed, expected):
                report.problems.append(f"seq {seq}: content was modified (HMAC mismatch)")

            if prev_seq is None:
                report.first_seq = seq
                if seq != 1 or claimed_prev != GENESIS:
                    msg = f"chain head missing: first event seen is seq {seq}"
                    (report.warnings if allow_partial else report.problems).append(msg)
            else:
                if seq != prev_seq + 1:
                    missing = seq - prev_seq - 1
                    where = f"seq {prev_seq + 1}" if missing == 1 else f"seq {prev_seq + 1}..{seq - 1}"
                    report.problems.append(f"{where}: {missing} event(s) missing (deleted or never shipped)")
                elif not _hmac.compare_digest(claimed_prev, prev_hmac or ""):
                    report.problems.append(f"seq {seq}: does not link to seq {prev_seq} (chain broken)")

            prev_seq, prev_hmac = seq, claimed

        report.last_seq = prev_seq
        reports.append(report)
    return reports


def _print(reports: list[ChainReport], out: IO[str]) -> None:
    if not reports:
        out.write("no KubeAudit events found in input\n")
        return
    for r in reports:
        status = "OK  " if r.ok else "FAIL"
        out.write(f"[{status}] {r.chain_id}  events={r.events} seq={r.first_seq}..{r.last_seq}\n")
        for p in r.problems:
            out.write(f"       ! {p}\n")
        for w in r.warnings:
            out.write(f"       ~ {w}\n")
    bad = sum(not r.ok for r in reports)
    out.write(f"\n{len(reports)} chain(s) checked, {bad} with problems\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kubeaudit.verify", description=__doc__.split("\n\n")[0])
    parser.add_argument("files", nargs="*", default=["-"], help="NDJSON files, '-' for stdin")
    parser.add_argument("--key-file", help="file holding the HMAC key (default: $KUBEAUDIT_AUDIT_HMAC_KEY)")
    es = parser.add_argument_group("read straight from Elasticsearch (password from $ES_PASSWORD or prompt)")
    es.add_argument("--es-url", help="e.g. https://elk-node:9200; input files are ignored when set")
    es.add_argument("--es-index", default="logs-kubeaudit.app-*")
    es.add_argument("--es-user", default=os.environ.get("ES_USER"))
    es.add_argument("--es-cacert", default=os.environ.get("ES_CACERT"))
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="do not fail when an export starts mid-chain (e.g. a time-bounded query)",
    )
    args = parser.parse_args(argv)

    if args.key_file:
        with open(args.key_file, encoding="utf-8") as fh:
            key = fh.read().strip()
    else:
        key = os.environ.get("KUBEAUDIT_AUDIT_HMAC_KEY", "").strip()
    if not key:
        parser.error("no HMAC key: set KUBEAUDIT_AUDIT_HMAC_KEY or pass --key-file")

    def lines() -> Iterable[str]:
        for name in args.files:
            if name == "-":
                yield from sys.stdin
            else:
                with open(name, encoding="utf-8") as fh:
                    yield from fh

    if args.es_url:
        password = os.environ.get("ES_PASSWORD")
        if args.es_user and password is None:
            password = getpass.getpass(f"Elasticsearch password for {args.es_user}: ")
        docs: Iterable[dict] = fetch_from_elasticsearch(
            args.es_url, index=args.es_index, user=args.es_user, password=password, cacert=args.es_cacert
        )
    else:
        docs = _events(lines())

    reports = verify(docs, key.encode(), allow_partial=args.allow_partial)
    _print(reports, sys.stdout)
    if _Skipped.lines:
        sys.stdout.write(f"({_Skipped.lines} non-JSON line(s) ignored)\n")
    return 0 if reports and all(r.ok for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
