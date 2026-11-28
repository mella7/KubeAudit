import io
import json

from werkzeug.security import check_password_hash

from kubeaudit import useradd, verify
from kubeaudit.audit import AuditLogger

KEY = "cli-test-key-0123456789abcdef0123456789"


def _export(tmp_path, n=4, *, es_hits=False):
    stream = io.StringIO()
    log = AuditLogger(hmac_key=KEY.encode(), stream=stream)
    for i in range(n):
        log.emit("t", message=str(i))
    lines = stream.getvalue().splitlines()
    if es_hits:
        index = "logs-kubeaudit.app-default"
        lines = [json.dumps({"_index": index, "_source": json.loads(x)}) for x in lines]
    path = tmp_path / "export.ndjson"
    path.write_text("\n".join(lines) + "\n")
    return path


def test_verify_cli_ok(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KUBEAUDIT_AUDIT_HMAC_KEY", KEY)
    assert verify.main([str(_export(tmp_path, es_hits=True))]) == 0
    assert "1 chain(s) checked, 0 with problems" in capsys.readouterr().out


def test_verify_cli_detects_tampering(tmp_path, monkeypatch, capsys):
    path = _export(tmp_path)
    lines = path.read_text().splitlines()
    doc = json.loads(lines[2])
    doc["message"] = "nothing to see here"
    lines[2] = json.dumps(doc)
    path.write_text("\n".join(lines))
    key_file = tmp_path / "key"
    key_file.write_text(KEY)
    assert verify.main([str(path), "--key-file", str(key_file)]) == 1
    assert "content was modified" in capsys.readouterr().out


def test_verify_cli_ignores_foreign_records(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KUBEAUDIT_AUDIT_HMAC_KEY", KEY)
    path = tmp_path / "k8s.ndjson"
    path.write_text(json.dumps({"kind": "Event", "apiVersion": "audit.k8s.io/v1"}) + "\n")
    assert verify.main([str(path)]) == 1
    assert "no KubeAudit events found" in capsys.readouterr().out


def test_useradd(tmp_path, monkeypatch):
    users = tmp_path / "users.json"
    monkeypatch.setattr("sys.stdin", io.StringIO("a-long-password-123\n"))
    assert useradd.main([str(users), "carol", "--role", "admin", "--password-stdin"]) == 0
    data = json.loads(users.read_text())
    assert data["carol"]["roles"] == ["admin"]
    assert check_password_hash(data["carol"]["password_hash"], "a-long-password-123")
    assert oct(users.stat().st_mode)[-3:] == "600"


def test_fetch_from_elasticsearch_pages_through_pit(monkeypatch, capsys):
    """Fake Elasticsearch: two pages, then empty. Checks PIT + search_after flow and auth."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    stream = io.StringIO()
    log = AuditLogger(hmac_key=KEY.encode(), stream=stream)
    for i in range(5):
        log.emit("t", message=str(i))
    docs = [json.loads(x) for x in stream.getvalue().splitlines()]
    pages = [docs[:3], docs[3:], []]
    seen = {"auth": None, "search_after": [], "pit_closed": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, payload):
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            seen["auth"] = self.headers.get("Authorization")
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            if self.path.endswith("/_pit?keep_alive=2m"):
                return self._reply({"id": "pit-1"})
            seen["search_after"].append(body.get("search_after"))
            page = pages.pop(0)
            hits = [{"_source": d, "sort": [i, i]} for i, d in enumerate(page)]
            return self._reply({"pit_id": "pit-1", "hits": {"hits": hits}})

        def do_DELETE(self):
            seen["pit_closed"] = True
            self._reply({"succeeded": True})

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("KUBEAUDIT_AUDIT_HMAC_KEY", KEY)
        monkeypatch.setenv("ES_PASSWORD", "pw")
        url = f"http://127.0.0.1:{server.server_port}"
        assert verify.main(["--es-url", url, "--es-user", "auditor"]) == 0
    finally:
        server.shutdown()
    assert "0 with problems" in capsys.readouterr().out
    assert seen["auth"].startswith("Basic ")
    assert seen["search_after"][0] is None and seen["search_after"][1] == [2, 2]
    assert seen["pit_closed"]


def test_stdlib_hash_is_accepted_by_werkzeug():
    from werkzeug.security import check_password_hash

    h = useradd.scrypt_hash("correct horse battery staple")
    assert h.startswith("scrypt:32768:8:1$")
    assert check_password_hash(h, "correct horse battery staple")
    assert not check_password_hash(h, "wrong")


def test_verify_ignores_non_json_noise(tmp_path, monkeypatch, capsys):
    path = _export(tmp_path)
    path.write_text("[2026-01-01 10:00:00 +0000] [7] [WARNING] something\n" + path.read_text())
    monkeypatch.setenv("KUBEAUDIT_AUDIT_HMAC_KEY", KEY)
    assert verify.main([str(path)]) == 0
    assert "non-JSON line(s) ignored" in capsys.readouterr().out
