import io
import json
from itertools import pairwise

from kubeaudit.audit import GENESIS, AuditLogger, canonical, get_path
from kubeaudit.verify import verify

KEY = b"k" * 40


def make_events(n=5):
    stream = io.StringIO()
    log = AuditLogger(hmac_key=KEY, stream=stream)
    for i in range(n):
        log.emit("test", message=f"event {i}", outcome="success", fields={"user.name": f"u{i}"})
    return [json.loads(line) for line in stream.getvalue().splitlines()]


def test_chain_starts_with_genesis_and_links():
    events = make_events(3)
    assert events[0]["event"]["action"] == "chain-start"
    assert events[0]["kubeaudit"]["chain"]["prev"] == GENESIS
    for prev, cur in pairwise(events):
        assert cur["kubeaudit"]["chain"]["prev"] == prev["kubeaudit"]["chain"]["hmac"]
        assert cur["event"]["sequence"] == prev["event"]["sequence"] + 1


def test_intact_chain_verifies():
    reports = verify(make_events(), KEY)
    assert len(reports) == 1 and reports[0].ok, reports[0].problems


def test_modified_event_is_detected():
    events = make_events()
    events[2]["user"]["name"] = "mallory"
    report = verify(events, KEY)[0]
    assert not report.ok
    assert any("seq 3: content was modified" in p for p in report.problems)


def test_deleted_event_is_detected():
    events = make_events()
    del events[3]
    report = verify(events, KEY)[0]
    assert any("event(s) missing" in p for p in report.problems)


def test_wrong_key_fails_everything():
    report = verify(make_events(3), b"x" * 40)[0]
    assert len([p for p in report.problems if "modified" in p]) == 4


def test_duplicate_delivery_is_a_warning_not_tampering():
    events = make_events(3)
    events.append(dict(events[1]))
    report = verify(events, KEY)[0]
    assert report.ok
    assert any("delivered twice" in w for w in report.warnings)


def test_pipeline_metadata_does_not_break_the_signature():
    events = make_events(3)
    for e in events:
        # what Filebeat/Logstash typically add on the way to Elasticsearch
        e["agent"] = {"type": "filebeat"}
        e["kubernetes"] = {"pod": {"name": "kubeaudit-abc"}}
        e["@timestamp"] = "2030-01-01T00:00:00.000Z"
        e.setdefault("host", {})["hostname"] = "node-1"
    assert verify(events, KEY)[0].ok


def test_partial_export_mode():
    events = make_events(5)[2:]
    assert not verify(events, KEY)[0].ok
    assert verify(events, KEY, allow_partial=True)[0].ok


def test_get_path_supports_flattened_keys():
    assert get_path({"user.name": "a"}, "user.name") == "a"
    assert get_path({"user": {"name": "b"}}, "user.name") == "b"
    assert get_path({"user": {}}, "user.name") is None


def test_canonical_form_is_stable():
    doc = {"message": "x", "event": {"action": "a", "sequence": 1}}
    assert canonical(doc) == canonical(json.loads(json.dumps(doc)))


def test_file_sink(tmp_path):
    path = tmp_path / "audit.ndjson"
    log = AuditLogger(hmac_key=KEY, stream=io.StringIO(), file_path=str(path))
    log.emit("x", message="to file")
    lines = path.read_text().splitlines()
    assert [json.loads(line)["event"]["action"] for line in lines] == ["chain-start", "x"]
