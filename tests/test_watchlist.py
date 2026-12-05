from datetime import datetime, timezone

from cti_agent.models import IOC, IOCType, Claim, Report
from cti_agent.watchlist import diff_snapshots, load_snapshot, save_snapshot, snapshot_from_report


def _report(value="example.com"):
    ioc = IOC(value=value, type=IOCType.DOMAIN, raw=value)
    return Report(
        ioc=ioc,
        generated_at=datetime(2026, 12, 5, tzinfo=timezone.utc),
        summary="s",
        claims=[
            Claim(text="claim a", evidence_ids=["ev-001"], confidence=50.0),
            Claim(text="claim b", evidence_ids=["ev-002"], confidence=40.0),
        ],
        evidence=[],
    )


def test_diff_added_removed_changed():
    old = {
        "claims": [
            {"text": "claim a", "confidence": 50.0},
            {"text": "claim b", "confidence": 40.0},
        ]
    }
    new = {
        "claims": [
            {"text": "claim a", "confidence": 55.0},
            {"text": "claim c", "confidence": 30.0},
        ]
    }
    diff = diff_snapshots(old, new)
    assert diff["added"] == ["claim c"]
    assert diff["removed"] == ["claim b"]
    assert diff["changed"] == [{"text": "claim a", "old": 50.0, "new": 55.0}]


def test_diff_no_changes():
    snapshot = {"claims": [{"text": "claim a", "confidence": 50.0}]}
    diff = diff_snapshots(snapshot, snapshot)
    assert diff == {"added": [], "removed": [], "changed": []}


def test_save_load_roundtrip(tmp_path):
    save_snapshot(_report(), tmp_path)
    loaded = load_snapshot("example.com", tmp_path)
    assert loaded is not None
    assert loaded["ioc"] == "example.com"
    assert [claim["text"] for claim in loaded["claims"]] == ["claim a", "claim b"]


def test_load_missing_snapshot(tmp_path):
    assert load_snapshot("never-seen.com", tmp_path) is None
