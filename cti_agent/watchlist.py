from __future__ import annotations

import json
from pathlib import Path

from .models import Report

DEFAULT_STATE_DIR = Path("data/watchlist-state")


def snapshot_from_report(report: Report) -> dict:
    return {
        "ioc": report.ioc.value,
        "generated_at": report.generated_at.isoformat(timespec="seconds"),
        "evidence_count": len(report.evidence),
        "sources": sorted({item.source for item in report.evidence}),
        "claims": [
            {"text": claim.text, "confidence": round(claim.confidence, 1)}
            for claim in report.claims
        ],
    }


def _snapshot_path(ioc_value: str, state_dir: Path) -> Path:
    safe = ioc_value.replace("\\", "_").replace("/", "_").replace(":", "_")
    return Path(state_dir) / f"{safe}.json"


def save_snapshot(report: Report, state_dir: Path = DEFAULT_STATE_DIR) -> Path:
    path = _snapshot_path(report.ioc.value, state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot_from_report(report), indent=2), encoding="utf-8")
    return path


def load_snapshot(ioc_value: str, state_dir: Path = DEFAULT_STATE_DIR) -> dict | None:
    path = _snapshot_path(ioc_value, state_dir)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def diff_snapshots(old: dict, new: dict) -> dict:
    old_claims = {claim["text"]: claim["confidence"] for claim in old.get("claims") or []}
    new_claims = {claim["text"]: claim["confidence"] for claim in new.get("claims") or []}
    added = [text for text in new_claims if text not in old_claims]
    removed = [text for text in old_claims if text not in new_claims]
    changed = [
        {"text": text, "old": old_claims[text], "new": new_claims[text]}
        for text in new_claims
        if text in old_claims and round(old_claims[text], 1) != round(new_claims[text], 1)
    ]
    return {"added": added, "removed": removed, "changed": changed}
