from datetime import datetime, timezone

from cti_agent.grounding import verify_claims
from cti_agent.models import Claim, Evidence


def _evidence():
    now = datetime.now(timezone.utc)
    return [
        Evidence(id="ev-001", source="a", kind="k", data={}, retrieved_at=now, reliability="B"),
        Evidence(id="ev-002", source="b", kind="k", data={}, retrieved_at=now, reliability="B"),
    ]


def test_claim_with_valid_evidence_kept():
    kept, dropped = verify_claims([Claim(text="x", evidence_ids=["ev-001"])], _evidence())
    assert len(kept) == 1
    assert not dropped


def test_claim_with_missing_evidence_dropped():
    claims = [Claim(text="hallucination", evidence_ids=["ev-999"])]
    kept, dropped = verify_claims(claims, _evidence())
    assert not kept
    assert dropped == ["hallucination"]


def test_partial_evidence_ids_pruned():
    claims = [Claim(text="x", evidence_ids=["ev-001", "ev-999"])]
    kept, _ = verify_claims(claims, _evidence())
    assert kept[0].evidence_ids == ["ev-001"]
