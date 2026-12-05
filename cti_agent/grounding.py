from __future__ import annotations

from .models import Claim, Evidence


def verify_claims(
    claims: list[Claim], evidence: list[Evidence]
) -> tuple[list[Claim], list[str]]:
    known = {item.id for item in evidence}
    kept: list[Claim] = []
    dropped: list[str] = []
    for claim in claims:
        valid = [eid for eid in claim.evidence_ids if eid in known]
        if not valid:
            dropped.append(claim.text)
            continue
        claim.evidence_ids = valid
        kept.append(claim)
    return kept, dropped
