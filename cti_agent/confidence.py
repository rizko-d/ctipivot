from __future__ import annotations

from datetime import datetime, timezone

from .models import Evidence

RELIABILITY_GRADES = {"A": 1.0, "B": 0.85, "C": 0.7, "D": 0.5, "E": 0.3, "F": 0.2}
BASE = 0.5
CORROBORATION_STEP = 0.15
CORROBORATION_CAP = 1.5
RECENCY_HALF_LIFE_DAYS = 90.0
RECENCY_FLOOR = 0.2
INFERRED_DIRECTNESS = 0.6


def reliability_factor(grade: str) -> float:
    return RELIABILITY_GRADES.get(grade.upper(), RELIABILITY_GRADES["E"])


def corroboration_factor(evidence: list[Evidence]) -> float:
    distinct_sources = len({item.source for item in evidence})
    return min(CORROBORATION_CAP, 1.0 + CORROBORATION_STEP * (distinct_sources - 1))


def recency_factor(retrieved_at: datetime, now: datetime | None = None) -> float:
    now = now or datetime.now(timezone.utc)
    if retrieved_at.tzinfo is None:
        retrieved_at = retrieved_at.replace(tzinfo=timezone.utc)
    age_days = max(0.0, (now - retrieved_at).total_seconds() / 86400)
    return max(RECENCY_FLOOR, 0.5 ** (age_days / RECENCY_HALF_LIFE_DAYS))


def directness_factor(direct: bool) -> float:
    return 1.0 if direct else INFERRED_DIRECTNESS


def score_claim(evidence: list[Evidence], now: datetime | None = None) -> tuple[float, dict]:
    if not evidence:
        return 0.0, {}
    reliability = max(reliability_factor(item.reliability) for item in evidence)
    corroboration = corroboration_factor(evidence)
    recency = max(recency_factor(item.retrieved_at, now) for item in evidence)
    directness = max(directness_factor(item.direct) for item in evidence)
    score = 100.0 * BASE * reliability * corroboration * recency * directness
    score = min(100.0, max(0.0, score))
    breakdown = {
        "reliability": round(reliability, 2),
        "corroboration": round(corroboration, 2),
        "recency": round(recency, 2),
        "directness": round(directness, 2),
        "sources": len({item.source for item in evidence}),
    }
    return score, breakdown
