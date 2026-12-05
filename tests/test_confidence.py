from datetime import datetime, timedelta, timezone

import pytest

from cti_agent.confidence import (
    corroboration_factor,
    recency_factor,
    reliability_factor,
    score_claim,
)
from cti_agent.models import Evidence


def _ev(source="s1", reliability="A", retrieved_at=None, direct=True):
    return Evidence(
        id="ev-001",
        source=source,
        kind="k",
        data={},
        retrieved_at=retrieved_at or datetime.now(timezone.utc),
        reliability=reliability,
        direct=direct,
    )


def test_reliability_grades():
    assert reliability_factor("A") == 1.0
    assert reliability_factor("F") == 0.2
    assert reliability_factor("Z") == 0.3


def test_corroboration_counts_distinct_sources():
    assert corroboration_factor([_ev(source="a")]) == 1.0
    two = corroboration_factor([_ev(source="a"), _ev(source="b")])
    assert two == pytest.approx(1.15)
    assert corroboration_factor([_ev(source="a"), _ev(source="a")]) == 1.0


def test_recency_decays_with_age():
    now = datetime.now(timezone.utc)
    fresh = recency_factor(now)
    old = recency_factor(now - timedelta(days=90))
    older = recency_factor(now - timedelta(days=360))
    assert fresh > old > older
    assert older >= 0.2


def test_score_bounds_and_corroboration_boost():
    now = datetime.now(timezone.utc)
    single_score, _ = score_claim([_ev(reliability="A", retrieved_at=now)])
    corroborated_score, _ = score_claim(
        [
            _ev(source="a", reliability="A", retrieved_at=now),
            _ev(source="b", reliability="B", retrieved_at=now),
        ]
    )
    assert 0.0 <= single_score <= 100.0
    assert corroborated_score > single_score


def test_score_empty_evidence():
    score, breakdown = score_claim([])
    assert score == 0.0
    assert breakdown == {}
