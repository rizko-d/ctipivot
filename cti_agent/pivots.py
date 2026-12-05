from __future__ import annotations

from dataclasses import dataclass

from .models import Evidence, IOCType
from .normalizer import detect_type


@dataclass
class Pivot:
    value: str
    type: IOCType
    origin: str


def extract_pivots(evidence: list[Evidence], subject: str) -> list[Pivot]:
    pivots: list[Pivot] = []
    seen = {subject}
    for item in evidence:
        data = item.data or {}
        candidates: list[str] = []
        candidates.extend(data.get("addresses") or [])
        candidates.extend(data.get("sample_subdomains") or [])
        hostname = data.get("hostname")
        if hostname:
            candidates.append(hostname)
        for value in candidates:
            if not isinstance(value, str) or value in seen:
                continue
            try:
                ioc_type = detect_type(value)
            except ValueError:
                continue
            seen.add(value)
            pivots.append(Pivot(value=value, type=ioc_type, origin=subject))
    return pivots
