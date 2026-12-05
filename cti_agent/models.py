from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    CVE = "cve"


@dataclass
class IOC:
    value: str
    type: IOCType
    raw: str


@dataclass
class Evidence:
    id: str
    source: str
    kind: str
    data: dict
    retrieved_at: datetime
    reliability: str
    direct: bool = True
    claim_hint: str = ""
    topic: str = ""
    subject: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source": self.source,
            "kind": self.kind,
            "data": self.data,
            "retrieved_at": self.retrieved_at.isoformat(),
            "reliability": self.reliability,
            "direct": self.direct,
            "claim_hint": self.claim_hint,
            "topic": self.topic,
            "subject": self.subject,
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "Evidence":
        item = dict(payload)
        item["retrieved_at"] = datetime.fromisoformat(item["retrieved_at"])
        return cls(**item)


@dataclass
class Claim:
    text: str
    evidence_ids: list[str]
    confidence: float = 0.0
    breakdown: dict = field(default_factory=dict)


@dataclass
class Report:
    ioc: IOC
    generated_at: datetime
    summary: str
    claims: list[Claim]
    evidence: list[Evidence]
    tool_errors: list[str] = field(default_factory=list)
    demo_mode: bool = False
    grounding_dropped: int = 0
    graph_edges: list[list[str]] = field(default_factory=list)
    cluster_nodes: list[str] = field(default_factory=list)
    watch_diff: dict | None = None

    def to_dict(self) -> dict:
        return {
            "ioc": {"value": self.ioc.value, "type": self.ioc.type.value, "raw": self.ioc.raw},
            "generated_at": self.generated_at.isoformat(),
            "demo_mode": self.demo_mode,
            "summary": self.summary,
            "claims": [
                {
                    "text": claim.text,
                    "confidence": round(claim.confidence, 1),
                    "breakdown": claim.breakdown,
                    "evidence_ids": claim.evidence_ids,
                }
                for claim in self.claims
            ],
            "evidence": [item.to_dict() for item in self.evidence],
            "tool_errors": self.tool_errors,
            "grounding_dropped": self.grounding_dropped,
            "graph_edges": [list(edge) for edge in self.graph_edges],
            "cluster_nodes": self.cluster_nodes,
            "watch_diff": self.watch_diff,
        }
