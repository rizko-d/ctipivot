from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .models import Evidence, IOC, IOCType


def build_demo_evidence(ioc: IOC) -> list[Evidence]:
    now = datetime.now(timezone.utc)
    if ioc.type == IOCType.CVE:
        return [
            _ev(
                "CISA KEV (mock)", "kev_listing", "exploitation",
                {"cveID": ioc.value, "dateAdded": "2026-06-02", "vulnerabilityName": "Mock: affected product RCE"},
                "A", f"{ioc.value} is listed in CISA KEV (added 2026-06-02)",
                now - timedelta(days=3),
            ),
            _ev(
                "EPSS (mock)", "epss_score", "exploitation",
                {"score": 0.91, "percentile": 0.99},
                "C", f"EPSS estimates 91% exploitation probability for {ioc.value}",
                now - timedelta(days=1),
            ),
        ]
    return [
        _ev(
            "AlienVault OTX (mock)", "pulse_membership", "malicious_infrastructure",
            {"pulses": ["Mock pulse: ransomware infrastructure 2026-01", "Mock pulse: credential harvesting"]},
            "B", f"{ioc.value} appears in 2 OTX pulses tagged ransomware / credential-harvesting",
            now - timedelta(days=5),
        ),
        _ev(
            "ThreatFox (mock)", "malware_c2", "malicious_infrastructure",
            {"malware": "win.cobaltstrike", "confidence_level": 75},
            "B", f"ThreatFox lists {ioc.value} as Cobalt Strike C2 infrastructure",
            now - timedelta(days=12),
        ),
        _ev(
            "WHOIS/RDAP (mock)", "domain_registration", "infrastructure_context",
            {"created": "2026-11-30", "registrar": "privacy service"},
            "C", f"Registration record for {ioc.value} shows a young domain created 2026-11-30 behind a privacy service",
            now - timedelta(days=2),
        ),
        _ev(
            "GeoIP/ASN (mock)", "hosting_context", "infrastructure_context",
            {"country": "NL", "asn": "AS208023", "provider": "mock bulletproof hosting"},
            "D", f"Hosting context for {ioc.value}: NL, AS208023 (commonly abused provider)",
            now - timedelta(days=2), direct=False,
        ),
    ]


def _ev(
    source: str,
    kind: str,
    topic: str,
    data: dict,
    reliability: str,
    claim_hint: str,
    retrieved_at: datetime,
    direct: bool = True,
) -> Evidence:
    return Evidence(
        id="",
        source=source,
        kind=kind,
        data=data,
        retrieved_at=retrieved_at,
        reliability=reliability,
        direct=direct,
        claim_hint=claim_hint,
        topic=topic,
    )
