from __future__ import annotations

import json
import urllib.parse
import urllib.request

from ..models import IOC, IOCType
from .base import Tool, make_evidence

CRTSH_URL = "https://crt.sh/?q={domain}&output=json"
MAX_ENTRIES = 200


def parse_crtsh(entries: list[dict], domain: str) -> dict:
    subdomains: set[str] = set()
    issuers: set[str] = set()
    latest = ""
    for entry in entries[:MAX_ENTRIES]:
        issuer = entry.get("issuer_name") or ""
        if issuer:
            issuers.add(issuer)
        for name in (entry.get("name_value") or "").split("\n"):
            name = name.strip().lstrip("*.").lower()
            if name and name != domain and name.endswith("." + domain):
                subdomains.add(name)
        not_before = entry.get("not_before") or ""
        if not_before > latest:
            latest = not_before
    return {
        "certificate_count": min(len(entries), MAX_ENTRIES),
        "issuer_count": len(issuers),
        "subdomain_count": len(subdomains),
        "sample_subdomains": sorted(subdomains)[:10],
        "latest_issued": latest,
    }


class CertTransparencyTool(Tool):
    name = "crtsh"
    source = "crt.sh certificate transparency"
    reliability = "C"
    supported_types = (IOCType.DOMAIN,)

    def fetch(self, ioc: IOC) -> list:
        url = CRTSH_URL.format(domain=urllib.parse.quote(ioc.value, safe=""))
        with urllib.request.urlopen(url, timeout=60) as resp:
            entries = json.loads(resp.read().decode("utf-8"))
        if not isinstance(entries, list) or not entries:
            return []
        record = parse_crtsh(entries, ioc.value)
        hint = (
            f"{record['certificate_count']} certificates observed for {ioc.value} "
            f"covering {record['subdomain_count']} distinct subdomains "
            f"from {record['issuer_count']} issuer(s)"
        )
        return [
            make_evidence(
                self.source,
                "ct_log_context",
                record,
                self.reliability,
                claim_hint=hint,
                topic="infrastructure_context",
            )
        ]
