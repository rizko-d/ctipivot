from __future__ import annotations

import json
import os
import urllib.request

from ..models import IOC, IOCType
from .base import Tool, ToolNotConfigured, make_evidence

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
USER_AGENT = "ctipivot/0.1 (CTI research agent)"


def parse_response(payload: dict) -> list[dict]:
    if payload.get("query_status") != "ok":
        return []
    entries = []
    for item in payload.get("data") or []:
        entries.append(
            {
                "id": item.get("id"),
                "malware": item.get("malware_printable") or item.get("malware") or "unknown",
                "confidence_level": item.get("confidence_level"),
                "first_seen": item.get("first_seen_utc"),
                "ioc_type": item.get("ioc_type"),
            }
        )
    return entries


class AbuseCHTool(Tool):
    name = "abusech"
    source = "abuse.ch ThreatFox"
    reliability = "B"
    supported_types = (
        IOCType.IPV4,
        IOCType.DOMAIN,
        IOCType.URL,
        IOCType.HASH_MD5,
        IOCType.HASH_SHA256,
    )

    def fetch(self, ioc: IOC) -> list:
        auth_key = os.getenv("ABUSECH_AUTH_KEY", "")
        if not auth_key:
            raise ToolNotConfigured("get a free Auth-Key at https://auth.abuse.ch and set ABUSECH_AUTH_KEY")
        body = json.dumps({"query": "search_ioc", "search_term": ioc.value}).encode("utf-8")
        request = urllib.request.Request(
            THREATFOX_URL,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
                "Auth-Key": auth_key,
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        entries = parse_response(payload)
        if not entries:
            return []
        top = entries[0]
        hint = (
            f"ThreatFox lists {ioc.value} as {top['malware']} C2 infrastructure "
            f"(confidence {top['confidence_level']}%, first seen {top['first_seen']})"
        )
        return [
            make_evidence(
                self.source,
                "threatfox_listing",
                {"matches": len(entries), "entries": entries[:5]},
                self.reliability,
                claim_hint=hint,
                topic="threat_intel",
            )
        ]
