from __future__ import annotations

import json
import urllib.request
from datetime import datetime, timezone

from ..models import IOC, IOCType
from .base import Tool, make_evidence

RDAP_URL = "https://rdap.org/domain/{domain}"


def parse_rdap(payload: dict) -> dict:
    events = {
        event.get("eventAction"): event.get("eventDate")
        for event in (payload.get("events") or [])
        if event.get("eventAction")
    }
    registrar = ""
    for entity in payload.get("entities") or []:
        if "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray") or []
            fields = vcard[1] if len(vcard) > 1 and isinstance(vcard[1], list) else []
            for field in fields:
                if isinstance(field, list) and field and field[0] == "fn":
                    registrar = field[3] if len(field) > 3 else ""
    return {
        "registered": events.get("registration"),
        "expiration": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "registrar": registrar,
        "status": payload.get("status") or [],
    }


def _parse_date(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class RDAPTool(Tool):
    name = "rdap"
    source = "RDAP registration data"
    reliability = "C"
    supported_types = (IOCType.DOMAIN,)

    def fetch(self, ioc: IOC) -> list:
        request = urllib.request.Request(
            RDAP_URL.format(domain=ioc.value), headers={"Accept": "application/rdap+json"}
        )
        with urllib.request.urlopen(request, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        record = parse_rdap(payload)
        if not record.get("registered"):
            return []
        hint = (
            f"Registration record for {ioc.value}: created {record['registered']} "
            f"via {record['registrar'] or 'unknown registrar'}"
        )
        try:
            age_days = (datetime.now(timezone.utc) - _parse_date(record["registered"])).days
            if age_days <= 90:
                hint += f" (young domain, {age_days} days old)"
        except ValueError:
            pass
        return [
            make_evidence(
                self.source,
                "rdap_registration",
                record,
                self.reliability,
                claim_hint=hint,
                topic="infrastructure_context",
            )
        ]
