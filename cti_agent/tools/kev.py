from __future__ import annotations

import json
import urllib.request

from ..models import IOC, IOCType
from .base import Tool, make_evidence

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KEVTool(Tool):
    name = "kev"
    source = "CISA Known Exploited Vulnerabilities"
    reliability = "A"
    supported_types = (IOCType.CVE,)

    def fetch(self, ioc: IOC) -> list:
        feed = self._load_feed()
        entry = next(
            (
                item
                for item in feed.get("vulnerabilities", [])
                if item.get("cveID", "").upper() == ioc.value.upper()
            ),
            None,
        )
        if entry is None:
            return []
        hint = (
            f"{ioc.value} is in CISA KEV: {entry.get('vulnerabilityName', 'n/a')} "
            f"(added {entry.get('dateAdded', 'n/a')})"
        )
        return [
            make_evidence(
                self.source,
                "kev_listing",
                entry,
                self.reliability,
                claim_hint=hint,
                topic="exploitation",
            )
        ]

    def _load_feed(self) -> dict:
        with urllib.request.urlopen(KEV_URL, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
