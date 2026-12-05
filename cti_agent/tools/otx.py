from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

from ..models import IOC, IOCType
from .base import Tool, ToolNotConfigured, make_evidence

OTX_URL = "https://api.otx.alienvault.com/api/v2/indicators/{otype}/{value}/general"
_TYPE_MAP = {
    IOCType.IPV4: "IPv4",
    IOCType.IPV6: "IPv6",
    IOCType.DOMAIN: "domain",
    IOCType.URL: "url",
    IOCType.EMAIL: "email",
    IOCType.HASH_MD5: "file",
    IOCType.HASH_SHA1: "file",
    IOCType.HASH_SHA256: "file",
}


def parse_general(payload: dict) -> dict:
    pulse_info = payload.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") or []
    names = [pulse.get("name", "") for pulse in pulses][:5]
    tags = sorted({tag for pulse in pulses for tag in (pulse.get("tags") or [])})[:10]
    families = sorted(
        {
            item.get("family", "")
            for item in (payload.get("malware") or [])
            if isinstance(item, dict) and item.get("family")
        }
    )
    return {
        "pulse_count": len(pulses),
        "pulse_names": names,
        "tags": tags,
        "malware_families": families,
    }


class OTXTool(Tool):
    name = "otx"
    source = "AlienVault OTX"
    reliability = "B"
    supported_types = tuple(_TYPE_MAP)

    def fetch(self, ioc: IOC) -> list:
        api_key = os.getenv("OTX_API_KEY", "")
        if not api_key:
            raise ToolNotConfigured("set OTX_API_KEY")
        url = OTX_URL.format(otype=_TYPE_MAP[ioc.type], value=urllib.parse.quote(ioc.value, safe=""))
        request = urllib.request.Request(url, headers={"X-OTX-API-KEY": api_key})
        try:
            with urllib.request.urlopen(request, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return []
            raise
        context = parse_general(payload)
        if context["pulse_count"] == 0:
            return []
        tags = f", tags: {', '.join(context['tags'])}" if context["tags"] else ""
        families = (
            f", malware families: {', '.join(context['malware_families'])}"
            if context["malware_families"]
            else ""
        )
        hint = f"{ioc.value} appears in {context['pulse_count']} OTX pulses{tags}{families}"
        return [
            make_evidence(
                self.source,
                "otx_pulses",
                context,
                self.reliability,
                claim_hint=hint,
                topic="threat_intel",
            )
        ]
