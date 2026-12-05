from __future__ import annotations

import json
import urllib.parse
import urllib.request

from ..models import IOC, IOCType
from .base import Tool, make_evidence

GEOIP_URL = (
    "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,as,isp,org,hosting,proxy"
)


def parse_geoip(payload: dict) -> dict:
    if payload.get("status") != "success":
        return {}
    return {
        "country": payload.get("country"),
        "country_code": payload.get("countryCode"),
        "asn": payload.get("as"),
        "isp": payload.get("isp"),
        "org": payload.get("org"),
        "hosting": payload.get("hosting", False),
        "proxy": payload.get("proxy", False),
    }


class GeoIPTool(Tool):
    name = "geoip"
    source = "ip-api.com GeoIP/ASN"
    reliability = "D"
    supported_types = (IOCType.IPV4,)

    def fetch(self, ioc: IOC) -> list:
        url = GEOIP_URL.format(ip=urllib.parse.quote(ioc.value, safe=""))
        with urllib.request.urlopen(url, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        record = parse_geoip(payload)
        if not record:
            return []
        flags = []
        if record.get("hosting"):
            flags.append("hosting provider")
        if record.get("proxy"):
            flags.append("proxy/VPN")
        suffix = f" ({', '.join(flags)})" if flags else ""
        hint = f"{ioc.value} is hosted in {record['country']} on {record['asn']}{suffix}"
        return [
            make_evidence(
                self.source,
                "geoip_context",
                record,
                self.reliability,
                claim_hint=hint,
                topic="infrastructure_context",
            )
        ]
