from __future__ import annotations

import socket

from ..models import IOC, IOCType
from .base import Tool, make_evidence


class DnsLookupTool(Tool):
    name = "dns"
    source = "Active DNS resolution"
    reliability = "D"
    supported_types = (IOCType.DOMAIN,)

    def fetch(self, ioc: IOC) -> list:
        addresses = sorted({info[4][0] for info in socket.getaddrinfo(ioc.value, None)})
        hint = f"{ioc.value} resolves to {', '.join(addresses)}"
        return [
            make_evidence(
                self.source,
                "dns_a",
                {"addresses": addresses},
                self.reliability,
                claim_hint=hint,
                topic="infrastructure_context",
            )
        ]
