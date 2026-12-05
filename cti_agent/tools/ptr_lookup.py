from __future__ import annotations

import socket

from ..models import IOC, IOCType
from .base import Tool, make_evidence


class ReverseDnsTool(Tool):
    name = "ptr"
    source = "Reverse DNS (PTR)"
    reliability = "D"
    supported_types = (IOCType.IPV4,)

    def fetch(self, ioc: IOC) -> list:
        try:
            hostname, _, _ = socket.gethostbyaddr(ioc.value)
        except (socket.herror, socket.gaierror, OSError):
            return []
        if not hostname or hostname == ioc.value:
            return []
        hint = f"PTR record for {ioc.value} points to {hostname}"
        return [
            make_evidence(
                self.source,
                "ptr_hostname",
                {"hostname": hostname},
                self.reliability,
                claim_hint=hint,
                topic="infrastructure_context",
            )
        ]
