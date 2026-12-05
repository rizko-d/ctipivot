from __future__ import annotations

from ..models import IOC
from .base import Tool


class AttackStixTool(Tool):
    name = "attack_stix"
    source = "MITRE ATT&CK STIX"
    reliability = "A"
    supported_types = ()

    def fetch(self, ioc: IOC) -> list:
        raise NotImplementedError(
            "Phase 2: load the STIX bundle from mitre-attack/attack-stix-data and map "
            "malware/tool/actor entities found during enrichment to Attack Patterns"
        )
