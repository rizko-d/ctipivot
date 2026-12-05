from __future__ import annotations

import json
import uuid
from pathlib import Path

from .models import IOC, IOCType, Report

_PATTERN_OBJECTS = {
    IOCType.IPV4: "ipv4-addr",
    IOCType.IPV6: "ipv6-addr",
    IOCType.DOMAIN: "domain-name",
    IOCType.URL: "url",
    IOCType.EMAIL: "email-addr",
}


def indicator_pattern(ioc: IOC) -> str:
    if ioc.type in _PATTERN_OBJECTS:
        return f"[{_PATTERN_OBJECTS[ioc.type]}:value = '{ioc.value}']"
    if ioc.type == IOCType.HASH_MD5:
        return f"[file:hashes.'MD5' = '{ioc.value}']"
    if ioc.type == IOCType.HASH_SHA1:
        return f"[file:hashes.'SHA-1' = '{ioc.value}']"
    if ioc.type == IOCType.HASH_SHA256:
        return f"[file:hashes.'SHA-256' = '{ioc.value}']"
    return f"[vulnerability:external_references.external_id = '{ioc.value}']"


def _stable_id(prefix: str, seed: str) -> str:
    return f"{prefix}--{uuid.uuid5(uuid.NAMESPACE_URL, f'ctipivot:{seed}')}"


def to_stix_bundle(report: Report) -> dict:
    created = report.generated_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    indicator_id = _stable_id("indicator", report.ioc.value)
    indicator = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": created,
        "modified": created,
        "name": f"CTI brief for {report.ioc.value}",
        "description": report.summary,
        "pattern": indicator_pattern(report.ioc),
        "pattern_type": "stix",
        "valid_from": created,
        "indicator_types": ["unknown"],
    }
    objects = [indicator]
    for index, claim in enumerate(report.claims, start=1):
        objects.append(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": _stable_id("note", f"{report.ioc.value}:{index}"),
                "created": created,
                "modified": created,
                "abstract": f"Claim (confidence {claim.confidence:.0f}/100)",
                "content": claim.text,
                "object_refs": [indicator_id],
            }
        )
    return {
        "type": "bundle",
        "id": _stable_id("bundle", report.ioc.value),
        "objects": objects,
    }


def write_stix(report: Report, out_dir: Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = report.ioc.value.replace("\\", "_").replace("/", "_").replace(":", "_")
    path = out_dir / f"brief-{safe}.stix.json"
    path.write_text(json.dumps(to_stix_bundle(report), indent=2), encoding="utf-8")
    return path
