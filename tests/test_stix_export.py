from datetime import datetime, timezone

from cti_agent.models import IOC, IOCType, Claim, Report
from cti_agent.stix_export import indicator_pattern, to_stix_bundle


def _report(ioc_value="1.1.1.1", ioc_type=IOCType.IPV4):
    ioc = IOC(value=ioc_value, type=ioc_type, raw=ioc_value)
    return Report(
        ioc=ioc,
        generated_at=datetime(2026, 12, 5, tzinfo=timezone.utc),
        summary="Short summary.",
        claims=[Claim(text="claim one", evidence_ids=["ev-001"], confidence=47.0)],
        evidence=[],
    )


def test_bundle_structure():
    bundle = to_stix_bundle(_report())
    assert bundle["type"] == "bundle"
    types = [obj["type"] for obj in bundle["objects"]]
    assert types[0] == "indicator"
    assert types.count("note") == 1
    indicator = bundle["objects"][0]
    assert indicator["pattern"] == "[ipv4-addr:value = '1.1.1.1']"
    assert indicator["pattern_type"] == "stix"
    assert indicator["valid_from"] == "2026-12-05T00:00:00Z"
    note = bundle["objects"][1]
    assert note["object_refs"] == [indicator["id"]]
    assert "confidence 47" in note["abstract"]


def test_patterns_per_type():
    assert (
        indicator_pattern(IOC("example.com", IOCType.DOMAIN, "example.com"))
        == "[domain-name:value = 'example.com']"
    )
    assert (
        indicator_pattern(IOC("d41d8cd98f00b204e9800998ecf8427e", IOCType.HASH_MD5, "x"))
        == "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']"
    )
    assert (
        indicator_pattern(IOC("CVE-2021-44228", IOCType.CVE, "x"))
        == "[vulnerability:external_references.external_id = 'CVE-2021-44228']"
    )


def test_deterministic_ids():
    first = to_stix_bundle(_report())
    second = to_stix_bundle(_report())
    assert first["objects"][0]["id"] == second["objects"][0]["id"]
    assert first["id"] == second["id"]
