from datetime import datetime, timezone

from cti_agent.models import Evidence
from cti_agent.pivots import extract_pivots


def _ev(data, kind="k"):
    return Evidence(
        id="",
        source="s",
        kind=kind,
        data=data,
        retrieved_at=datetime.now(timezone.utc),
        reliability="B",
    )


def test_extract_from_dns_and_crtsh():
    evidence = [
        _ev({"addresses": ["1.2.3.4", "2001:db8::1"]}, "dns_a"),
        _ev({"sample_subdomains": ["www.example.com", "mail.example.com"]}, "ct_log_context"),
    ]
    pivots = extract_pivots(evidence, "example.com")
    values = [pivot.value for pivot in pivots]
    assert "1.2.3.4" in values
    assert "2001:db8::1" in values
    assert "www.example.com" in values
    assert all(pivot.origin == "example.com" for pivot in pivots)


def test_extract_from_ptr_hostname():
    pivots = extract_pivots([_ev({"hostname": "host.example.net"}, "ptr_hostname")], "1.2.3.4")
    assert len(pivots) == 1
    assert pivots[0].value == "host.example.net"
    assert pivots[0].type.value == "domain"


def test_dedup_and_skip_origin():
    evidence = [
        _ev({"addresses": ["1.2.3.4", "1.2.3.4"]}, "dns_a"),
        _ev({"hostname": "1.2.3.4"}, "ptr_hostname"),
    ]
    pivots = extract_pivots(evidence, "1.2.3.4")
    assert pivots == []


def test_skip_invalid_candidates():
    evidence = [_ev({"addresses": ["not an ip"], "sample_subdomains": ["bad domain!"]}, "dns_a")]
    assert extract_pivots(evidence, "example.com") == []
