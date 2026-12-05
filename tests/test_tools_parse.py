from cti_agent.tools.abusech import parse_response
from cti_agent.tools.cert_transparency import parse_crtsh
from cti_agent.tools.geoip import parse_geoip
from cti_agent.tools.otx import parse_general
from cti_agent.tools.whois_rdap import parse_rdap


def test_parse_otx_general():
    payload = {
        "pulse_info": {
            "pulses": [
                {"name": "P1", "tags": ["ransomware"]},
                {"name": "P2", "tags": ["ransomware", "c2"]},
            ],
            "count": 2,
        },
        "malware": [{"family": "cobaltstrike", "count": 3}],
    }
    context = parse_general(payload)
    assert context["pulse_count"] == 2
    assert context["pulse_names"] == ["P1", "P2"]
    assert context["tags"] == ["c2", "ransomware"]
    assert context["malware_families"] == ["cobaltstrike"]


def test_parse_otx_empty():
    context = parse_general({})
    assert context["pulse_count"] == 0
    assert context["tags"] == []


def test_parse_threatfox_ok():
    payload = {
        "query_status": "ok",
        "data": [
            {
                "id": "1",
                "malware_printable": "win.cobaltstrike",
                "confidence_level": 75,
                "first_seen_utc": "2026-01-01 00:00:00",
                "ioc_type": "ip:port",
            }
        ],
    }
    entries = parse_response(payload)
    assert entries[0]["malware"] == "win.cobaltstrike"
    assert entries[0]["confidence_level"] == 75


def test_parse_threatfox_no_result():
    assert parse_response({"query_status": "no_result"}) == []


def test_parse_rdap():
    payload = {
        "events": [{"eventAction": "registration", "eventDate": "2026-11-30T00:00:00Z"}],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [["version", {}, "text", "4.0"], ["fn", {}, "text", "Mock Registrar"]],
                ],
            }
        ],
        "status": ["client hold"],
    }
    record = parse_rdap(payload)
    assert record["registered"] == "2026-11-30T00:00:00Z"
    assert record["registrar"] == "Mock Registrar"
    assert record["status"] == ["client hold"]


def test_parse_rdap_empty():
    record = parse_rdap({})
    assert record["registered"] is None
    assert record["registrar"] == ""


def test_parse_geoip_success():
    payload = {
        "status": "success",
        "country": "United States",
        "countryCode": "US",
        "as": "AS15169 mock",
        "isp": "Mock ISP",
        "org": "Mock Org",
        "hosting": True,
        "proxy": False,
    }
    record = parse_geoip(payload)
    assert record["country"] == "United States"
    assert record["country_code"] == "US"
    assert record["hosting"] is True


def test_parse_geoip_failure():
    assert parse_geoip({"status": "fail"}) == {}


def test_parse_crtsh():
    entries = [
        {
            "issuer_name": "C=US, O=Let's Encrypt",
            "name_value": "example.com\nwww.example.com",
            "not_before": "2026-01-01T00:00:00",
        },
        {
            "issuer_name": "C=US, O=Let's Encrypt",
            "name_value": "*.example.com",
            "not_before": "2026-02-01T00:00:00",
        },
    ]
    record = parse_crtsh(entries, "example.com")
    assert record["certificate_count"] == 2
    assert record["subdomain_count"] == 1
    assert record["sample_subdomains"] == ["www.example.com"]
    assert record["latest_issued"] == "2026-02-01T00:00:00"
