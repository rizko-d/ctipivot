import pytest

from cti_agent.models import IOCType
from cti_agent.normalizer import detect_type, normalize, refang


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8.8.8.8", IOCType.IPV4),
        ("2001:db8::1", IOCType.IPV6),
        ("example.com", IOCType.DOMAIN),
        ("https://example.com/login", IOCType.URL),
        ("user@example.com", IOCType.EMAIL),
        ("44d88612fea8a8f36de82e1278abb02f", IOCType.HASH_MD5),
        ("a9993e364706816aba3e25717850c26c9cd0d89d", IOCType.HASH_SHA1),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", IOCType.HASH_SHA256),
        ("CVE-2024-3400", IOCType.CVE),
        ("cve-2021-44228", IOCType.CVE),
    ],
)
def test_detect_type(raw, expected):
    assert detect_type(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example[.]com", "example.com"),
        ("example(.)com", "example.com"),
        ("hxxp://example.com", "http://example.com"),
        ("hXXps://example.com", "https://example.com"),
        ("user[at]example.com", "user@example.com"),
        ("user[@]example.com", "user@example.com"),
    ],
)
def test_refang(raw, expected):
    assert refang(raw) == expected


def test_normalize_refangs_before_detection():
    ioc = normalize("example[.]com")
    assert ioc.value == "example.com"
    assert ioc.type == IOCType.DOMAIN
    assert ioc.raw == "example[.]com"


def test_normalize_rejects_garbage():
    with pytest.raises(ValueError):
        normalize("not an indicator!!")
