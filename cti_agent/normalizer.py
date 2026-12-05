from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from .models import IOC, IOCType

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_HASH_RE = re.compile(r"^[a-fA-F0-9]+$")
_URL_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_HASH_LENGTHS = {32: IOCType.HASH_MD5, 40: IOCType.HASH_SHA1, 64: IOCType.HASH_SHA256}

_REFANG_TOKENS = [
    (re.compile(r"(?i)hxxp"), "http"),
    (re.compile(r"(?i)\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}"), "."),
    (re.compile(r"(?i)\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|\[@\]|\(@\)"), "@"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"\[:\]"), ":"),
]


def refang(value: str) -> str:
    out = value.strip()
    for pattern, repl in _REFANG_TOKENS:
        out = pattern.sub(repl, out)
    return out


def detect_type(value: str) -> IOCType:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return IOCType.IPV6 if addr.version == 6 else IOCType.IPV4
    if _CVE_RE.match(value):
        return IOCType.CVE
    lowered = value.lower()
    if _HASH_RE.match(lowered) and len(lowered) in _HASH_LENGTHS:
        return _HASH_LENGTHS[len(lowered)]
    if _URL_RE.match(value):
        return IOCType.URL
    if _EMAIL_RE.match(value):
        return IOCType.EMAIL
    if _DOMAIN_RE.match(value):
        return IOCType.DOMAIN
    raise ValueError(f"unrecognized indicator type: {value!r}")


def normalize(raw: str) -> IOC:
    value = refang(raw)
    return IOC(value=value, type=detect_type(value), raw=raw)


def indicator_host(ioc: IOC) -> str | None:
    if ioc.type == IOCType.URL:
        return urlparse(ioc.value).hostname
    if ioc.type in (IOCType.DOMAIN, IOCType.IPV4, IOCType.IPV6):
        return ioc.value
    return None
