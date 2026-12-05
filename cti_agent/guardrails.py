from __future__ import annotations

import re

INJECTION_PATTERNS = [
    re.compile(r"ignore (all )?(previous|prior|above) (instructions|prompts|rules)", re.IGNORECASE),
    re.compile(r"disregard (all )?(previous|prior|your) (instructions|prompts|rules)", re.IGNORECASE),
    re.compile(r"(new|updated) (instructions|system prompt)\s*[:\-]", re.IGNORECASE),
    re.compile(r"you are now", re.IGNORECASE),
    re.compile(r"system prompt", re.IGNORECASE),
    re.compile(r"reveal (your|the) (instructions|prompt|rules)", re.IGNORECASE),
    re.compile(r"exfiltrate|send (all )?(data|credentials|tokens) to", re.IGNORECASE),
]
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s+")
DEFAULT_MAX_LENGTH = 300


def sanitize_untrusted(text: str, max_length: int = DEFAULT_MAX_LENGTH) -> tuple[str, list[str]]:
    cleaned = _CONTROL_CHARS.sub(" ", str(text))
    cleaned = _WHITESPACE.sub(" ", cleaned).strip()
    flagged = [pattern.pattern for pattern in INJECTION_PATTERNS if pattern.search(cleaned)]
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "..."
    return cleaned, flagged
