from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

from .models import Evidence

DEFAULT_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack.json"
)
DEFAULT_CACHE_PATH = Path("data/cache/enterprise-attack.json")


def _variants(name: str) -> set[str]:
    base = re.sub(r"[._\-]+", " ", name.strip().lower())
    base = re.sub(r"\s+", " ", base).strip()
    variants = {base, base.replace(" ", "")}
    for prefix in ("win ", "win32 ", "win64 ", "w32 ", "w64 "):
        if base.startswith(prefix):
            stripped = base[len(prefix):]
            variants |= {stripped, stripped.replace(" ", "")}
    return {variant for variant in variants if variant}


def extract_malware_names(evidence: list[Evidence]) -> list[str]:
    names: set[str] = set()
    for item in evidence:
        data = item.data or {}
        for family in data.get("malware_families") or []:
            if isinstance(family, str):
                names.add(family)
        malware = data.get("malware")
        if isinstance(malware, str) and malware and malware != "unknown":
            names.add(malware)
        for entry in data.get("entries") or []:
            if isinstance(entry, dict) and entry.get("malware"):
                names.add(entry["malware"])
    return sorted(names)[:5]


class AttackMapper:
    def __init__(self, bundle_path: Path | None = None) -> None:
        self.bundle_path = Path(bundle_path) if bundle_path else None
        self._index: dict[str, list[dict]] = {}

    def load(self) -> bool:
        path = self._bundle_path()
        if path is None:
            return False
        try:
            bundle = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        self._index = self._build_index(bundle)
        return bool(self._index)

    def lookup(self, name: str) -> list[dict]:
        for variant in _variants(name):
            if variant in self._index:
                return self._index[variant]
        return []

    def _bundle_path(self) -> Path | None:
        if self.bundle_path is not None:
            return self.bundle_path if self.bundle_path.exists() else None
        env_path = os.getenv("CTI_ATTACK_STIX_PATH", "")
        if env_path:
            path = Path(env_path)
            return path if path.exists() else None
        if DEFAULT_CACHE_PATH.exists():
            return DEFAULT_CACHE_PATH
        return self._download()

    def _download(self) -> Path | None:
        try:
            DEFAULT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(DEFAULT_ATTACK_URL, timeout=300) as resp:
                payload = resp.read()
            DEFAULT_CACHE_PATH.write_bytes(payload)
            return DEFAULT_CACHE_PATH
        except (OSError, urllib.error.URLError):
            return None

    @staticmethod
    def _build_index(bundle: dict) -> dict[str, list[dict]]:
        objects = bundle.get("objects") or []
        techniques: dict[str, dict] = {}
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            ext_id = ""
            for ref in obj.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = ref["external_id"]
                    break
            techniques[obj.get("id", "")] = {"technique_id": ext_id, "name": obj.get("name", "")}
        uses: dict[str, list[str]] = {}
        for obj in objects:
            if obj.get("type") == "relationship" and obj.get("relationship_type") == "uses":
                uses.setdefault(obj.get("source_ref", ""), []).append(obj.get("target_ref", ""))
        index: dict[str, list[dict]] = {}
        for obj in objects:
            if obj.get("type") in ("malware", "tool", "intrusion-set") and obj.get("name"):
                refs = [
                    techniques[target]
                    for target in uses.get(obj.get("id", ""), [])
                    if target in techniques
                ]
                if not refs:
                    continue
                for variant in _variants(obj["name"]):
                    index.setdefault(variant, refs)
        return index
