from __future__ import annotations

import json
import sqlite3
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path

from ..models import Evidence, IOC, IOCType

DEFAULT_TTL_SECONDS = 24 * 3600


class ToolNotConfigured(Exception):
    """Raised when a tool needs credentials that are not present in the environment."""


class Cache:
    def __init__(self, path: Path, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        self.path = Path(path)
        self.ttl_seconds = ttl_seconds
        self._enabled = True
        self._conn: sqlite3.Connection | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.path)
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, payload TEXT, expires_at REAL)"
            )
            self._conn.commit()
        except sqlite3.Error:
            self._enabled = False

    def get(self, key: str) -> list[dict] | None:
        if not self._enabled or self._conn is None:
            return None
        try:
            row = self._conn.execute(
                "SELECT payload, expires_at FROM cache WHERE key = ?", (key,)
            ).fetchone()
        except sqlite3.Error:
            return None
        if row is None or row[1] < time.time():
            return None
        return json.loads(row[0])

    def set(self, key: str, payload: list[dict]) -> None:
        if not self._enabled or self._conn is None:
            return
        try:
            self._conn.execute(
                "INSERT OR REPLACE INTO cache (key, payload, expires_at) VALUES (?, ?, ?)",
                (key, json.dumps(payload), time.time() + self.ttl_seconds),
            )
            self._conn.commit()
        except sqlite3.Error:
            pass


class Tool(ABC):
    name: str = "tool"
    source: str = "unknown"
    reliability: str = "E"
    supported_types: tuple[IOCType, ...] = ()

    def run(self, ioc: IOC, cache: Cache | None = None) -> list[Evidence]:
        key = f"{self.name}:{ioc.type.value}:{ioc.value}"
        if cache is not None:
            hit = cache.get(key)
            if hit is not None:
                return [Evidence.from_dict(item) for item in hit]
        items = self.fetch(ioc)
        if cache is not None:
            cache.set(key, [item.to_dict() for item in items])
        return items

    @abstractmethod
    def fetch(self, ioc: IOC) -> list[Evidence]:
        raise NotImplementedError


def make_evidence(
    source: str,
    kind: str,
    data: dict,
    reliability: str,
    claim_hint: str = "",
    direct: bool = True,
    topic: str = "",
    subject: str = "",
) -> Evidence:
    return Evidence(
        id="",
        source=source,
        kind=kind,
        data=data,
        retrieved_at=datetime.now(timezone.utc),
        reliability=reliability,
        direct=direct,
        claim_hint=claim_hint,
        topic=topic,
        subject=subject,
    )
