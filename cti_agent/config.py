from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Settings:
    cache_path: Path = Path("data/cache/cache.db")
    reports_dir: Path = Path("reports")
    otx_api_key: str = ""
    urlscan_api_key: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            cache_path=Path(os.getenv("CTI_CACHE_PATH", "data/cache/cache.db")),
            reports_dir=Path(os.getenv("CTI_REPORTS_DIR", "reports")),
            otx_api_key=os.getenv("OTX_API_KEY", ""),
            urlscan_api_key=os.getenv("URLSCAN_API_KEY", ""),
        )
