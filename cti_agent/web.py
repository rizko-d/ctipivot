from __future__ import annotations

import argparse
import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .agent import CTIAnalystAgent
from .report import to_markdown
from .tools.base import Cache

STATIC_DIR = Path(__file__).parent / "static"
DEFAULT_CACHE_PATH = Path("data/cache/cache.db")


class InvestigateRequest(BaseModel):
    ioc: str
    demo: bool = False
    use_llm: bool = False
    max_hops: int = 2
    max_pivots: int = 3


def create_app() -> FastAPI:
    app = FastAPI(
        title="ctipivot",
        description="Pivot from a single IOC to a cited, confidence-scored CTI brief.",
        version="0.1.0",
    )

    @app.get("/")
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/investigate")
    def investigate(request: InvestigateRequest):
        ioc_value = request.ioc.strip()
        if not ioc_value:
            raise HTTPException(status_code=400, detail="missing ioc")
        try:
            agent = CTIAnalystAgent(
                demo=request.demo,
                use_llm=request.use_llm,
                max_hops=request.max_hops,
                max_pivots=request.max_pivots,
                cache=Cache(DEFAULT_CACHE_PATH),
            )
            report = agent.investigate(ioc_value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"{type(exc).__name__}: {exc}")
        return {"report": report.to_dict(), "markdown": to_markdown(report)}

    return app


app = create_app()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cti-web", description="Run the ctipivot web UI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
