from __future__ import annotations

import json
import sys

from .agent import CTIAnalystAgent
from .report import to_markdown

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "ctipivot", "version": "0.1.0"}

TOOL_DEFINITION = {
    "name": "investigate_ioc",
    "description": (
        "Investigate an indicator (IP, domain, URL, hash, email or CVE) and return a "
        "cited, confidence-scored CTI brief. Set demo=true for offline synthetic evidence."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "ioc": {"type": "string", "description": "The indicator to investigate"},
            "demo": {
                "type": "boolean",
                "description": "Use synthetic evidence (no network)",
                "default": False,
            },
            "max_hops": {"type": "integer", "description": "Pivot hops (default 2)", "default": 2},
            "max_pivots": {
                "type": "integer",
                "description": "Pivots explored per hop (default 3)",
                "default": 3,
            },
        },
        "required": ["ioc"],
    },
}


def _result(request_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _call_tool(params: dict) -> dict:
    arguments = params.get("arguments") or {}
    ioc = str(arguments.get("ioc", "")).strip()
    if not ioc:
        return {
            "content": [{"type": "text", "text": "missing required argument: ioc"}],
            "isError": True,
        }
    try:
        agent = CTIAnalystAgent(
            demo=bool(arguments.get("demo", False)),
            use_llm=False,
            max_hops=int(arguments.get("max_hops", 2)),
            max_pivots=int(arguments.get("max_pivots", 3)),
        )
        report = agent.investigate(ioc)
    except ValueError as exc:
        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
    except Exception as exc:
        return {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
    return {"content": [{"type": "text", "text": to_markdown(report)}]}


def handle_message(message: dict) -> dict | None:
    if not isinstance(message, dict) or "method" not in message:
        return _error(None, -32600, "invalid request")
    method = message.get("method", "")
    request_id = message.get("id")
    if request_id is None:
        return None
    params = message.get("params") or {}
    if method == "initialize":
        return _result(
            request_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        )
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": [TOOL_DEFINITION]})
    if method == "tools/call":
        return _result(request_id, _call_tool(params))
    return _error(request_id, -32601, f"method not found: {method}")


def serve(stdin=None, stdout=None) -> int:
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = _error(None, -32768, "parse error")
        else:
            response = handle_message(message)
        if response is None:
            continue
        stdout.write(json.dumps(response) + "\n")
        stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(serve())
