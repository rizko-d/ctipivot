import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind((BASE.replace("http://", ""), 0))
        return sock.getsockname()[1]


def _request(url: str, payload: dict | None = None) -> tuple[int, dict | str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8")
            content_type = response.headers.get("content-type", "")
            parsed = json.loads(body) if "json" in content_type else body
            return response.status, parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(body)
        except json.JSONDecodeError:
            return exc.code, body


def test_web_end_to_end():
    port = _free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "cti_agent.web", "--port", str(port)],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    url = f"{BASE}:{port}"
    try:
        deadline = time.time() + 60
        last_error = "server did not start"
        while time.time() < deadline:
            try:
                status, body = _request(f"{url}/api/health")
                if status == 200:
                    break
            except (urllib.error.URLError, ConnectionError, OSError) as exc:
                last_error = str(exc)
            time.sleep(0.3)
        else:
            raise AssertionError(f"health check never came up: {last_error}")

        status, body = _request(f"{url}/api/health")
        assert status == 200 and body == {"status": "ok"}

        status, body = _request(f"{url}/")
        assert status == 200
        assert "<html" in body.lower() and "ctipivot" in body.lower()

        status, body = _request(
            f"{url}/api/investigate", {"ioc": "185.220.101.45", "demo": True}
        )
        assert status == 200
        assert body["report"]["ioc"]["value"] == "185.220.101.45"
        assert body["report"]["demo_mode"] is True
        assert body["report"]["claims"]
        assert "CTI Brief" in body["markdown"]

        status, body = _request(f"{url}/api/investigate", {"ioc": "not an indicator!!"})
        assert status == 400
        assert "unrecognized indicator" in body["detail"]

        status, body = _request(f"{url}/api/investigate", {"ioc": "   "})
        assert status == 400
    finally:
        process.kill()
