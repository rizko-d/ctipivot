import json
import queue
import subprocess
import sys
import threading
from pathlib import Path

from cti_agent.mcp_server import handle_message

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_handle_initialize():
    response = handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    )
    assert response["result"]["protocolVersion"] == "2024-11-05"
    assert response["result"]["serverInfo"]["name"] == "ctipivot"


def test_handle_notification_returns_none():
    assert handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_handle_unknown_method():
    response = handle_message({"jsonrpc": "2.0", "id": 2, "method": "no/such/method"})
    assert response["error"]["code"] == -32601


def test_handle_tools_list():
    response = handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    tools = response["result"]["tools"]
    assert len(tools) == 1
    assert tools[0]["name"] == "investigate_ioc"


def test_handle_tools_call_demo():
    response = handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "investigate_ioc", "arguments": {"ioc": "185.220.101.45", "demo": True}},
        }
    )
    result = response["result"]
    assert not result.get("isError")
    assert "CTI Brief" in result["content"][0]["text"]


def test_handle_tools_call_invalid_ioc():
    response = handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "investigate_ioc", "arguments": {"ioc": "not an indicator!!"}},
        }
    )
    assert response["result"]["isError"] is True


def _talk_to_server(messages, expected_responses):
    process = subprocess.Popen(
        [sys.executable, "-m", "cti_agent.mcp_server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=str(PROJECT_ROOT),
    )
    lines: queue.Queue = queue.Queue()

    def reader():
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    try:
        for message in messages:
            process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()
        responses = []
        for _ in range(expected_responses):
            item = lines.get(timeout=60)
            if item is None:
                break
            responses.append(json.loads(item))
        return responses
    finally:
        process.kill()


def test_mcp_server_end_to_end():
    responses = _talk_to_server(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "investigate_ioc",
                    "arguments": {"ioc": "185.220.101.45", "demo": True},
                },
            },
        ],
        expected_responses=3,
    )
    assert len(responses) == 3
    assert responses[0]["result"]["serverInfo"]["name"] == "ctipivot"
    assert responses[1]["result"]["tools"][0]["name"] == "investigate_ioc"
    assert "CTI Brief" in responses[2]["result"]["content"][0]["text"]
