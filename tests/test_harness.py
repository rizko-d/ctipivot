import json
from datetime import datetime, timezone

from cti_agent.harness import evaluate_case, evaluate_check, report_metrics, run_eval
from cti_agent.models import IOC, IOCType, Claim, Report


def test_run_eval_demo_only(tmp_path):
    cases = [
        {
            "id": "t1",
            "mode": "demo",
            "ioc": "185.220.101.45",
            "expect": [{"check": "topic_present", "topic": "malicious_infrastructure"}],
        },
        {
            "id": "t2",
            "mode": "demo",
            "ioc": "CVE-2024-3400",
            "expect": [{"check": "evidence_kind", "kind": "kev_listing"}],
        },
        {"id": "t3", "mode": "live", "ioc": "1.1.1.1", "expect": []},
    ]
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(cases), encoding="utf-8")
    results = run_eval(path, live=False)
    assert len(results["cases"]) == 2
    assert results["summary"]["cases_passed"] == 2
    assert results["summary"]["recall"] == 1.0


def test_evaluate_check_unknown_check_fails():
    report = evaluate_case({"id": "x", "mode": "demo", "ioc": "CVE-2024-3400", "expect": []})
    assert report["passed"] is True
    assert evaluate_check(report, {"check": "nonexistent"}) is False


def test_report_metrics():
    ioc = IOC(value="1.1.1.1", type=IOCType.IPV4, raw="1.1.1.1")
    report = Report(
        ioc=ioc,
        generated_at=datetime.now(timezone.utc),
        summary="s",
        claims=[Claim(text="a", evidence_ids=["ev-001"], confidence=50.0)],
        evidence=[],
        grounding_dropped=1,
    )
    metrics = report_metrics(report)
    assert metrics["claims"] == 1
    assert metrics["grounding_dropped"] == 1
    assert metrics["citation_coverage"] == 1.0
    assert metrics["hallucination_rate"] == 0.5
