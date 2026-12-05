from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import CTIAnalystAgent
from .models import Report


def _topic(item) -> str:
    return item.topic or item.kind


def _check_topic_present(report: Report, check: dict) -> bool:
    topic = check.get("topic", "")
    return any(_topic(item) == topic for item in report.evidence)


def _check_no_topic(report: Report, check: dict) -> bool:
    topic = check.get("topic", "")
    return all(_topic(item) != topic for item in report.evidence)


def _check_evidence_kind(report: Report, check: dict) -> bool:
    kind = check.get("kind", "")
    return any(item.kind == kind for item in report.evidence)


def _check_evidence_field(report: Report, check: dict) -> bool:
    kind = check.get("kind", "")
    field = check.get("field", "")
    value = check.get("value")
    return any(
        item.kind == kind and (item.data or {}).get(field) == value for item in report.evidence
    )


def _check_min_confidence(report: Report, check: dict) -> bool:
    if not report.claims:
        return False
    return max(claim.confidence for claim in report.claims) >= float(check.get("value", 0))


CHECKS = {
    "topic_present": _check_topic_present,
    "no_topic": _check_no_topic,
    "evidence_kind": _check_evidence_kind,
    "evidence_field": _check_evidence_field,
    "min_confidence": _check_min_confidence,
}


def evaluate_check(report: Report, check: dict) -> bool:
    handler = CHECKS.get(check.get("check", ""))
    if handler is None:
        return False
    return handler(report, check)


def report_metrics(report: Report) -> dict:
    total = len(report.claims) + report.grounding_dropped
    cited = sum(1 for claim in report.claims if claim.evidence_ids)
    citation_coverage = cited / len(report.claims) if report.claims else 1.0
    hallucination_rate = report.grounding_dropped / total if total else 0.0
    return {
        "claims": len(report.claims),
        "grounding_dropped": report.grounding_dropped,
        "citation_coverage": round(citation_coverage, 3),
        "hallucination_rate": round(hallucination_rate, 3),
    }


def evaluate_case(case: dict) -> dict:
    demo = case.get("mode", "demo") == "demo"
    agent = CTIAnalystAgent(demo=demo, use_llm=False, max_hops=0)
    report = agent.investigate(case["ioc"])
    checks = [
        {**check, "passed": evaluate_check(report, check)}
        for check in case.get("expect") or []
    ]
    return {
        "id": case.get("id", case["ioc"]),
        "mode": case.get("mode", "demo"),
        "ioc": case["ioc"],
        "passed": all(item["passed"] for item in checks) if checks else True,
        "checks": checks,
        **report_metrics(report),
    }


def run_eval(cases_path: Path, live: bool = False) -> dict:
    cases = json.loads(Path(cases_path).read_text(encoding="utf-8"))
    selected = [case for case in cases if live or case.get("mode", "demo") == "demo"]
    results = [evaluate_case(case) for case in selected]
    total_checks = sum(len(item["checks"]) for item in results)
    passed_checks = sum(1 for item in results for check in item["checks"] if check["passed"])
    avg_citation = (
        sum(item["citation_coverage"] for item in results) / len(results) if results else 1.0
    )
    avg_hallucination = (
        sum(item["hallucination_rate"] for item in results) / len(results) if results else 0.0
    )
    return {
        "cases": results,
        "summary": {
            "cases": len(results),
            "cases_passed": sum(1 for item in results if item["passed"]),
            "checks": total_checks,
            "checks_passed": passed_checks,
            "recall": round(passed_checks / total_checks, 3) if total_checks else 1.0,
            "citation_coverage": round(avg_citation, 3),
            "hallucination_rate": round(avg_hallucination, 3),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cti-eval", description="Run the golden-dataset evaluation harness."
    )
    parser.add_argument("cases", nargs="?", default="data/golden/cases.json")
    parser.add_argument("--live", action="store_true", help="include live-mode cases (network)")
    parser.add_argument("--out", default=None, help="write the full results JSON here")
    args = parser.parse_args(argv)

    results = run_eval(Path(args.cases), live=args.live)
    for case in results["cases"]:
        status = "PASS" if case["passed"] else "FAIL"
        failed = [check.get("check") for check in case["checks"] if not check["passed"]]
        detail = f" (failed: {failed})" if failed else ""
        print(
            f"[{status}] {case['id']} ({case['mode']}) "
            f"citation={case['citation_coverage']} hallucination={case['hallucination_rate']}{detail}"
        )
    summary = results["summary"]
    print(
        f"Summary: {summary['cases_passed']}/{summary['cases']} cases, "
        f"recall={summary['recall']}, citation_coverage={summary['citation_coverage']}, "
        f"hallucination_rate={summary['hallucination_rate']}"
    )
    if args.out:
        Path(args.out).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0 if summary["cases_passed"] == summary["cases"] else 1


if __name__ == "__main__":
    sys.exit(main())
