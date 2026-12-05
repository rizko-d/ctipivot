from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .agent import CTIAnalystAgent
from .config import Settings
from .normalizer import normalize
from .report import write
from .stix_export import write_stix
from .watchlist import diff_snapshots, load_snapshot, save_snapshot, snapshot_from_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cti-agent",
        description="Pivot from a single IOC to a cited, confidence-scored CTI brief.",
    )
    parser.add_argument("ioc", help="indicator: IP, domain, URL, hash, email or CVE")
    parser.add_argument("--demo", action="store_true", help="run with synthetic evidence (no network)")
    parser.add_argument(
        "--no-llm", action="store_true", help="skip LLM narrative synthesis even if API keys are set"
    )
    parser.add_argument("--stix", action="store_true", help="also export the brief as a STIX 2.1 bundle")
    parser.add_argument(
        "--watch", action="store_true", help="save a snapshot and diff against the previous run"
    )
    parser.add_argument(
        "--max-hops", type=int, default=2, help="pivot hops to explore (default 2, 0 disables pivots)"
    )
    parser.add_argument(
        "--max-pivots", type=int, default=3, help="pivots explored per hop (default 3)"
    )
    parser.add_argument("--out", default=None, help="output directory (default: reports/)")
    args = parser.parse_args(argv)

    try:
        ioc = normalize(args.ioc)
    except ValueError as exc:
        parser.error(str(exc))

    settings = Settings.from_env()
    out_dir = Path(args.out) if args.out else settings.reports_dir
    agent = CTIAnalystAgent(
        demo=args.demo,
        use_llm=not args.no_llm,
        max_hops=args.max_hops,
        max_pivots=args.max_pivots,
    )
    report = agent.investigate(ioc.value)

    watch_note = ""
    if args.watch:
        previous = load_snapshot(ioc.value)
        if previous:
            report.watch_diff = diff_snapshots(previous, snapshot_from_report(report))
            watch_note = (
                f"Watch diff : +{len(report.watch_diff['added'])} added, "
                f"-{len(report.watch_diff['removed'])} removed, "
                f"~{len(report.watch_diff['changed'])} confidence changed"
            )

    md_path, json_path = write(report, out_dir)
    stix_path = write_stix(report, out_dir) if args.stix else None
    if args.watch:
        save_snapshot(report)

    print(f"IOC        : {ioc.value} ({ioc.type.value})")
    print(f"Evidence   : {len(report.evidence)} items")
    print(f"Claims     : {len(report.claims)}")
    if report.graph_edges:
        print(f"Pivots     : {len(report.graph_edges)} edges, cluster of {len(report.cluster_nodes)}")
    if watch_note:
        print(watch_note)
    if report.tool_errors:
        print(f"Tool issues: {len(report.tool_errors)}")
        for err in report.tool_errors:
            print(f"  - {err}")
    print(f"Report     : {md_path}")
    print(f"Data       : {json_path}")
    if stix_path:
        print(f"STIX       : {stix_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
