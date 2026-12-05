from __future__ import annotations

import json
from pathlib import Path

from .models import Report


def to_markdown(report: Report) -> str:
    lines: list[str] = []
    mode = "DEMO (synthetic evidence)" if report.demo_mode else "live"
    lines.append(f"# CTI Brief: `{report.ioc.value}`")
    lines.append("")
    lines.append(f"- **Type:** {report.ioc.type.value}")
    lines.append(f"- **Generated:** {report.generated_at.isoformat(timespec='seconds')}")
    lines.append(f"- **Mode:** {mode}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(report.summary)
    lines.append("")
    lines.append("## Claims")
    lines.append("")
    lines.append("| Confidence | Claim | Evidence |")
    lines.append("|---:|---|---|")
    for claim in sorted(report.claims, key=lambda c: c.confidence, reverse=True):
        text = claim.text.replace("|", "\\|")
        ids = ", ".join(claim.evidence_ids)
        lines.append(f"| {claim.confidence:.0f} | {text} | {ids} |")
    lines.append("")
    lines.append("## Evidence")
    lines.append("")
    lines.append("| ID | Source | Reliability | Kind | Retrieved |")
    lines.append("|---|---|---|---|---|")
    for item in report.evidence:
        retrieved = item.retrieved_at.isoformat(timespec="seconds")
        lines.append(
            f"| {item.id} | {item.source} | {item.reliability} | {item.kind} | {retrieved} |"
        )
    lines.append("")
    if report.graph_edges:
        lines.append("## Pivot graph")
        lines.append("")
        for src, dst in report.graph_edges:
            lines.append(f"- `{src}` -> `{dst}`")
        lines.append("")
        if report.cluster_nodes:
            members = ", ".join(f"`{node}`" for node in report.cluster_nodes)
            lines.append(f"Cluster members: {members}")
            lines.append("")
    if report.watch_diff:
        added = report.watch_diff.get("added") or []
        removed = report.watch_diff.get("removed") or []
        changed = report.watch_diff.get("changed") or []
        lines.append("## Changes since last run")
        lines.append("")
        lines.append(
            f"Added: {len(added)} | Removed: {len(removed)} | Confidence changed: {len(changed)}"
        )
        lines.append("")
        for text in added[:10]:
            lines.append(f"- (+) {text}")
        for text in removed[:10]:
            lines.append(f"- (-) {text}")
        for item in changed[:10]:
            lines.append(f"- (~) {item['text']} ({item['old']} -> {item['new']})")
        lines.append("")
    if report.tool_errors:
        lines.append("## Tool issues")
        lines.append("")
        for err in report.tool_errors:
            lines.append(f"- {err}")
        lines.append("")
    lines.append("---")
    lines.append(
        "_Confidence = 0.5 x reliability x corroboration x recency x directness, scaled 0-100. "
        "Single-source claims cap at 50; each independent corroborating source adds +15% (cap 75)._"
    )
    return "\n".join(lines)


def write(report: Report, out_dir: Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = report.ioc.value.replace("\\", "_").replace("/", "_").replace(":", "_")
    md_path = out_dir / f"brief-{safe}.md"
    json_path = out_dir / f"brief-{safe}.json"
    md_path.write_text(to_markdown(report), encoding="utf-8")
    json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return md_path, json_path
