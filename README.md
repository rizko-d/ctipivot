# ctipivot

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Core dependencies](https://img.shields.io/badge/core%20dependencies-0-success)
![Tests](https://github.com/rizko-d/ctipivot/actions/workflows/ci.yml/badge.svg)

An LLM-assisted CTI analyst agent: pivot from a single IOC (IP, domain, URL,
hash, email, CVE) to a cited, confidence-scored threat brief.

Every claim in the output must reference the evidence it is based on. Claims
without evidence are dropped by a grounding checker, not silently trusted.

## Highlights

- **Cited by design** — every claim carries evidence ids; a grounding checker
  drops anything unsupported, so hallucinations are visible, not hidden.
- **Transparent confidence scoring** — Admiralty source reliability x
  corroboration x recency x directness, with the full breakdown per claim.
- **Budgeted 2-hop pivot engine** — resolved IPs, subdomains, and PTR hosts are
  re-enriched automatically; pivot evidence is marked inferred and scores lower.
- **Four interfaces** — CLI, web UI, MCP server (stdlib JSON-RPC), and an
  evaluation harness.
- **Zero-dependency core** — pure standard library; FastAPI/uvicorn are an
  optional extra for the web UI.
- **Measured, not vibes** — a golden-dataset harness tracks recall, citation
  coverage, and hallucination rate, and can gate CI.
- **Prompt-injection aware** — untrusted source text (WHOIS, pulse titles,
  malware strings) is sanitized and flagged, never treated as instructions.

![ctipivot web UI showing a demo brief with claims, confidence scores and evidence](docs/screenshot-web.png)

## Contents

- [Why this design](#why-this-design)
- [Architecture](#architecture)
- [Quickstart](#quickstart)
- [Interfaces](#interfaces)
- [Pivot engine and clustering](#pivot-engine-and-clustering)
- [ATT&CK mapping](#attack-mapping)
- [Confidence score](#confidence-score)
- [STIX export and watchlist](#stix-export-and-watchlist)
- [LLM narrative synthesis](#llm-narrative-synthesis)
- [Prompt-injection guardrails](#prompt-injection-guardrails)
- [Evaluation harness](#evaluation-harness)
- [Data sources](#data-sources)
- [Repo layout](#repo-layout)
- [Roadmap](#roadmap)
- [Security and ethics](#security-and-ethics)
- [License](#license)

## Why this design

- **Deterministic first, LLM second.** Code picks the tools, runs enrichment,
  and scores confidence. The LLM is only used for narrative synthesis, and it
  must cite evidence ids for every factual sentence.
- **Missing data is never treated as safe.** A claim with no verifiable source
  scores low; it is never upgraded on silence.
- **Failures are visible.** A tool that is not configured or fails is recorded
  in the report as a tool issue instead of disappearing.

## Architecture

```
IOC input
   |
   v
[normalizer]  refang + type detection
   |
   v
[tools]       KEV | DNS | PTR | OTX | ThreatFox | RDAP | GeoIP | crt.sh
   |          fan-out with per-tool error capture + SQLite TTL cache
   v
[evidence]    id, source, Admiralty reliability, recency, direct/inferred
   |
   v
[pivot engine]  extract related entities (IPs, subdomains, PTR hosts)
   |            re-enrich up to --max-hops hops, budgeted by --max-pivots;
   |            pivot evidence is marked inferred (directness 0.6)
   v
[attack map]  malware names -> MITRE ATT&CK techniques (STIX bundle, cached)
   |
   v
[claims]      grouped by subject + topic -> corroboration across sources
   |
   v
[confidence]  0.5 x reliability x corroboration x recency x directness
   |
   v
[grounding]   drop claims whose evidence ids do not resolve
   |
   v
[report]      Markdown + JSON; pivot graph + cluster; STIX 2.1 (--stix);
              watchlist diff (--watch); LLM narrative synthesis (optional)
```

## Quickstart

Requires Python 3.10+. The core package has no third-party dependencies.

```bash
git clone https://github.com/rizko-d/ctipivot.git
cd ctipivot
python -m pip install -e ".[dev]"

# offline demo with synthetic evidence (no network)
python -m cti_agent --demo 185.220.101.45
python -m cti_agent --demo CVE-2024-3400

# live mode (keyless tools work out of the box: KEV, DNS, PTR, RDAP, GeoIP, crt.sh;
# OTX and ThreatFox need free keys, see .env.example)
python -m cti_agent example.com
python -m cti_agent 1.1.1.1
python -m cti_agent CVE-2021-44228

# pivot engine, STIX export and watchlist diffing
python -m cti_agent example.com --max-hops 2 --max-pivots 3
python -m cti_agent example.com --stix --watch

# evaluation harness (offline demo cases; add --live for network cases)
python -m cti_agent.harness
python -m cti_agent.harness --live

# tests
python -m pytest
```

Reports are written to `reports/brief-<ioc>.md` and `reports/brief-<ioc>.json`.

## Interfaces

| Interface | Command | Notes |
|---|---|---|
| CLI | `python -m cti_agent <ioc> [flags]` | full feature set |
| Web UI | `python -m cti_agent.web --port 8000` | needs `pip install -e ".[web]"` |
| MCP server | `python -m cti_agent.mcp_server` | for Claude Desktop, Cursor, any MCP client |
| Eval harness | `python -m cti_agent.harness [--live]` | golden-dataset scoring, CI-ready exit code |

### Web UI

A small single-page UI (vanilla JS, no build step): enter an IOC, toggle demo
mode, set the pivot budget, and the brief renders with claims, evidence, and
the pivot graph. Investigations are shareable via URL:
`http://127.0.0.1:8000/?ioc=185.220.101.45&demo=1` auto-runs on load
(`demo=0` switches to live lookups).

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | the UI |
| `/api/health` | GET | liveness check |
| `/api/investigate` | POST | run the agent, returns `{report, markdown}` |
| `/docs` | GET | auto-generated OpenAPI docs |

`fastapi` and `uvicorn` are optional extras (`pip install -e ".[web]"`); the
core package stays dependency-free.

### MCP server

Speaks newline-delimited JSON-RPC 2.0 over stdio (MCP protocol, stdlib only)
and exposes one tool, `investigate_ioc`, which returns the full Markdown brief.
Example client config:

```json
{
  "mcpServers": {
    "ctipivot": {
      "command": "python",
      "args": ["-m", "cti_agent.mcp_server"],
      "cwd": "/path/to/ctipivot"
    }
  }
}
```

LLM synthesis is disabled server-side so responses stay deterministic.

## Pivot engine and clustering

After the first enrichment pass the agent extracts related entities from the
evidence (resolved IPs, certificate-transparency subdomains, PTR hostnames) and
re-enriches them, up to `--max-hops` hops and `--max-pivots` entities per hop.
Pivot evidence is marked as inferred, so its claims score lower via the
directness factor. All entities and edges land in a graph store; the connected
component containing the IOC is reported as the cluster (first version of
campaign clustering).

## ATT&CK mapping

Malware names found in the evidence (OTX families, ThreatFox listings) are
mapped to MITRE ATT&CK techniques through the `mitre-attack/attack-stix-data`
bundle. The bundle is downloaded once to `data/cache/enterprise-attack.json`
(or point `CTI_ATTACK_STIX_PATH` at a local copy). Mapping evidence is marked
inferred and grouped under the `ttp_mapping` topic.

## Confidence score

```
score = 100 x 0.5 x reliability x corroboration x recency x directness
```

| Factor | Range | Notes |
|---|---|---|
| reliability | 0.2 - 1.0 | Admiralty grading of the source (A=1.0 ... F=0.2) |
| corroboration | 1.0 - 1.5 | +15% per independent source confirming the claim |
| recency | 0.2 - 1.0 | 90-day half-life decay |
| directness | 0.6 / 1.0 | inferred (1-hop) vs direct evidence |

Single-source claims therefore cap at 50; fully corroborated claims cap at 75.

## STIX export and watchlist

- `--stix` writes a STIX 2.1 bundle (`indicator` + one `note` per claim) with
  deterministic UUIDv5 ids, ready for ingestion into OpenCTI/MISP.
- `--watch` saves a snapshot per IOC under `data/watchlist-state/` and, on the
  next run, diffs the claims: added, removed, and confidence changes are shown
  in the report and on the console.

## LLM narrative synthesis

Optional. Set `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` (models configurable via
`ANTHROPIC_MODEL` / `OPENAI_MODEL`) and the deterministic summary is replaced by
an LLM-written brief. Guardrails:

- The prompt only receives the grounded claims, never raw tool output.
- Every factual sentence must cite evidence ids; summaries without citations
  get an explicit warning appended.
- Any LLM failure falls back to the deterministic summary and is recorded as a
  tool issue. `--no-llm` disables synthesis entirely.

## Prompt-injection guardrails

WHOIS fields, pulse titles, and malware strings are untrusted text that flows
straight into the claims. `guardrails.py` treats them accordingly:

- control characters are stripped, whitespace collapsed, length capped;
- known injection patterns ("ignore previous instructions", "system prompt",
  "exfiltrate", ...) are flagged and reported as a guardrail issue;
- the LLM system prompt states that all claim text is untrusted data, never
  instructions.

## Evaluation harness

```bash
python -m cti_agent.harness          # offline demo cases
python -m cti_agent.harness --live   # + live cases (network)
```

Cases live in `data/golden/cases.json` with declarative checks
(`topic_present`, `no_topic`, `evidence_kind`, `evidence_field`,
`min_confidence`). The harness reports per-case results plus aggregate
metrics: recall (share of expected checks satisfied), citation coverage
(share of claims backed by evidence ids) and hallucination rate (share of
claims dropped by the grounding checker). Exit code is 1 when any case fails,
so it can gate CI.

## Data sources

| Source | Purpose | Key |
|---|---|---|
| CISA KEV | exploited-in-the-wild CVEs | none |
| Active DNS / PTR | resolution + reverse resolution | none |
| AlienVault OTX | pulses, IOC context | free key (`OTX_API_KEY`) |
| abuse.ch ThreatFox | malware C2/IOC listings | free key (`ABUSECH_AUTH_KEY`, via auth.abuse.ch) |
| RDAP (rdap.org) | registration data | none |
| ip-api.com | GeoIP/ASN (IPv4) | none |
| crt.sh | certificate transparency | none |
| MITRE ATT&CK STIX (`mitre-attack/attack-stix-data`) | TTP mapping | none |

All lookups are read-only against public sources; nothing is scanned or
probed. Results are cached for 24 hours.

## Repo layout

```
ctipivot/
├── cti_agent/
│   ├── agent.py        # investigation loop, pivots, claims, LLM synthesis hook
│   ├── attack_map.py   # ATT&CK STIX bundle loader, index, malware lookup
│   ├── confidence.py   # scoring formula
│   ├── demo.py         # synthetic evidence for offline runs
│   ├── graph.py        # graph store, edges, connected components
│   ├── grounding.py    # drops claims without resolvable evidence
│   ├── guardrails.py   # untrusted-text sanitization + injection flagging
│   ├── harness.py      # golden-dataset evaluation harness
│   ├── mcp_server.py   # MCP stdio server (JSON-RPC 2.0, stdlib only)
│   ├── models.py       # IOC, Evidence, Claim, Report
│   ├── normalizer.py   # refang, type detection
│   ├── pivots.py       # pivot extraction from evidence
│   ├── report.py       # Markdown/JSON rendering
│   ├── stix_export.py  # STIX 2.1 bundle writer
│   ├── watchlist.py    # snapshots + claim diffing
│   ├── web.py          # FastAPI app + mini UI
│   ├── static/         # single-page UI (vanilla JS)
│   ├── cli.py          # python -m cti_agent
│   └── tools/          # one module per data source, Tool ABC + SQLite cache
├── data/golden/        # eval harness cases
├── reports/            # generated briefs
└── tests/
```

## Roadmap

1. **Phase 1 (done):** normalize -> enrich -> claims -> confidence -> grounding
   -> Markdown/JSON report.
2. **Phase 2 (done):** all enrichment tools (KEV, DNS, PTR, OTX, ThreatFox,
   RDAP, GeoIP, crt.sh), 2-hop pivot engine with budget, cluster detection,
   ATT&CK mapping via STIX, STIX 2.1 export, watchlist diffing, LLM synthesis
   with citation guardrails.
3. **Phase 3 (done):** golden-dataset eval harness (recall, citation coverage,
   hallucination rate), prompt-injection guardrails for untrusted source text,
   MCP server interface.

Future ideas: passive DNS pivots, more pivot sources (WHOIS nameservers,
reverse whois), a small dashboard for the pivot graph, scheduled watchlist
runs with alerting.

## Security and ethics

- Demo mode uses clearly labelled synthetic evidence; live mode only performs
  read-only lookups against public sources.
- Point live lookups only at indicators you are authorized to investigate.
- WHOIS fields, threat reports, and malware descriptions are untrusted text:
  the guardrails treat them as data, never as instructions.

## License

[MIT](LICENSE)
