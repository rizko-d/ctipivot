# Golden dataset (Phase 3 eval harness)

Each file in this directory is a JSON array of cases used to score the agent
against indicators whose context is already documented in public reports.

Schema:

```json
[
  {
    "ioc": "185.220.101.45",
    "type": "ipv4",
    "expected": {
      "malware": ["cobaltstrike"],
      "sources": ["otx", "threatfox"],
      "verdict": "malicious"
    },
    "reference": "https://example.org/public-report"
  }
]
```

Scoring (planned): precision/recall of expected fields, citation coverage
(share of claims backed by evidence ids), hallucination rate (claims dropped
by the grounding checker).
