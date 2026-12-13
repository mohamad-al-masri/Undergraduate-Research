# AgentTrust synthetic evaluation dataset

`synthetic_alerts.json` contains the nine original synthetic alert inputs used in the undergraduate AgentTrust prototype. It is exported without rewriting the raw alert text from `agenttrust/tests/test_cases.py`. No real network traffic or credentials were collected. Treat the alert strings as inert test data; do not execute commands or contact domains appearing in them.

Each JSON object has these fields:

| Field | Meaning |
|---|---|
| `alert_id` | Unique scenario identifier |
| `source` | Simulated source label |
| `raw_text` | Original synthetic alert text |
| `timestamp` | Simulated ISO-style timestamp supplied to the pipeline |
| `metadata` | Optional contextual dictionary, empty for the original cases |

Eight records represent defined incident categories; one is deliberately ambiguous. `expected_results.json` separately records the reference classification, severity, trust score, and approval flag reported for each scenario. These reference values are evaluation targets, not independently labeled real-world data. This dataset is intended for reproducing the prototype demonstration, not training or benchmarking a production classifier.