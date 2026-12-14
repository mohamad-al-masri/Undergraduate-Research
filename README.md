# AgentTrust

**Explainable and Trust-Aware Multi-Agent AI for Cybersecurity Incident Response**

Undergraduate research prototype by Leopold Charles and Mohamad Al Masri. Supervisor: Professor Seifedine Kadry. Fall 2026.

AgentTrust is a dependency-free, rule-based Python prototype that analyzes synthetic cybersecurity alerts, extracts evidence, maps incident categories to a limited MITRE ATT&CK subset, recommends predefined defensive actions, and computes a heuristic trust score and human approval flag. It does not execute actions, connect to live systems, or implement a human approval workflow beyond the flag and reason.

## Run the prototype

Requires Python 3.10 or newer (no third-party packages). Open a terminal in the repository root, the folder containing this README and `agenttrust/`.

```bash
python -m agenttrust.main
```

On Windows, `py -3 -m agenttrust.main` can also be used. The command runs the nine original synthetic alerts, prints each report and a summary, and regenerates `agenttrust_results.json` and `agenttrust_full_results.json` in the repository root.

## Verify the results

After running the prototype:

```bash
python -m unittest discover -s agenttrust/tests -p "test_regression.py" -v
```

The regression suite compares classifications, severity levels, scores, and approval flags to the research evaluation, independently recalculates the trust formula, checks the approval rule and action catalog, tests the ambiguous alert, and verifies that the dataset and saved output files match the implementation. It is a reproducibility check for the synthetic scenarios, not an independent evaluation on real SOC data.

## Repository layout

```text
agenttrust/
  agents/                  # Five specialized agents
  tests/
    test_cases.py          # Original synthetic input definitions
    test_regression.py     # Automated regression checks
  schemas.py               # Input schema and seven-action catalog
  pipeline.py              # Pipeline orchestrator
  main.py                  # Entry point and JSON output generation
dataset/
  synthetic_alerts.json    # Standalone export of the nine original alerts
  expected_results.json    # Reference values from the research evaluation
  README.md                # Dataset description
agenttrust_results.json    # Regenerated summary
agenttrust_full_results.json # Regenerated reports and intermediate outputs
README.md
.gitignore
```

## Architecture and scoring

1. Alert Triage Agent: keyword-based classification and fixed severity assignment.
2. Evidence Extraction Agent: regular-expression-based extraction and evidence completeness.
3. Threat Analysis Agent: maps the triage classification to one candidate technique and scores it using `0.6 × triage confidence + 0.4 × evidence completeness`. An unknown classification has no supported mapping and a match score of zero.
4. Response Recommendation Agent: selects defensive recommendations from the fixed catalog; no action is executed.
5. Trust and Explanation Agent: calculates the trust score, approval flag, reason, and explanation.

The trust formula is `0.40E + 0.25A + 0.20P + 0.15S − U`, where E is evidence quality, A is agent agreement, P is known pattern match, S is response safety, and U is `0.5 × population standard deviation(E, A, P, S)`, rounded to two decimals. The final trust score is clipped to 0–100 and rounded to two decimals. Human approval is flagged if the trust score is below 70 or if the highest recommended action risk is high.

## Reproduced evaluation

| Case | Classification | Severity | Trust | Approval required |
|---|---|---|---:|---|
| TC-01 | ssh_bruteforce | medium | 85.34 | No |
| TC-02 | phishing | medium | 100.00 | No |
| TC-03 | malware | high | 60.67 | Yes |
| TC-04 | suspicious_powershell | high | 70.68 | Yes |
| TC-05 | impossible_travel | medium | 85.34 | No |
| TC-06 | data_exfiltration | critical | 70.68 | Yes |
| TC-07 | privilege_escalation | high | 64.75 | Yes |
| TC-08 | suspicious_dns | medium | 87.54 | No |
| TC-09 | unknown | low | 0.00 | Yes |

All eight defined scenarios were classified as expected; the deliberately ambiguous alert remained unknown. Five cases require human approval under the specified rule. These results are limited to the nine synthetic scenarios.

## Scope and limitations

- The implemented catalog has seven actions: Block suspicious IP, Force password reset, Isolate host, Review logs, Notify analyst, Escalate to SOC team, and Block sender domain.
- The threat agent produces one candidate from the upstream classification, not an independent ranking of alternative hypotheses. Agent Agreement and Known Pattern Match therefore depend on upstream signals.
- ATT&CK mappings are predefined illustrative associations, not independently verified determinations of attacker techniques.
- The trust score is heuristic, not a calibrated probability of correctness. Weights and threshold were chosen by design rather than fitted to a large dataset.
- There is no production deployment, external model, live telemetry, or automatic execution of recommendations.

## Dataset and reproducibility

The dataset contains nine purpose-built synthetic alert records; no live network traffic or real credentials were collected. See [dataset/synthetic_alerts.json](dataset/synthetic_alerts.json) and [dataset/README.md](dataset/README.md). The source of the export is `agenttrust/tests/test_cases.py`, and the regression suite verifies exact equality between the two copies. The generated full output preserves the intermediate records for inspection.
