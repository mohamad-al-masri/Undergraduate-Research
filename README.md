# AgentTrust

**AgentTrust: An Explainable, Rule-Based Pipeline with Trust-Aware Human Approval for Cybersecurity Incident Response**

Undergraduate Research Project

- University: Lebanese American University (LAU)
- Authors: Leopold Charles and Mohamad Al Masri
- Supervisor: Professor Seifedine Kadry
- Submission Term: Fall 2026

## Project Overview

AgentTrust is a rule-based Python prototype designed to support cybersecurity incident response through transparent alert classification, evidence extraction, candidate MITRE ATT&CK mapping, defensive response recommendations, and heuristic trust evaluation.

The system consists of five sequential processing stages. It does not implement autonomous AI agents, independently reasoning models, or live security operations.

AgentTrust produces recommendations and human approval flags but does not execute actions or connect to live security infrastructure.

## Repository

[AgentTrust - Undergraduate Research](https://github.com/mohamad-al-masri/Undergraduate-Research)

## Author Contributions

### Mohamad Al Masri

Alert Analysis and Dataset Development:

- Alert Triage implementation.
- Evidence Extraction implementation.
- Threat Analysis implementation.
- Shared data schemas and defensive action catalog.
- Original synthetic alert dataset and its documentation.

### Leopold Charles

Response Recommendation and Trust Evaluation:

- Response Recommendation implementation.
- Trust and Explanation implementation.
- Trust scoring and human approval logic.
- Pipeline integration and execution module.
- Automated regression testing.
- Evaluation results and repository documentation.

Both authors contributed to the research design, literature review, report preparation, and revision.

Generative AI assistance was used during code development, synthetic dataset preparation, and documentation.

## Requirements

- Python 3.10 or newer.
- Git for cloning the repository.

The prototype and evaluation scripts use only the Python standard library. No external machine learning libraries, API keys, or databases are required.

## Installation

```bash
git clone https://github.com/mohamad-al-masri/Undergraduate-Research.git
cd Undergraduate-Research
```

## System Architecture

The prototype contains five processing stages:

1. **Alert Triage:** Classifies alerts using predefined keyword rules and computes keyword coverage and match margin.
2. **Evidence Extraction:** Extracts structured indicators using regular expressions and measures evidence completeness.
3. **Threat Analysis:** Associates the triage classification with candidate MITRE ATT&CK techniques where supported.
4. **Response Recommendation:** Selects recommendations from a closed defensive action catalog.
5. **Trust and Explanation:** Computes a heuristic trust score, provides an explanation, and determines whether human approval is required.

All intermediate outputs are preserved for inspection and reproducibility.

## Trust Score

The revised score is:

```text
T = 0.60E + 0.40M - U
```

Where:

- E = Evidence completeness (0–100).
- M = Keyword match margin (0–100).
- U = Uncertainty penalty.

The keyword margin is the difference between the winning keyword match count and the runner-up count, divided by the number of keywords in the winning category. The fraction is rounded to two decimal places before scaling to 100.

Evidence completeness measures the proportion of expected evidence fields present. Timestamps do not contribute to this score.

```text
U = 0.5 × population standard deviation(E, M)
```

The penalty is rounded to two decimal places. The final score is clipped to the interval 0–100 and rounded to two decimal places.

The score is a manually designed heuristic rather than a calibrated probability of classification correctness.

## Human Approval Logic

Human approval is required if:

- The trust score is below 70; or
- At least one recommended action has a high-risk tier.

Response risk is evaluated separately from the trust score.

### Defensive Action Catalog

| Action | Risk Tier |
|---|---|
| Notify analyst | Low |
| Review logs | Low |
| Force password reset | Medium |
| Escalate to SOC team | Medium |
| Block suspicious IP | High |
| Block sender domain | High |
| Isolate host | High |

These risk tiers are conservative design assignments, not empirically calibrated operational risk measurements.

The prototype never executes these actions automatically.

## Running the Prototype

```bash
python -m agenttrust.main
```

This runs the nine development scenarios and generates:

- `agenttrust_results.json`
- `agenttrust_full_results.json`

## Running Regression Tests

```bash
python -m unittest agenttrust.tests.test_regression -v
```

Expected result:

```text
Ran 11 tests
OK
```

The regression tests verify formula implementation, approval-rule conformance, the closed action catalog, reproducibility, and consistency of the saved outputs.

Passing these tests does not establish real-world classification correctness.

## Extended Evaluation

The revised evaluation contains:

- Nine original development scenarios.
- Sixty additional AI-assisted synthetic evaluation alerts.
- An exploratory experiment using 2,000 publicly available OpenSSH log entries from Loghub.

### Evaluation Commands

```bash
python -m agenttrust.evaluate
python -m agenttrust.baselines
python -m agenttrust.sensitivity
python -m agenttrust.degradation
```

Generated results are stored inside the `evaluation/` directory.

### Public Log Experiment

The public sample can be downloaded from:

https://github.com/logpai/loghub/tree/master/OpenSSH

After downloading `OpenSSH_2k.log`, run:

```bash
python -m agenttrust.public_evaluation "PATH_TO_OpenSSH_2k.log"
```

Only aggregated public-log results are stored in the repository.

The raw log entries are not complete, independently labelled incident alerts. Therefore, this experiment does not establish classification accuracy.

## Development Scenario Results

| Case | Predicted Type | Severity | Trust | Approval Required |
|---|---|---|---:|---|
| TC-01 | SSH brute-force | Medium | 83.75 | Yes |
| TC-02 | Phishing | Medium | 100.00 | Yes |
| TC-03 | Malware | High | 48.00 | Yes |
| TC-04 | Suspicious PowerShell | High | 67.50 | Yes |
| TC-05 | Impossible travel | Medium | 100.00 | No |
| TC-06 | Data exfiltration | Critical | 100.00 | Yes |
| TC-07 | Privilege escalation | High | 61.00 | Yes |
| TC-08 | Suspicious DNS | Medium | 83.75 | Yes |
| TC-09 | Unknown | Undetermined | 0.00 | Yes |

## Extended Evaluation Results

| Metric | Result |
|---|---:|
| Overall classification accuracy | 63.33% |
| Incident-only classification accuracy | 60.00% |
| Macro F1-score | 67.52% |
| Benign false-positive rate | 30.00% |
| Evidence extraction precision | 75.36% |
| Evidence extraction recall | 65.00% |
| Evidence extraction F1-score | 69.80% |
| Human approval rate | 98.33% |
| Approval-rule conformance | 100.00% |

The evaluation identified substantial limitations in handling paraphrased and mixed incident descriptions.

## Baseline Comparisons

| Metric | AgentTrust | Simple Similarity Classifier |
|---|---:|---:|
| Classification accuracy | 63.33% | 65.00% |
| Macro F1-score | 67.52% | 66.77% |
| Benign false-positive rate | 30.00% | 40.00% |

A separate approval baseline requiring review for high-risk actions or unknown classifications flagged 56 of 60 cases. AgentTrust flagged 59 of 60 cases.

These results do not establish overall superiority over the baseline or reduced analyst workload.

## Repository Structure

```text
Undergraduate-Research/
├── agenttrust/
│   ├── agents/
│   ├── tests/
│   ├── schemas.py
│   ├── pipeline.py
│   ├── main.py
│   ├── evaluate.py
│   ├── baselines.py
│   ├── sensitivity.py
│   ├── degradation.py
│   └── public_evaluation.py
├── dataset/
│   ├── synthetic_alerts.json
│   ├── synthetic_alerts.csv
│   ├── synthetic_alerts.xlsx
│   ├── expected_results.json
│   ├── extended_alerts.csv
│   └── README.md
├── evaluation/
├── agenttrust_results.json
├── agenttrust_full_results.json
└── README.md
```

## Dataset Availability

- [Dataset directory](https://github.com/mohamad-al-masri/Undergraduate-Research/tree/main/dataset)
- [Original JSON dataset](dataset/synthetic_alerts.json)
- [Original CSV dataset](dataset/synthetic_alerts.csv)
- [Original Excel dataset](dataset/synthetic_alerts.xlsx)
- [Extended evaluation dataset](dataset/extended_alerts.csv)
- [Evaluation results](evaluation/)

The JSON, CSV, and Excel versions of the original dataset contain the same nine synthetic scenarios.

The extended evaluation dataset contains 60 separate AI-assisted synthetic alert records and reference annotations. These annotations are not independent practitioner judgements.

## Limitations

- Classification relies on fixed keyword rules.
- Evidence completeness measures field presence, not evidence correctness.
- The evidence and keyword margin components are not statistically independent.
- MITRE ATT&CK associations are candidates, not confirmed attacker techniques.
- Trust weights and thresholds are manually selected.
- The synthetic evaluation data is not independently authored.
- The high human approval rate limits potential workload reduction.
- There is no independent security practitioner evaluation.
- There is no live SOC deployment or automatic execution of actions.

## External Dataset Acknowledgement

The exploratory public-log experiment uses the OpenSSH sample from the Loghub repository:

https://github.com/logpai/loghub

The relevant Loghub dataset publications should be cited in the accompanying research paper.

## Academic Context

This project was developed as an undergraduate research prototype at the Lebanese American University under the supervision of Professor Seifedine Kadry during Fall 2026.

It demonstrates a reproducible and explainable approach to rule-based cybersecurity decision support. Its operational effectiveness and generalizability remain to be established.

## License

The original AgentTrust source code is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details. This license does not extend to third-party datasets.