# AgentTrust

**Explainable and Trust-Aware Multi-Agent AI for Cybersecurity Incident Response**

Undergraduate Research Project

- **University:** Lebanese American University (LAU)
- **Authors:** Leopold Charles and Mohamad Al Masri
- **Supervisor:** Professor Seifedine Kadry
- **Submission Term:** Fall 2026

## Project Overview

AgentTrust is a dependency-free, rule-based Python prototype that analyzes synthetic cybersecurity alerts, extracts evidence, maps incident categories to a limited MITRE ATT&CK subset, recommends predefined defensive actions, and computes a heuristic trust score and human approval flag.

It does not execute actions, connect to live systems, or implement a human approval workflow beyond the flag and reason.

## GitHub Repository

The complete source code, dataset, evaluation results, and automated regression tests are available in the public GitHub repository.

[AgentTrust - Undergraduate Research Repository](https://github.com/mohamad-al-masri/Undergraduate-Research)

## Author Contributions

### Mohamad Al Masri

Alert Analysis and Dataset Development:

- Implemented the Alert Triage Agent.
- Implemented the Evidence Extraction Agent.
- Implemented the Threat Analysis Agent.
- Developed the shared data schemas and defensive action catalog.
- Prepared the nine synthetic cybersecurity alert scenarios.
- Prepared the synthetic evaluation dataset.
- Prepared the expected evaluation results and dataset documentation.

### Leopold Charles

Response Recommendation and Trust Evaluation:

- Implemented the Response Recommendation Agent.
- Implemented the Trust and Explanation Agent.
- Implemented the trust score formula and uncertainty penalty.
- Implemented the human approval decision logic.
- Integrated all five agents into the complete processing pipeline.
- Implemented the main execution module and report generation.
- Developed the 11 automated regression tests.
- Generated and validated the summary and full JSON evaluation results.
- Prepared the main repository documentation.

Both authors contributed their respective components to the shared GitHub repository and collaborated on the research design, literature review, report preparation, and final revision.

## Requirements

- Python 3.10 or newer.
- Git for cloning the repository.
- Visual Studio Code or another Python-compatible development environment.

The prototype uses only the Python standard library. No third-party packages, API keys, external databases, or virtual environments are required.

## Download and Open the Project

Clone the public GitHub repository:

```bash
git clone https://github.com/mohamad-al-masri/Undergraduate-Research.git
```

Navigate to the project directory:

```bash
cd Undergraduate-Research
```

Open the project in Visual Studio Code:

```bash
code .
```

## Run the Prototype

Open a terminal in the repository root, the folder containing this README and `agenttrust/`.

```bash
python -m agenttrust.main
```

On Windows, the Python launcher can also be used:

```powershell
py -m agenttrust.main
```

The command runs the nine original synthetic alerts, prints each incident report and a summary table, and regenerates the following files in the repository root:

- `agenttrust_results.json`
- `agenttrust_full_results.json`

## Verify the Results

After running the prototype:

```bash
python -m unittest discover -s agenttrust/tests -p "test_regression.py" -v
```

On Windows:

```powershell
py -m unittest discover -s agenttrust/tests -p "test_regression.py" -v
```

Expected result:

```text
Ran 11 tests

OK
```

The regression suite compares classifications, severity levels, scores, and approval flags to the research evaluation, independently recalculates the trust formula, checks the approval rule and action catalog, tests the ambiguous alert, and verifies that the dataset and saved output files match the implementation.

All 11 automated regression tests passed. The complete prototype was also successfully executed and tested from a fresh clone of the public GitHub repository, reproducing all nine expected scenario results.

This is a reproducibility check for the synthetic scenarios, not an independent evaluation on real SOC data.

## Repository Layout

```text
Undergraduate-Research/
|
|-- agenttrust/
|   |-- __init__.py
|   |-- agents/
|   |   |-- __init__.py
|   |   |-- triage_agent.py
|   |   |-- evidence_agent.py
|   |   |-- threat_agent.py
|   |   |-- response_agent.py
|   |   |-- trust_agent.py
|   |
|   |-- tests/
|   |   |-- __init__.py
|   |   |-- test_cases.py
|   |   |-- test_regression.py
|   |
|   |-- schemas.py
|   |-- pipeline.py
|   |-- main.py
|
|-- dataset/
|   |-- synthetic_alerts.json
|   |-- synthetic_alerts.csv
|   |-- synthetic_alerts.xlsx
|   |-- expected_results.json
|   |-- README.md
|
|-- agenttrust_results.json
|-- agenttrust_full_results.json
|-- README.md
|-- .gitignore
```

## Architecture and Scoring

AgentTrust consists of five specialized agents operating sequentially within a shared processing pipeline.

1. **Alert Triage Agent:** Keyword-based classification and fixed severity assignment.

2. **Evidence Extraction Agent:** Regular-expression-based extraction and evidence completeness evaluation.

3. **Threat Analysis Agent:** Maps the triage classification to one candidate technique and scores it using `0.6 × triage confidence + 0.4 × evidence completeness`. An unknown classification has no supported mapping and a match score of zero.

4. **Response Recommendation Agent:** Selects defensive recommendations from the fixed catalog. No action is executed.

5. **Trust and Explanation Agent:** Calculates the trust score, approval flag, reason, and explanation.

### Trust Score Formula

The trust score is calculated using:

```text
T = 0.40E + 0.25A + 0.20P + 0.15S - U
```

Where:

- E = Evidence Quality
- A = Agent Agreement
- P = Known Pattern Match
- S = Response Safety
- U = Uncertainty Penalty

The uncertainty penalty is calculated using:

```text
U = 0.5 × population standard deviation(E, A, P, S)
```

The uncertainty penalty is rounded to two decimal places. The final trust score is clipped to the range of 0 to 100 and rounded to two decimal places.

### Human Approval Rule

Human approval is flagged when either of the following conditions is met:

- The trust score is below 70.
- The highest recommended action risk is high.

The prototype generates an approval flag and an explanation. It does not execute the recommended actions or implement an operational human approval workflow.

## Reproduced Evaluation

| Case | Classification | Severity | Trust | Approval Required |
|---|---|---|---:|---|
| TC-01 | ssh_bruteforce | Medium | 85.34 | No |
| TC-02 | phishing | Medium | 100.00 | No |
| TC-03 | malware | High | 60.67 | Yes |
| TC-04 | suspicious_powershell | High | 70.68 | Yes |
| TC-05 | impossible_travel | Medium | 85.34 | No |
| TC-06 | data_exfiltration | Critical | 70.68 | Yes |
| TC-07 | privilege_escalation | High | 64.75 | Yes |
| TC-08 | suspicious_dns | Medium | 87.54 | No |
| TC-09 | unknown | Low | 0.00 | Yes |

### Evaluation Summary

- Eight out of eight defined incident scenarios classified as expected.
- The deliberately ambiguous alert remained unknown.
- Nine out of nine expected trust scores reproduced.
- Nine out of nine expected human approval decisions reproduced.
- Five scenarios flagged for human approval.
- Eleven out of eleven automated regression tests passed.
- Successful reproduction of results from a fresh GitHub clone.

These results are limited to the nine synthetic cybersecurity scenarios and do not establish real-world classification accuracy or operational effectiveness.

## Scope and Limitations

- The implemented catalog has seven actions: Block suspicious IP, Force password reset, Isolate host, Review logs, Notify analyst, Escalate to SOC team, and Block sender domain.
- The threat agent produces one candidate from the upstream classification, not an independent ranking of alternative hypotheses. Agent Agreement and Known Pattern Match therefore depend on upstream signals.
- MITRE ATT&CK mappings are predefined illustrative associations, not independently verified determinations of attacker techniques.
- The trust score is heuristic, not a calibrated probability of correctness. Weights and threshold were chosen by design rather than fitted to a large dataset.
- There is no production deployment, external model, live telemetry, or automatic execution of recommendations.

## Dataset and Reproducibility

The evaluation dataset contains nine purpose-built synthetic cybersecurity alert records constructed specifically for this research. No live network traffic, personal information, or real credentials were collected.

The dataset is available in JSON, CSV, and Excel formats to facilitate inspection, accessibility, and reproducibility, as described in the Data Availability Statement of the accompanying research paper.

### Dataset Repository

[Complete Dataset Repository](https://github.com/mohamad-al-masri/Undergraduate-Research/tree/main/dataset)

### Available Dataset Formats

| Format | Description | Link |
|---|---|---|
| JSON (.json) | Structured synthetic cybersecurity alert records | [JSON Dataset](https://github.com/mohamad-al-masri/Undergraduate-Research/blob/main/dataset/synthetic_alerts.json) |
| CSV (.csv) | Tabular representation for data inspection and analysis | [CSV Dataset](https://github.com/mohamad-al-masri/Undergraduate-Research/blob/main/dataset/synthetic_alerts.csv) |
| Excel (.xlsx) | Spreadsheet representation for accessibility and manual inspection | [Excel Dataset](https://github.com/mohamad-al-masri/Undergraduate-Research/blob/main/dataset/synthetic_alerts.xlsx) |

The three formats represent the same nine synthetic alert records.

### Supporting Evaluation Files

- [Expected Evaluation Results](dataset/expected_results.json)
- [Dataset Documentation](dataset/README.md)
- [Generated Summary Results](agenttrust_results.json)
- [Generated Full Results](agenttrust_full_results.json)

The source of the original dataset export is `agenttrust/tests/test_cases.py`, and the regression suite verifies exact equality between the original test inputs and the JSON dataset.

The generated full output preserves the intermediate agent records for inspection, explainability, and reproducibility.

## Academic Context

This prototype was developed as part of an undergraduate Computer Science research project at the Lebanese American University under the supervision of Professor Seifedine Kadry during Fall 2026.

The project investigates how modular multi-agent reasoning, explainable recommendations, explicit trust evaluation, and human oversight can support cybersecurity incident response.

**Authors:** Leopold Charles and Mohamad Al Masri

**Supervisor:** Professor Seifedine Kadry

**Submission Term:** Fall 2026