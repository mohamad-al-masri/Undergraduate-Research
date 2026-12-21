# AgentTrust Datasets

## Development Dataset

The original dataset consists of nine synthetic alert scenarios used during prototype development.

Available formats:

- `synthetic_alerts.json`
- `synthetic_alerts.csv`
- `synthetic_alerts.xlsx`

All three files represent the same nine records.

The source of the development scenarios is `agenttrust/tests/test_cases.py`.

`expected_results.json` contains the recorded regression reference outputs, not independently validated ground-truth classifications.

## Extended Evaluation Dataset

`extended_alerts.csv` contains 60 additional synthetic alerts prepared with generative AI assistance.

| Scenario Group | Count |
|---|---:|
| Direct incident descriptions | 16 |
| Paraphrased incident descriptions | 16 |
| Incomplete incident descriptions | 8 |
| Benign activity | 10 |
| Ambiguous activity | 7 |
| Mixed incident descriptions | 3 |

The dataset includes five examples for each of the eight supported incident categories.

The classification reference labels and evidence annotations were assigned during dataset preparation. They are not independent security expert assessments.

The expected classification for benign and unresolved scenarios is `unknown`, because the prototype has no dedicated benign class.

## Extended Dataset Fields

| Field | Description |
|---|---|
| alert_id | Unique scenario identifier |
| source | Simulated alert source |
| expected_type | Assigned reference category |
| scenario_group | Evaluation scenario group |
| ips | Reference IP addresses |
| users | Reference usernames |
| domains | Reference domain names |
| hashes | Reference file hashes |
| commands | Reference command strings |
| raw_text | Synthetic alert content |

A hyphen denotes an absent reference value. Multiple reference values are separated by a vertical bar.

A fixed synthetic timestamp is supplied by the evaluation script.

Evidence extraction metrics exclude timestamps.

## Public Data

A separate exploratory experiment uses 2,000 OpenSSH log entries from the public Loghub dataset:

https://github.com/logpai/loghub/tree/master/OpenSSH

The raw logs are not redistributed in this repository.

The aggregated results are stored in `evaluation/public_log_results.json`.

## Responsible Use

All synthetic alert strings should be treated as inert test data. Commands must not be executed and referenced network destinations must not be contacted.

The datasets are intended for research prototype evaluation and reproducibility, not production security operations.