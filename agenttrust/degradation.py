"""Controlled evidence-removal experiments."""

import csv
import json
from copy import deepcopy

from .evaluate import ROOT
from .pipeline import run_pipeline
from .tests.test_cases import TEST_CASES


def main():
    experiments = [
        {
            "index": 4,
            "removals": [
                ("Remove IP addresses", [
                    "198.51.100.23", "203.0.113.9"
                ]),
                ("Remove username", ["user=rlee"]),
            ]
        },
        {
            "index": 5,
            "removals": [
                ("Remove IP address", ["198.51.100.77"]),
                ("Remove username", ["user=contractor02"]),
            ]
        },
        {
            "index": 7,
            "removals": [
                ("Remove domain", ["xj29fbqz.ru"]),
                ("Remove IP address", ["203.0.113.201"]),
            ]
        },
    ]

    results = []

    for experiment in experiments:
        alert = deepcopy(TEST_CASES[experiment["index"]])

        stages = [
            ("Original alert", [])
        ] + experiment["removals"]

        for step, (description, values) in enumerate(stages):

            for value in values:
                if value not in alert["raw_text"]:
                    raise ValueError(
                        f"Expected evidence not found: {value}"
                    )

                alert["raw_text"] = alert["raw_text"].replace(
                    value, "[redacted]"
                )

            report = run_pipeline(alert)["final_report"]
            breakdown = report["trust_breakdown"]

            row = {
                "alert_id": alert["alert_id"],
                "step": step,
                "description": description,
                "predicted_type":
                    report["possible_incident_type"],
                "evidence_completeness":
                    breakdown["evidence_completeness"],
                "keyword_margin":
                    breakdown["keyword_margin"],
                "uncertainty_penalty":
                    breakdown["uncertainty_penalty"],
                "trust_score": report["trust_score"],
                "human_approval_required":
                    report["human_approval_required"],
            }

            results.append(row)

            print(
                row["alert_id"],
                row["description"],
                "Evidence:", row["evidence_completeness"],
                "Margin:", row["keyword_margin"],
                "Trust:", row["trust_score"],
                "Approval:", row["human_approval_required"]
            )

    output = ROOT / "evaluation"

    (output / "degradation_results.json").write_text(
        json.dumps(results, indent=2) + "\n",
        encoding="utf-8"
    )

    with (output / "degradation_results.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(results[0])
        )
        writer.writeheader()
        writer.writerows(results)

    print("\nEvidence-removal results saved.")


if __name__ == "__main__":
    main()