"""Trust score ablation and parameter sensitivity experiments."""

import csv
import json
import statistics

from .evaluate import ROOT


def calculate_score(e, m, weight, k):
    penalty = round(
        k * statistics.pstdev([e, m]), 2
    )

    raw = weight * e + (1 - weight) * m - penalty

    return round(max(0, min(100, raw)), 2)


def experiment(records, dataset, name, weight, k, threshold):
    scores = []
    approvals = 0
    changed_approvals = 0
    changed_scores = 0
    below_threshold = 0

    for row in records:
        score = calculate_score(
            row["evidence_completeness"],
            row["keyword_margin"],
            weight,
            k
        )

        approval = score < threshold or row["high_risk"]

        scores.append(score)

        approvals += int(approval)
        below_threshold += int(score < threshold)

        changed_scores += int(
            score != row["trust_score"]
        )

        changed_approvals += int(
            approval != row["human_approval_required"]
        )

    return {
        "dataset": dataset,
        "experiment": name,
        "evidence_weight": weight,
        "margin_weight": round(1 - weight, 2),
        "uncertainty_k": k,
        "threshold": threshold,
        "mean_trust_score": round(
            statistics.mean(scores), 2
        ),
        "approval_count": approvals,
        "approval_rate": round(
            approvals / len(records), 4
        ),
        "below_threshold_count": below_threshold,
        "changed_scores": changed_scores,
        "changed_approval_decisions": changed_approvals,
    }


def main():
    extended = json.loads(
        (ROOT / "evaluation" / "extended_results.json").read_text(
            encoding="utf-8"
        )
    )["predictions"]

    full = json.loads(
        (ROOT / "agenttrust_full_results.json").read_text(
            encoding="utf-8"
        )
    )

    original = []

    for item in full:
        report = item["final_report"]
        breakdown = report["trust_breakdown"]

        original.append({
            "evidence_completeness":
                breakdown["evidence_completeness"],
            "keyword_margin":
                breakdown["keyword_margin"],
            "trust_score": report["trust_score"],
            "high_risk": any(
                a["risk_tier"] == "high"
                for a in report["recommended_actions"]
            ),
            "human_approval_required":
                report["human_approval_required"],
        })

    settings = [
        ("default", 0.60, 0.5, 70),
        ("without_uncertainty_penalty", 0.60, 0.0, 70),
        ("evidence_only", 1.0, 0.0, 70),
        ("keyword_margin_only", 0.0, 0.0, 70),
    ]

    for weight in (0.20, 0.40, 0.50, 0.60, 0.80):
        settings.append(
            ("weight_sensitivity", weight, 0.5, 70)
        )

    for k in (0.0, 0.25, 0.5, 0.75, 1.0):
        settings.append(
            ("uncertainty_sensitivity", 0.60, k, 70)
        )

    for threshold in (50, 60, 70, 80, 90):
        settings.append(
            ("threshold_sensitivity", 0.60, 0.5, threshold)
        )

    results = []

    for dataset, records in (
        ("development_9", original),
        ("extended_60", extended)
    ):
        for name, weight, k, threshold in settings:
            row = experiment(
                records, dataset, name, weight, k, threshold
            )

            if name == "default":
                assert row["changed_scores"] == 0
                assert row["changed_approval_decisions"] == 0

            results.append(row)

    output = ROOT / "evaluation"

    (output / "sensitivity_results.json").write_text(
        json.dumps(results, indent=2) + "\n",
        encoding="utf-8"
    )

    with (output / "sensitivity_results.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(results[0])
        )
        writer.writeheader()
        writer.writerows(results)

    print("EXTENDED DATASET SENSITIVITY RESULTS")

    for row in results:
        if row["dataset"] == "extended_60":
            print(
                row["experiment"],
                "E weight:", row["evidence_weight"],
                "k:", row["uncertainty_k"],
                "threshold:", row["threshold"],
                "approvals:", row["approval_count"],
                "changed:", row["changed_approval_decisions"]
            )

    print("\nSensitivity results saved in evaluation folder.")


if __name__ == "__main__":
    main()