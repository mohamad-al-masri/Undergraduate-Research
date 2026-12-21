"""Extended evaluation of the AgentTrust prototype."""

import csv
import json
from pathlib import Path
from collections import Counter

from .pipeline import run_pipeline
from .schemas import new_alert


ROOT = Path(__file__).resolve().parents[1]

LABELS = [
    "ssh_bruteforce",
    "phishing",
    "malware",
    "suspicious_powershell",
    "impossible_travel",
    "data_exfiltration",
    "privilege_escalation",
    "suspicious_dns",
    "unknown",
]

EVIDENCE_FIELDS = {
    "ips": "ip_addresses",
    "users": "usernames",
    "domains": "domains",
    "hashes": "file_hashes",
    "commands": "commands",
}


def divide(a, b):
    return a / b if b else 0.0


def metrics(tp, fp, fn):
    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    f1 = divide(2 * precision * recall, precision + recall)

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


def expected_values(value, field):
    if value.strip() in ("", "-"):
        return set()

    return normalize(value.split("|"), field)


def normalize(values, field):
    values = {str(v).strip() for v in values}

    if field in ("domains", "file_hashes"):
        values = {v.lower() for v in values}

    return values


def main():
    dataset_path = ROOT / "dataset" / "extended_alerts.csv"

    with dataset_path.open(encoding="utf-8", newline="") as f:
        alerts = list(csv.DictReader(f))

    predictions = []

    evidence_counts = {
        field: Counter() for field in EVIDENCE_FIELDS.values()
    }

    confusion = {
        label: {prediction: 0 for prediction in LABELS}
        for label in LABELS
    }

    for row in alerts:
        alert = new_alert(
            alert_id=row["alert_id"],
            source=row["source"],
            raw_text=row["raw_text"],
            timestamp="2026-07-20T00:00:00",
        )

        result = run_pipeline(alert)
        report = result["final_report"]

        expected = row["expected_type"]
        predicted = report["possible_incident_type"]

        confusion[expected][predicted] += 1

        extracted = report["extracted_evidence"]

        for column, field in EVIDENCE_FIELDS.items():
            expected_set = expected_values(row[column], field)
            predicted_set = normalize(extracted[field], field)

            evidence_counts[field]["tp"] += len(
                expected_set & predicted_set
            )
            evidence_counts[field]["fp"] += len(
                predicted_set - expected_set
            )
            evidence_counts[field]["fn"] += len(
                expected_set - predicted_set
            )

        high_risk = any(
            action["risk_tier"] == "high"
            for action in report["recommended_actions"]
        )

        expected_approval = (
            report["trust_score"] < 70 or high_risk
        )

        predictions.append({
            "alert_id": row["alert_id"],
            "scenario_group": row["scenario_group"],
            "expected_type": expected,
            "predicted_type": predicted,
            "correct": expected == predicted,
            "trust_score": report["trust_score"],
            "evidence_completeness":
                report["trust_breakdown"]["evidence_completeness"],
            "keyword_margin":
                report["trust_breakdown"]["keyword_margin"],
            "uncertainty_penalty":
                report["trust_breakdown"]["uncertainty_penalty"],
            "high_risk": high_risk,
            "human_approval_required":
                report["human_approval_required"],
            "approval_rule_conforms":
                report["human_approval_required"] == expected_approval,
        })

    classification = {}

    for label in LABELS:
        tp = confusion[label][label]

        fp = sum(
            confusion[other][label]
            for other in LABELS
            if other != label
        )

        fn = sum(
            confusion[label][other]
            for other in LABELS
            if other != label
        )

        classification[label] = metrics(tp, fp, fn)
        classification[label]["support"] = tp + fn

    extraction = {}

    for field, counts in evidence_counts.items():
        extraction[field] = metrics(
            counts["tp"], counts["fp"], counts["fn"]
        )

    total_tp = sum(c["tp"] for c in evidence_counts.values())
    total_fp = sum(c["fp"] for c in evidence_counts.values())
    total_fn = sum(c["fn"] for c in evidence_counts.values())

    extraction["overall_micro"] = metrics(
        total_tp, total_fp, total_fn
    )

    groups = {}

    for group in sorted({
        p["scenario_group"] for p in predictions
    }):
        items = [
            p for p in predictions
            if p["scenario_group"] == group
        ]

        groups[group] = {
            "count": len(items),
            "classification_accuracy": round(
                divide(sum(p["correct"] for p in items), len(items)),
                4
            ),
            "approval_rate": round(
                divide(
                    sum(p["human_approval_required"] for p in items),
                    len(items)
                ),
                4
            ),
        }

    benign = [
        p for p in predictions
        if p["scenario_group"] == "benign"
    ]

    malicious = [
        p for p in predictions
        if p["expected_type"] != "unknown"
    ]

    total = len(predictions)
    correct = sum(p["correct"] for p in predictions)

    summary = {
        "total_alerts": total,
        "correct_classifications": correct,
        "overall_accuracy": round(divide(correct, total), 4),
        "incident_only_accuracy": round(
            divide(
                sum(p["correct"] for p in malicious),
                len(malicious)
            ),
            4
        ),
        "macro_f1": round(
            divide(
                sum(v["f1"] for v in classification.values()),
                len(LABELS)
            ),
            4
        ),
        "benign_false_positive_rate": round(
            divide(
                sum(p["predicted_type"] != "unknown" for p in benign),
                len(benign)
            ),
            4
        ),
        "approval_rate": round(
            divide(
                sum(p["human_approval_required"] for p in predictions),
                total
            ),
            4
        ),
        "approval_rule_conformance": round(
            divide(
                sum(p["approval_rule_conforms"] for p in predictions),
                total
            ),
            4
        )
    }

    output = {
        "summary": summary,
        "classification_metrics": classification,
        "evidence_extraction_metrics": extraction,
        "scenario_group_metrics": groups,
        "confusion_matrix": confusion,
        "predictions": predictions,
    }

    output_dir = ROOT / "evaluation"
    output_dir.mkdir(exist_ok=True)

    (output_dir / "extended_results.json").write_text(
        json.dumps(output, indent=2) + "\n",
        encoding="utf-8"
    )

    with (output_dir / "extended_predictions.csv").open(
        "w", encoding="utf-8", newline=""
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(predictions[0])
        )
        writer.writeheader()
        writer.writerows(predictions)

    print("EXTENDED EVALUATION RESULTS")
    print(json.dumps(summary, indent=2))

    print("\nEVIDENCE EXTRACTION - OVERALL")
    print(json.dumps(extraction["overall_micro"], indent=2))

    print("\nSCENARIO GROUP RESULTS")
    print(json.dumps(groups, indent=2))

    print("\nResults saved in the evaluation folder.")


if __name__ == "__main__":
    main()