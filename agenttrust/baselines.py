"""Baseline comparisons for the extended evaluation."""

import csv
import json
import re

from .evaluate import ROOT, LABELS, metrics, divide
from .tests.test_cases import TEST_CASES


def tokenize(text):
    return set(re.findall(r"[a-z]+", text.lower()))


def jaccard(first, second):
    return divide(
        len(first & second),
        len(first | second)
    )


def classify(text):
    tokens = tokenize(text)

    scores = [
        (
            jaccard(tokens, tokenize(example["raw_text"])),
            label
        )
        for example, label in zip(TEST_CASES[:8], LABELS[:8])
    ]

    scores.sort(reverse=True)

    # Abstain when similarity is weak or the best scores tie.
    if scores[0][0] < 0.10 or scores[0][0] == scores[1][0]:
        return "unknown"

    return scores[0][1]


def main():
    with (ROOT / "dataset" / "extended_alerts.csv").open(
        encoding="utf-8", newline=""
    ) as f:
        alerts = list(csv.DictReader(f))

    original = json.loads(
        (ROOT / "evaluation" / "extended_results.json").read_text(
            encoding="utf-8"
        )
    )

    original_predictions = {
        p["alert_id"]: p for p in original["predictions"]
    }

    confusion = {
        label: {prediction: 0 for prediction in LABELS}
        for label in LABELS
    }

    predictions = []

    for alert in alerts:
        current = original_predictions[alert["alert_id"]]

        expected = alert["expected_type"]
        predicted = classify(alert["raw_text"])

        confusion[expected][predicted] += 1

        approval_without_trust = (
            current["high_risk"]
            or current["predicted_type"] == "unknown"
        )

        predictions.append({
            "alert_id": alert["alert_id"],
            "scenario_group": alert["scenario_group"],
            "expected_type": expected,
            "baseline_prediction": predicted,
            "agenttrust_prediction": current["predicted_type"],
            "baseline_approval": approval_without_trust,
            "agenttrust_approval":
                current["human_approval_required"],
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

    total = len(predictions)

    correct = sum(
        p["expected_type"] == p["baseline_prediction"]
        for p in predictions
    )

    benign = [
        p for p in predictions
        if p["scenario_group"] == "benign"
    ]

    baseline_approvals = sum(
        p["baseline_approval"] for p in predictions
    )

    agenttrust_approvals = sum(
        p["agenttrust_approval"] for p in predictions
    )

    changed = sum(
        p["baseline_approval"] != p["agenttrust_approval"]
        for p in predictions
    )

    summary = {
        "total_alerts": total,
        "classifier_baseline_accuracy":
            round(divide(correct, total), 4),
        "classifier_baseline_macro_f1": round(
            divide(
                sum(v["f1"] for v in classification.values()),
                len(LABELS)
            ),
            4
        ),
        "classifier_baseline_benign_false_positive_rate": round(
            divide(
                sum(
                    p["baseline_prediction"] != "unknown"
                    for p in benign
                ),
                len(benign)
            ),
            4
        ),
        "agenttrust_accuracy":
            original["summary"]["overall_accuracy"],
        "agenttrust_macro_f1":
            original["summary"]["macro_f1"],
        "baseline_approval_count": baseline_approvals,
        "agenttrust_approval_count": agenttrust_approvals,
        "baseline_approval_rate":
            round(divide(baseline_approvals, total), 4),
        "agenttrust_approval_rate":
            round(divide(agenttrust_approvals, total), 4),
        "changed_approval_decisions": changed,
    }

    output = {
        "summary": summary,
        "classifier_baseline_metrics": classification,
        "classifier_baseline_confusion_matrix": confusion,
        "predictions": predictions,
    }

    (ROOT / "evaluation" / "baseline_results.json").write_text(
        json.dumps(output, indent=2) + "\n",
        encoding="utf-8"
    )

    print("BASELINE COMPARISON RESULTS")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()