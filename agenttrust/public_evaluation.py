"""Exploratory evaluation using public OpenSSH logs from Loghub."""

import hashlib
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

from .pipeline import run_pipeline
from .schemas import new_alert
from .evaluate import ROOT


def main():
    path = Path(sys.argv[1])
    data = path.read_bytes()

    lines = [
        line for line in data.decode("utf-8").splitlines()
        if line.strip()
    ]

    classifications = Counter()
    scores = []
    approvals = 0
    high_risk_count = 0

    for i, line in enumerate(lines, start=1):
        alert = new_alert(
            alert_id=f"LOGHUB-{i:04d}",
            source="SSH_log",
            raw_text=line,
            timestamp="1970-01-01T00:00:00"
        )

        report = run_pipeline(alert)["final_report"]

        classifications[report["possible_incident_type"]] += 1
        scores.append(report["trust_score"])
        approvals += int(report["human_approval_required"])

        high_risk_count += int(
            any(
                a["risk_tier"] == "high"
                for a in report["recommended_actions"]
            )
        )

    summary = {
        "dataset": "Loghub OpenSSH_2k",
        "source_url":
            "https://github.com/logpai/loghub/tree/master/OpenSSH",
        "sha256": hashlib.sha256(data).hexdigest(),
        "total_log_entries": len(lines),
        "classification_counts": dict(classifications),
        "mean_trust_score": round(statistics.mean(scores), 2),
        "minimum_trust_score": min(scores),
        "maximum_trust_score": max(scores),
        "approval_count": approvals,
        "approval_rate": round(approvals / len(lines), 4),
        "high_risk_count": high_risk_count,
        "timestamp_note": "Fixed placeholder metadata timestamp.",
        "limitation": (
            "Unlabelled raw log entries, not complete SOC alerts. "
            "Classification accuracy cannot be established."
        )
    }

    output = ROOT / "evaluation" / "public_log_results.json"

    output.write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8"
    )

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()