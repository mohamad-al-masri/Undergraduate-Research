"""
AgentTrust prototype — main entry point.

Runs every test case through the full five-agent pipeline and prints
a human-readable incident response report for each one, plus a
summary table across all cases (used directly for the Phase 6/8
results tables in the report).

Usage:
    python -m agenttrust.main
"""

from __future__ import annotations
import json
from pathlib import Path

from .pipeline import run_pipeline
from .tests.test_cases import TEST_CASES


def print_report(alert_id: str, result: dict) -> None:
    report = result["final_report"]
    print("=" * 70)
    print(f"ALERT: {alert_id}")
    print("=" * 70)
    print(f"Incident summary : {report['incident_summary']}")
    print(f"Incident type    : {report['possible_incident_type']}")
    print(f"Severity level   : {report['severity_level']}")
    print(f"Trust score      : {report['trust_score']} / 100")
    print(f"  breakdown      : {report['trust_breakdown']}")
    print(f"Human approval?  : {report['human_approval_required']} "
          f"({report['approval_reason']})")
    print("Recommended actions:")
    for action in report["recommended_actions"]:
        print(f"  - {action['action']} (risk: {action['risk_tier']}) "
              f"- {action['justification']}")
    print(f"Explanation      : {report['explanation']}")
    print()


def main() -> None:
    summary_rows = []
    full_results = []

    for alert in TEST_CASES:
        result = run_pipeline(alert)
        full_results.append(result)
        print_report(alert["alert_id"], result)

        report = result["final_report"]
        summary_rows.append(
            {
                "alert_id": alert["alert_id"],
                "predicted_type": report["possible_incident_type"],
                "severity": report["severity_level"],
                "trust_score": report["trust_score"],
                "human_approval_required": report["human_approval_required"],
            }
        )

    print("=" * 70)
    print("DEVELOPMENT SCENARIOS - SUMMARY TABLE")
    print("=" * 70)
    header = f"{'Alert ID':<30} {'Predicted Type':<24} {'Severity':<10} {'Trust':<8} {'Approval?'}"
    print(header)
    print("-" * len(header))
    for row in summary_rows:
        print(
            f"{row['alert_id']:<30} {row['predicted_type']:<24} "
            f"{row['severity']:<10} {row['trust_score']:<8.2f} "
            f"{row['human_approval_required']}"
        )

    # Save reproducible machine-readable outputs at the repository root.
    root = Path(__file__).resolve().parent.parent
    for name, data in (("agenttrust_results.json", summary_rows),
                       ("agenttrust_full_results.json", full_results)):
        (root / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"Written to {name}")


if __name__ == "__main__":
    main()