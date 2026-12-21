"""
Stage 3 — Threat Analysis (rule-based MITRE ATT&CK mapping).

Associates the upstream triage classification with a limited
set of candidate MITRE ATT&CK techniques. These associations
are not independently confirmed classifications.

No match score is calculated. Unsupported mappings are
reported as unavailable.
"""

from __future__ import annotations
from typing import Any, Dict, List

# incident_type -> (MITRE technique ID, technique name)
MITRE_MAPPING: Dict[str, tuple[str, str]] = {
    "ssh_bruteforce": ("T1110", "Brute Force"),
    "phishing": ("T1566", "Phishing"),
    "suspicious_powershell": (
        "T1059.001",
        "Command and Scripting Interpreter: PowerShell"
    ),
    "impossible_travel": ("T1078", "Valid Accounts"),
    "privilege_escalation": (
        "T1098.007",
        "Account Manipulation: Additional Local or Domain Groups"
    ),
}


def run(
    triage_result: Dict[str, Any],
    evidence_result: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Associate the triage classification with a possible
    MITRE ATT&CK technique without claiming independent
    threat classification or technique confirmation.
    """
    predicted_type = triage_result["predicted_type"]
    mapping = MITRE_MAPPING.get(predicted_type)

    if predicted_type == "privilege_escalation":
        group_indicators = {
            "added to administrators",
            "added to sudo group",
        }

        if not group_indicators.intersection(
            triage_result["matched_keywords"]
        ):
            mapping = None

    if mapping:
        technique_id, technique_name = mapping
        technique = f"{technique_id} ({technique_name})"
        mapping_status = "candidate"
    else:
        technique = "N/A"
        mapping_status = "insufficient_mapping_evidence"

    return {
        "alert_id": triage_result["alert_id"],
        "candidate_attack_types": [
            {
                "type": predicted_type,
                "mitre_technique": technique,
                "mapping_status": mapping_status,
            }
        ],
        "primary_classification": predicted_type,
    }