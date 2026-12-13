"""
Agent 3 — Threat Analysis Agent (rule-based, MITRE ATT&CK subset).

Maps the triage classification and extracted evidence to a small,
fixed subset of MITRE ATT&CK techniques (Strom et al., 2020).
The current prototype returns one candidate derived from the upstream
triage classification, or an unknown fallback. Its match score blends
triage confidence and evidence completeness; it is not an independent
classification or a ranking of competing hypotheses.
"""

from __future__ import annotations
from typing import Any, Dict, List

# incident_type -> (MITRE technique ID, technique name)
MITRE_MAPPING: Dict[str, tuple[str, str]] = {
    "ssh_bruteforce": ("T1110", "Brute Force"),
    "phishing": ("T1566", "Phishing"),
    "malware": ("T1204", "User Execution (Malicious File)"),
    "suspicious_powershell": ("T1059.001", "Command and Scripting Interpreter: PowerShell"),
    "impossible_travel": ("T1078", "Valid Accounts (Anomalous Use)"),
    "data_exfiltration": ("T1041", "Exfiltration Over C2 Channel"),
    "privilege_escalation": ("T1068", "Exploitation for Privilege Escalation"),
    "suspicious_dns": ("T1071.004", "Application Layer Protocol: DNS"),
}


def run(triage_result: Dict[str, Any], evidence_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Map the triage classification to one candidate and score its match.

    Returns a dict matching the Agent 3 output schema from Phase 4.
    """
    predicted_type = triage_result["predicted_type"]
    triage_confidence = triage_result["triage_confidence"]
    evidence_completeness = evidence_result["evidence_completeness"]

    candidates: List[Dict[str, Any]] = []

    if predicted_type in MITRE_MAPPING:
        technique_id, technique_name = MITRE_MAPPING[predicted_type]
        # Match score blends triage confidence with how much supporting
        # evidence was actually found — a keyword match with no
        # corroborating evidence should not score as strongly as one
        # backed by concrete IOCs.
        match_score = round((triage_confidence * 0.6) + (evidence_completeness * 0.4), 2)
        candidates.append(
            {
                "type": predicted_type,
                "mitre_technique": f"{technique_id} ({technique_name})",
                "match_score": match_score,
            }
        )
    else:
        candidates.append({"type": "unknown", "mitre_technique": "N/A", "match_score": 0.0})

    primary_classification = candidates[0]["type"]

    return {
        "alert_id": triage_result["alert_id"],
        "candidate_attack_types": candidates,
        "primary_classification": primary_classification,
    }