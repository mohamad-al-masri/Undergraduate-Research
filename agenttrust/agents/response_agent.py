"""
Agent 4 — Response Recommendation Agent (rule-based, closed action set).

Maps the primary classification to a fixed catalogue of DEFENSIVE
actions only (see schemas.ACTION_CATALOGUE). This agent cannot invent
new actions — it can only select from the pre-approved list — which
is the project's core defensive-only safeguard, stated explicitly so
it can be verified by inspection rather than taken on trust.
"""

from __future__ import annotations
from typing import Any, Dict, List
from ..schemas import ACTION_CATALOGUE

# incident_type -> list of (action_name, justification)
# Every action_name here MUST exist in schemas.ACTION_CATALOGUE.
RESPONSE_PLAYBOOK: Dict[str, List[tuple[str, str]]] = {
    "ssh_bruteforce": [
        ("Block suspicious IP", "Potential SSH brute-force indicators require verification"),
        ("Force password reset", "Targeted account may be compromised"),
    ],
    "phishing": [
        ("Block sender domain", "Sender domain associated with phishing indicators"),
        ("Notify analyst", "Requires human review of email content"),
    ],
    "malware": [
        ("Isolate host", "Malicious file detected; contain before spread"),
        ("Escalate to SOC team", "Suspected malware requires SOC-level investigation"),
    ],
    "suspicious_powershell": [
        ("Isolate host", "Encoded/obfuscated command execution detected"),
        ("Review logs", "Determine scope of PowerShell activity"),
    ],
    "impossible_travel": [
        ("Force password reset", "Account may be compromised via credential reuse"),
        ("Notify analyst", "Geographic anomaly requires human judgement"),
    ],
    "data_exfiltration": [
        ("Isolate host", "Possible unauthorized data transfer requires investigation"),
        ("Escalate to SOC team", "Potential data breach requires immediate SOC response"),
    ],
    "privilege_escalation": [
        ("Isolate host", "Unauthorised privilege change detected"),
        ("Escalate to SOC team", "Privilege escalation requires urgent investigation"),
    ],
    "suspicious_dns": [
        ("Block suspicious IP", "Beaconing/DGA-like DNS pattern detected"),
        ("Review logs", "Confirm scope of DNS-based communication"),
    ],
    "unknown": [
        ("Notify analyst", "Alert type could not be confidently classified"),
    ],
}


def run(threat_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Select defensive actions for the classified incident type.

    Returns a dict matching the Agent 4 output schema from Phase 4.
    """
    incident_type = threat_result["primary_classification"]
    playbook_entries = RESPONSE_PLAYBOOK.get(incident_type, RESPONSE_PLAYBOOK["unknown"])

    recommended_actions = []
    for action_name, justification in playbook_entries:
        # Defensive check: refuse to recommend anything outside the
        # closed catalogue, even if the playbook table is edited later.
        if action_name not in ACTION_CATALOGUE:
            continue
        recommended_actions.append(
            {
                "action": action_name,
                "risk_tier": ACTION_CATALOGUE[action_name],
                "justification": justification,
            }
        )

    return {
        "alert_id": threat_result["alert_id"],
        "recommended_actions": recommended_actions,
    }