"""
Agent 1 — Alert Triage Agent (rule-based).

Classifies the incoming alert into one of a fixed set of incident
types using keyword matching, and assigns an initial severity level.
This mirrors the "criteria and methods" style prioritisation approach
described in Jalalvand et al. (2024), scoped down to simple keyword
rules for undergraduate-level implementation.
"""

from __future__ import annotations
from typing import Any, Dict, List

# Keyword signature table: incident_type -> list of trigger keywords.
# Matching is case-insensitive substring matching against raw_text.
KEYWORD_RULES: Dict[str, List[str]] = {
    "ssh_bruteforce": ["failed password", "authentication failure", "ssh", "invalid user"],
    "phishing": ["phishing", "suspicious link", "credential harvest", "spoofed sender"],
    "malware": ["malware detected", "virus", "trojan", "ransomware", "malicious file"],
    "suspicious_powershell": ["powershell", "-enc", "encodedcommand", "invoke-expression"],
    "impossible_travel": ["impossible travel", "geolocation anomaly", "login from unusual location"],
    "data_exfiltration": ["large outbound transfer", "data exfiltration", "unusual upload volume"],
    "privilege_escalation": ["privilege escalation", "sudo", "admin rights granted", "added to administrators"],
    "suspicious_dns": ["suspicious domain", "dns tunneling", "dga", "beaconing"],
}

# Fixed initial severity per incident type; retained in the final report.
BASE_SEVERITY: Dict[str, str] = {
    "ssh_bruteforce": "medium",
    "phishing": "medium",
    "malware": "high",
    "suspicious_powershell": "high",
    "impossible_travel": "medium",
    "data_exfiltration": "critical",
    "privilege_escalation": "high",
    "suspicious_dns": "medium",
}


def run(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Classify the alert type and initial severity.

    Returns a dict matching the Agent 1 output schema from Phase 4.
    """
    text = alert["raw_text"].lower()

    best_type = "unknown"
    best_matches: List[str] = []

    for incident_type, keywords in KEYWORD_RULES.items():
        matched = [kw for kw in keywords if kw in text]
        if len(matched) > len(best_matches):
            best_type = incident_type
            best_matches = matched

    total_keywords = len(KEYWORD_RULES.get(best_type, [])) or 1
    triage_confidence = round(len(best_matches) / total_keywords, 2) if best_type != "unknown" else 0.0

    severity = BASE_SEVERITY.get(best_type, "low") if best_type != "unknown" else "low"

    return {
        "alert_id": alert["alert_id"],
        "predicted_type": best_type,
        "initial_severity": severity,
        "triage_confidence": triage_confidence,
        "matched_keywords": best_matches,
    }