"""
Stage 1 — Alert Triage (rule-based classification).

Classifies alert text using a predefined keyword table,
assigns an initial severity, and computes keyword coverage
and the margin between competing incident categories.

Ties are resolved by the order of the keyword table.
Unmatched alerts are classified as unknown.
"""
from __future__ import annotations
import re
from typing import Any, Dict, List

# Keyword signature table: incident_type -> list of trigger keywords.
# Matching is case-insensitive substring matching against raw_text.
KEYWORD_RULES: Dict[str, List[str]] = {
    "ssh_bruteforce": [
        "failed password", "authentication failure",
        "invalid user", "repeated failed attempts"
    ],

    "phishing": [
        "phishing", "suspicious link",
        "credential harvest", "spoofed sender"
    ],

    "malware": [
        "malware detected", "virus detected",
        "trojan detected", "ransomware detected",
        "malicious file"
    ],

    "suspicious_powershell": [
        "suspicious powershell", "-encodedcommand",
        "invoke-expression", "obfuscated powershell"
    ],

    "impossible_travel": [
        "impossible travel", "geolocation anomaly",
        "login from unusual location"
    ],

    "data_exfiltration": [
        "large outbound transfer", "data exfiltration",
        "unusual upload volume"
    ],

    "privilege_escalation": [
        "privilege escalation", "unauthorized sudo",
        "admin rights granted", "added to administrators",
        "added to sudo group"
    ],

    "suspicious_dns": [
        "suspicious domain", "dns tunneling",
        "dga", "beaconing"
    ],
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
    Classify the alert and calculate keyword coverage
    and the margin between competing incident types.
    """
    text = alert["raw_text"].lower()

    text = re.sub(
        r"(?<!\w)-(?:enc|encodedcommand)(?!\w)",
        "-encodedcommand",
        text,
    )

    text = re.sub(
        r"\badded to (?:the )?(?:linux )?sudo group\b",
        "added to sudo group",
        text,
    )

    best_type = "unknown"
    best_matches: List[str] = []
    match_counts: Dict[str, int] = {}

    for incident_type, keywords in KEYWORD_RULES.items():
        matched = [kw for kw in keywords if kw in text]
        match_counts[incident_type] = len(matched)

        if len(matched) > len(best_matches):
            best_type = incident_type
            best_matches = matched

    total_keywords = len(KEYWORD_RULES.get(best_type, [])) or 1

    if best_type == "unknown":
        triage_confidence = 0.0
        keyword_margin = 0.0
    else:
        triage_confidence = round(
            len(best_matches) / total_keywords, 2
        )

        runner_up_count = max(
            (
                count
                for incident_type, count in match_counts.items()
                if incident_type != best_type
            ),
            default=0,
        )

        keyword_margin = round(
            (len(best_matches) - runner_up_count)
            / total_keywords,
            2,
        )

    severity = BASE_SEVERITY.get(best_type, "undetermined")

    return {
        "alert_id": alert["alert_id"],
        "predicted_type": best_type,
        "initial_severity": severity,
        "triage_confidence": triage_confidence,
        "matched_keywords": best_matches,
        "keyword_margin": keyword_margin,
        "keyword_match_counts": match_counts,
    }