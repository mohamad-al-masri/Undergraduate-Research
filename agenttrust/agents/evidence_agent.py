"""
Agent 2 — Evidence Extraction Agent (rule-based / regex).

Extracts indicators of compromise (IOCs) from the raw alert text:
IP addresses, usernames, domains, timestamps, file hashes, and
command strings. Deliberately regex-based rather than a full NLP/NER
pipeline, per the Week 3 scoping decision — this keeps the component
buildable and testable within the undergraduate timeframe while still
producing genuinely useful structured evidence.
"""

from __future__ import annotations
import re
from typing import Any, Dict, List

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|info|biz)\b")
HASH_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{64}\b")  # MD5 or SHA-256
TIMESTAMP_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
USERNAME_PATTERN = re.compile(r"user[=:]\s*([a-zA-Z0-9_.\-]+)", re.IGNORECASE)
COMMAND_PATTERN = re.compile(r"command[=:]\s*(.+)", re.IGNORECASE)

# Which evidence fields are "expected" for each incident type. Used to
# compute evidence_completeness: how many of the expected fields were
# actually found, as a fraction. This score feeds directly into the
# trust score's Evidence Quality (E) term.
EXPECTED_FIELDS: Dict[str, List[str]] = {
    "ssh_bruteforce": ["ip_addresses", "usernames", "timestamps"],
    "phishing": ["domains", "timestamps"],
    "malware": ["file_hashes", "timestamps"],
    "suspicious_powershell": ["commands", "usernames", "timestamps"],
    "impossible_travel": ["ip_addresses", "usernames", "timestamps"],
    "data_exfiltration": ["ip_addresses", "usernames", "timestamps"],
    "privilege_escalation": ["usernames", "commands", "timestamps"],
    "suspicious_dns": ["domains", "ip_addresses", "timestamps"],
    "unknown": [],
}


def run(alert: Dict[str, Any], triage_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract structured evidence from raw alert text.

    Returns a dict matching the Agent 2 output schema from Phase 4.
    """
    text = alert["raw_text"]

    extracted = {
        "ip_addresses": sorted(set(IP_PATTERN.findall(text))),
        "usernames": sorted(set(USERNAME_PATTERN.findall(text))),
        "domains": sorted(set(DOMAIN_PATTERN.findall(text))),
        "timestamps": sorted(set(TIMESTAMP_PATTERN.findall(text))) or [alert["timestamp"]],
        "file_hashes": sorted(set(HASH_PATTERN.findall(text))),
        "commands": [m.strip() for m in COMMAND_PATTERN.findall(text)],
    }

    incident_type = triage_result["predicted_type"]
    expected = EXPECTED_FIELDS.get(incident_type, EXPECTED_FIELDS["unknown"])
    found = sum(1 for field in expected if extracted.get(field))
    # An unknown classification cannot receive credit merely for the alert timestamp.
    if incident_type == "unknown":
        evidence_completeness = 0.0
    else:
        evidence_completeness = round(found / len(expected), 2) if expected else 0.0

    return {
        "alert_id": alert["alert_id"],
        "extracted_evidence": extracted,
        "evidence_completeness": evidence_completeness,
    }