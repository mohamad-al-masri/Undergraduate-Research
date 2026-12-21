"""
AgentTrust sample test cases.

Covers all 8 required scenarios from the project brief, plus one
deliberately ambiguous alert used in Phase 5/6 to test how the trust
score and uncertainty penalty behave when evidence is weak or
contradictory. All alerts are synthetic/simulated data — no real
network traffic, credentials, or identifying information.
"""

from __future__ import annotations
from ..schemas import new_alert

TEST_CASES = [
    new_alert(
        alert_id="TC-01-SSH-BRUTEFORCE",
        source="SSH_log",
        raw_text=(
            "2026-07-10T02:14:31 sshd: Failed password for invalid user admin "
            "from 203.0.113.45 port 51422 ssh2. Authentication failure. "
            "12 failed attempts in 3 minutes. user=admin"
        ),
        timestamp="2026-07-10T02:14:31",
    ),
    new_alert(
        alert_id="TC-02-PHISHING",
        source="email_gateway",
        raw_text=(
            "Phishing alert: message from spoofed sender billing@secure-paypa1.xyz "
            "contains suspicious link requesting credential harvest of employee "
            "login details. Reported by user=jsmith"
        ),
        timestamp="2026-07-10T09:02:11",
    ),
    new_alert(
        alert_id="TC-03-MALWARE",
        source="EDR",
        raw_text=(
            "Malware detected: trojan identified in downloaded file. "
            "File hash: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef flagged as ransomware "
            "by signature engine. user=finance01"
        ),
        timestamp="2026-07-10T14:47:02",
    ),
    new_alert(
        alert_id="TC-04-POWERSHELL",
        source="EDR",
        raw_text=(
            'Suspicious PowerShell execution detected. '
            'command="powershell.exe -EncodedCommand JABzAGUAcgB2AGUAcgA=" '
            'user=svc_backup. Encoded execution flagged for investigation.'
        ),
        timestamp="2026-07-10T22:10:55",
    ),
    new_alert(
        alert_id="TC-05-IMPOSSIBLE-TRAVEL",
        source="identity_provider",
        raw_text=(
            "Impossible travel detected for user=rlee: login from unusual location. "
            "Geolocation anomaly: previous login 40 minutes earlier from a location "
            "9,000km away. ip_addresses 198.51.100.23 and 203.0.113.9"
        ),
        timestamp="2026-07-11T03:22:40",
    ),
    new_alert(
        alert_id="TC-06-DATA-EXFILTRATION",
        source="DLP",
        raw_text=(
            "Data exfiltration alert: large outbound transfer of 4.2GB detected "
            "from host to external IP 198.51.100.77. Unusual upload volume for "
            "user=contractor02 outside business hours."
        ),
        timestamp="2026-07-11T23:58:19",
    ),
    new_alert(
        alert_id="TC-07-PRIVILEGE-ESCALATION",
        source="EDR",
        raw_text=(
            'Privilege escalation detected: user=tempuser '
            'added to the Linux sudo group. '
            'command="usermod -aG sudo tempuser" '
            'No approved change request was recorded.'
        ),
        timestamp="2026-07-12T11:05:00",
    ),
    new_alert(
        alert_id="TC-08-SUSPICIOUS-DNS",
        source="DNS_log",
        raw_text=(
            "Suspicious domain queried repeatedly: xj29fbqz.ru resembling DGA "
            "output, consistent with beaconing behaviour. ip_addresses "
            "203.0.113.201"
        ),
        timestamp="2026-07-12T16:40:03",
    ),
    # Deliberate edge case: minimal, ambiguous evidence -> should
    # produce a lower trust score and a larger uncertainty penalty.
    new_alert(
        alert_id="TC-09-AMBIGUOUS-EDGE-CASE",
        source="generic_log",
        raw_text="Unusual activity reported. No further details available.",
        timestamp="2026-07-13T05:00:00",
    ),
]