"""
Agent 5 — Trust and Explanation Agent.

Computes the weighted trust score, determines whether human approval
is required, and generates a natural-language explanation. This agent
reads the outputs of Agents 1-4 only — it never re-derives evidence or
re-classifies the threat, preserving the separation of concerns from
the Phase 4 architecture.

Trust Score = 0.60*E + 0.40*M - U

  E = Evidence Completeness
  M = Keyword Match Margin
  U = Uncertainty Penalty (k * stddev(E, M))

Human approval logic:
  human_approval_required = (trust_score < THRESHOLD) OR (max risk tier == "high")
"""

from __future__ import annotations
import statistics
from typing import Any, Dict

from ..schemas import RISK_TIER_ORDER

THRESHOLD = 70.0
UNCERTAINTY_K = 0.5
EVIDENCE_WEIGHT = 0.60
MARGIN_WEIGHT = 0.40



def _max_risk_tier(recommended_actions: list[Dict[str, Any]]) -> str:
    if not recommended_actions:
        return "low"
    return max(recommended_actions, key=lambda a: RISK_TIER_ORDER[a["risk_tier"]])["risk_tier"]


def _build_explanation(
    alert_id: str,
    triage_result: Dict[str, Any],
    evidence_result: Dict[str, Any],
    threat_result: Dict[str, Any],
    trust_score: float,
    breakdown: Dict[str, float],
    approval_required: bool,
    approval_reason: str,
) -> str:
    evidence = evidence_result["extracted_evidence"]
    evidence_count = sum(len(v) for v in evidence.values())
    top_candidate = threat_result["candidate_attack_types"][0]

    if top_candidate["mapping_status"] == "candidate":
        mapping_explanation = (
            f"Possible MITRE ATT&CK association: "
            f"{top_candidate['mitre_technique']}. "
            "The technique is not independently confirmed."
        )
    else:
        mapping_explanation = (
            "Insufficient evidence to assign a specific "
            "MITRE ATT&CK technique."
        )

    lines = [
        f"Alert {alert_id} was classified as '{triage_result['predicted_type']}' "
        f"with an initial triage confidence of {triage_result['triage_confidence']}.",
        f"{evidence_count} evidence item(s) were extracted, giving an evidence "
        f"completeness score of {evidence_result['evidence_completeness']}.",
        mapping_explanation,
        f"Evidence completeness is {breakdown['evidence_completeness']}/100 "
        f"and the keyword match margin is {breakdown['keyword_margin']}/100. "
        f"After applying an uncertainty penalty of "
        f"{breakdown['uncertainty_penalty']}, "
        f"the overall trust score is {trust_score}/100. "
        f"Response risk is evaluated separately for human approval.",
    ]

    if approval_required:
        lines.append(
            f"Human approval is required: {approval_reason}."
        )
    else:
        lines.append(
            "The approval rule does not require human approval for these recommendations. "
            "No action is executed by the prototype."
        )

    return " ".join(lines)


def run(
    alert: Dict[str, Any],
    triage_result: Dict[str, Any],
    evidence_result: Dict[str, Any],
    threat_result: Dict[str, Any],
    response_result: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Compute the trust score, approval flag, and explanation.

    Returns the FINAL incident response report matching the Phase 4
    output schema.
    """
    E = evidence_result["evidence_completeness"] * 100
    M = triage_result["keyword_margin"] * 100

    max_risk = _max_risk_tier(
    response_result["recommended_actions"]
    )

    U = round(
    UNCERTAINTY_K * statistics.pstdev([E, M]), 2
    )

    raw_score = (
    EVIDENCE_WEIGHT * E
    + MARGIN_WEIGHT * M
    - U
    )

    trust_score = round(
    max(0.0, min(100.0, raw_score)), 2
    )

    approval_required = (trust_score < THRESHOLD) or (max_risk == "high")

    if trust_score < THRESHOLD and max_risk == "high":
        approval_reason = "trust score below threshold and a high-risk action was recommended"
    elif trust_score < THRESHOLD:
        approval_reason = "trust score below threshold"
    elif max_risk == "high":
        approval_reason = "a high-risk action was recommended"
    else:
        approval_reason = "not applicable"

    breakdown = {
    "evidence_completeness": round(E, 2),
    "keyword_margin": round(M, 2),
    "uncertainty_penalty": U,
    }

    explanation = _build_explanation(
        alert["alert_id"], triage_result, evidence_result, threat_result,
        trust_score, breakdown, approval_required, approval_reason,
    )

    return {
        "alert_id": alert["alert_id"],
        "incident_summary": (
            f"Unclassified alert from {alert['source']}, severity: {triage_result['initial_severity']}."
            if triage_result["predicted_type"] == "unknown" else
            f"{triage_result['predicted_type'].replace('_', ' ').title()} alert "
            f"from {alert['source']}, severity: {triage_result['initial_severity']}."
        ),
        "extracted_evidence": evidence_result["extracted_evidence"],
        "possible_incident_type": threat_result["primary_classification"],
        "severity_level": triage_result["initial_severity"],
        "trust_score": trust_score,
        "trust_breakdown": breakdown,
        "explanation": explanation,
        "recommended_actions": response_result["recommended_actions"],
        "human_approval_required": approval_required,
        "approval_reason": approval_reason,
    }