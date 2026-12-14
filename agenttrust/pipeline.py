"""
AgentTrust pipeline orchestrator.

Chains Agents 1-5 in sequence, passing each agent's output forward.
Nothing is overwritten or discarded — every intermediate result is
kept in `intermediate_results` alongside the final report, which
supports the auditability/explainability principle from Phase 4
(the full reasoning trail can be inspected, not just the final answer).
"""

from __future__ import annotations
from typing import Any, Dict

from .agents import triage_agent, evidence_agent, threat_agent, response_agent, trust_agent


def run_pipeline(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Run a single alert through the full five-agent AgentTrust pipeline.

    Returns a dict with the final incident response report plus the
    intermediate output of every agent, for auditing and testing.
    """
    triage_result = triage_agent.run(alert)
    evidence_result = evidence_agent.run(alert, triage_result)
    threat_result = threat_agent.run(triage_result, evidence_result)
    response_result = response_agent.run(threat_result)
    final_report = trust_agent.run(
        alert, triage_result, evidence_result, threat_result, response_result
    )

    return {
        "final_report": final_report,
        "intermediate_results": {
            "triage": triage_result,
            "evidence": evidence_result,
            "threat_analysis": threat_result,
            "response_recommendation": response_result,
        },
    }