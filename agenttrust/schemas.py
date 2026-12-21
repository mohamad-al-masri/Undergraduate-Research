"""
AgentTrust — Shared data schemas.

Alerts and inter-agent messages are passed as plain Python dicts that
follow the JSON structures defined in the AgentTrust architecture
(Phase 4). Using plain dicts (rather than a heavier framework like
Pydantic) keeps the prototype dependency-free and easy to inspect,
which matters for an undergraduate project where every data structure
should be explainable in the report without extra library detail.
"""

from __future__ import annotations
from typing import Any, Dict, List


def new_alert(
    alert_id: str,
    source: str,
    raw_text: str,
    timestamp: str,
    metadata: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Build a raw alert input matching the Agent 1 input schema."""
    return {
        "alert_id": alert_id,
        "source": source,
        "raw_text": raw_text,
        "timestamp": timestamp,
        "metadata": metadata or {},
    }


# Fixed, closed catalogue of allowed defensive actions and their risk
# tiers. This is the single source of truth referenced by the Response
# Recommendation Agent. Keeping it here (not inline in the agent)
# makes the "defensive-only, closed action set" design constraint from
# Phase 4 easy to point to directly in the report and in a code review.
ACTION_CATALOGUE: Dict[str, str] = {
    "Block suspicious IP": "high",
    "Force password reset": "medium",
    "Isolate host": "high",
    "Review logs": "low",
    "Notify analyst": "low",
    "Escalate to SOC team": "medium",
    "Block sender domain": "high",
}

RISK_TIER_ORDER = {"low": 0, "medium": 1, "high": 2}