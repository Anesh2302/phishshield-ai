"""Shared mapping from a file-analysis score/severity to a verdict and action.

Used by both the inline upload path and the isolated scanner job so the two
always agree on how a score is presented.
"""

from __future__ import annotations


def verdict_for_score(score: int) -> str:
    if score >= 65:
        return "malicious"
    if score >= 40:
        return "suspicious"
    if score >= 20:
        return "low_risk"
    return "benign"


def recommendation_for_severity(severity: str) -> str:
    if severity in ("high", "critical"):
        return "Do not open or execute this file. Keep it quarantined and escalate to your security team."
    if severity == "medium":
        return "Treat with caution and verify the source before opening."
    return "No strong indicators found, but static analysis is not proof of safety."
