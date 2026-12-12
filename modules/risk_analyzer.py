"""CVSS severity bands and SecureScan's separate internal triage score."""
from __future__ import annotations

import math

CONFIRMED = "Confirmed manually"
NOT_AFFECTED = "Not affected"
UNVERIFIED = "Unverified"
VERIFICATION_STATUSES = (UNVERIFIED, CONFIRMED, NOT_AFFECTED)
# How much an unverified match counts compared with a manually confirmed one.
CONFIDENCE_WEIGHTS = {"Medium": 0.6, "Low": 0.3}


def classify_cvss(score: float | None) -> str:
    """Severity band for a CVSS base score. 0.0 or no score is Informational."""
    if score is None:
        return "Informational"
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        raise ValueError("A CVSS score must be between 0.0 and 10.0.")
    score = round(score, 1)
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low" if score >= 0.1 else "Informational"


def triage_score(cvss: float | None, confidence: str,
                 verification: str = UNVERIFIED) -> float | None:
    """SecureScan triage score, 0-100, used only to order review work.

    score = CVSS x 10 x weight, where weight is 1.0 if confirmed manually,
    0.6 for Medium confidence and 0.3 for Low confidence. "Not affected" is 0.
    This is NOT CVSS, a probability, or a published standard.
    Returns None when it cannot be calculated (unknown is not the same as safe).
    """
    if verification not in VERIFICATION_STATUSES:
        raise ValueError("Unknown verification status.")
    if verification == NOT_AFFECTED:
        return 0.0
    if cvss is None:
        return None
    classify_cvss(cvss)  # validates the range
    weight = 1.0 if verification == CONFIRMED else CONFIDENCE_WEIGHTS.get(confidence)
    return None if weight is None else round(cvss * 10 * weight, 1)
