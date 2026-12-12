"""Tests: CVSS bands and the internal triage score."""
import pytest

from modules.risk_analyzer import (CONFIRMED, NOT_AFFECTED, classify_cvss,
                                   triage_score)


@pytest.mark.parametrize("score,band", [
    (None, "Informational"), (0.0, "Informational"), (0.1, "Low"), (3.9, "Low"),
    (4.0, "Medium"), (6.9, "Medium"), (7.0, "High"), (8.9, "High"),
    (9.0, "Critical"), (10.0, "Critical")])
def test_cvss_boundaries(score, band):
    assert classify_cvss(score) == band


@pytest.mark.parametrize("score", [-0.1, 10.1, float("nan")])
def test_invalid_scores_rejected(score):
    with pytest.raises(ValueError):
        classify_cvss(score)


def test_triage_score():
    assert triage_score(10.0, "Medium") == 60.0
    assert triage_score(10.0, "Low") == 30.0
    assert triage_score(9.8, "Low", CONFIRMED) == 98.0
    assert triage_score(9.8, "Medium", NOT_AFFECTED) == 0.0
    assert triage_score(None, "Medium") is None
    assert triage_score(9.8, "Not assessed") is None
