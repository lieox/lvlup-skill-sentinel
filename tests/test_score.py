from datetime import datetime, timedelta, timezone

from sentinel.common import Candidate
from sentinel.score import score_candidate, band_label


def _days_ago(n: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=n)).date().isoformat()


def test_official_owner_scores_high():
    # Relative date: a fixed one loses freshness points as the calendar moves on.
    c = Candidate(name="skills", publisher="anthropics", stars=1000,
                  last_updated=_days_ago(30), license="MIT")
    score_candidate(c)
    assert c.score >= 70


def test_anonymous_new_scores_low():
    c = Candidate(name="x", publisher="", stars=0, last_updated="", license="")
    score_candidate(c)
    assert c.score < 40


def test_requires_code_execution_penalized():
    base = Candidate(name="a", publisher="someone", stars=10, last_updated="2026-06-01")
    needs = Candidate(name="a", publisher="someone", stars=10, last_updated="2026-06-01",
                      requires_code_execution=True)
    score_candidate(base)
    score_candidate(needs)
    assert needs.score < base.score


def test_band_label_thresholds():
    assert band_label(90) == "excellent"
    assert band_label(65) == "good"
    assert band_label(45) == "moderate"
    assert band_label(10) == "weak/unknown"


def test_updated_today_gets_maintenance_points():
    today = Candidate(name="a", publisher="someone", stars=10, last_updated=_days_ago(0))
    recent = Candidate(name="a", publisher="someone", stars=10, last_updated=_days_ago(30))
    score_candidate(today)
    score_candidate(recent)
    assert today.score == recent.score
