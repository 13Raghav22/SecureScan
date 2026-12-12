"""Tests: Level 1 reputation providers, failures, consent and audit logging."""
import json
from dataclasses import replace

import pytest
import requests

import config
from modules import assessment, reputation
from modules.audit import AuditError, AuditLog, RateLimitError
from modules.public_observation import validate_public_url
from modules.target_validator import PUBLIC_OBSERVATION, TargetError
from tests.tests_support import FakeReply, RecordingSession, vt_body

TARGET = validate_public_url("https://example.com/shop?session=SECRET")
VT = replace(config.Settings(), virustotal_api_key="vt-secret-key")
GOOGLE = replace(config.Settings(), google_safe_browsing_api_key="g-secret-key")
RISK = replace(config.Settings(), google_web_risk_api_key="wr-secret-key")
ALL = replace(config.Settings(), virustotal_api_key="vt-secret-key",
              google_safe_browsing_api_key="g-secret-key",
              google_web_risk_api_key="wr-secret-key")


def check(settings, session):
    return reputation.check_reputation(TARGET, settings, session)


def by_name(results):
    return {r.provider: r for r in results}


# ---- missing keys -----------------------------------------------------------

def test_no_keys_means_all_unavailable_and_nothing_is_sent():
    session = RecordingSession()
    results = check(config.Settings(), session)
    assert [r.status for r in results] == ["Unavailable"] * 3
    assert session.calls == []
    assert reputation.summarize(results)[0] == "Unavailable"


def test_no_keys_needs_no_consent():
    result = assessment.run_public_observation("example.com",
                                               settings=config.Settings())
    assert result.level(1).status == "Unavailable"
    assert all(l.status == "Not authorized / skipped" for l in result.levels[1:])


def test_missing_key_for_one_provider_does_not_stop_the_others():
    session = RecordingSession(default=FakeReply(200, vt_body()))
    results = by_name(check(VT, session))
    assert results["VirusTotal"].status == "Completed"
    assert results["Google Safe Browsing"].status == "Unavailable"
    assert reputation.summarize(list(results.values()))[0] == "Completed"


# ---- VirusTotal -------------------------------------------------------------

def test_virustotal_clean_is_completed_but_not_a_security_claim():
    session = RecordingSession(default=FakeReply(200, vt_body()))
    vt = by_name(check(VT, session))["VirusTotal"]
    assert vt.status == "Completed" and "not show" in vt.reason
    assert vt.details["malicious"] == 0 and vt.reference_url.startswith("https://")


def test_virustotal_detection_is_findings_detected():
    session = RecordingSession(default=FakeReply(200, vt_body(malicious=4)))
    vt = by_name(check(VT, session))["VirusTotal"]
    assert vt.status == "Findings detected" and "4 of" in vt.confidence


def test_virustotal_unknown_url_is_inconclusive_and_never_submits():
    session = RecordingSession(default=FakeReply(404))
    vt = by_name(check(VT, session))["VirusTotal"]
    assert vt.status == "Inconclusive"
    assert {c["method"] for c in session.calls} == {"GET"}  # lookup only
    assert not any("analyses" in c["url"] or c["url"].endswith("/urls")
                   for c in session.calls)


def test_virustotal_falls_back_to_domain_data():
    session = RecordingSession({"/urls/": FakeReply(404),
                                "/domains/": FakeReply(200, vt_body())})
    vt = by_name(check(VT, session))["VirusTotal"]
    assert vt.status == "Completed" and vt.details["scope"] == "domain"


@pytest.mark.parametrize("outcome,words", [
    (FakeReply(429, headers={"Retry-After": "30"}), "rate limit"),
    (FakeReply(401), "API key"), (FakeReply(403), "API key"),
    (FakeReply(503), "service error"),
    (requests.Timeout(), "timed out"),
    (requests.ConnectionError(), "could not be reached"),
])
def test_provider_outages_are_unavailable_not_crashes(outcome, words):
    session = RecordingSession(default=outcome)
    results = check(ALL, session)
    assert all(r.status == "Unavailable" for r in results)
    assert all(words in r.reason for r in results)
    assert reputation.summarize(results)[0] == "Unavailable"


def test_rate_limit_shows_retry_after():
    session = RecordingSession(default=FakeReply(429, headers={"Retry-After": "42"}))
    assert "retry after 42" in check(VT, session)[0].reason


@pytest.mark.parametrize("reply", [
    FakeReply(200, "not json"), FakeReply(200, '{"unexpected": 1}'),
    FakeReply(200, '{"data": {"attributes": {"last_analysis_stats": "x"}}}'),
    FakeReply(418), FakeReply(200, b"x" * 1_100_000)])
def test_bad_provider_answers_are_failed(reply):
    vt = by_name(check(VT, RecordingSession(default=reply)))["VirusTotal"]
    assert vt.status == "Failed"


def test_unexpected_exception_in_one_provider_is_contained(monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setitem(reputation.CHECKS, "virustotal", broken)
    session = RecordingSession(default=FakeReply(200, "{}"))
    results = by_name(check(ALL, session))
    assert results["VirusTotal"].status == "Failed"
    assert results["Google Safe Browsing"].status == "Completed"


# ---- Google -----------------------------------------------------------------

def test_safe_browsing_match_and_clean():
    match = json.dumps({"matches": [{"threatType": "MALWARE"}]})
    hit = by_name(check(GOOGLE, RecordingSession(default=FakeReply(200, match))))
    assert hit["Google Safe Browsing"].status == "Findings detected"
    assert "MALWARE" in hit["Google Safe Browsing"].summary
    clean = by_name(check(GOOGLE, RecordingSession(default=FakeReply(200, "{}"))))
    assert clean["Google Safe Browsing"].status == "Completed"


def test_web_risk_match_and_clean():
    body = json.dumps({"threat": {"threatTypes": ["SOCIAL_ENGINEERING"]}})
    hit = by_name(check(RISK, RecordingSession(default=FakeReply(200, body))))
    assert hit["Google Web Risk"].status == "Findings detected"
    clean = by_name(check(RISK, RecordingSession(default=FakeReply(200, "{}"))))
    assert clean["Google Web Risk"].status == "Completed"


@pytest.mark.parametrize("settings,name,body", [
    (GOOGLE, "Google Safe Browsing", "[]"),
    (GOOGLE, "Google Safe Browsing", '{"matches": 5}'),
    (RISK, "Google Web Risk", "[]"),
    (RISK, "Google Web Risk", '{"threat": 5}')])
def test_google_structure_errors_are_failed(settings, name, body):
    got = by_name(check(settings, RecordingSession(default=FakeReply(200, body))))
    assert got[name].status == "Failed"


def test_aggregation_rules():
    ok = reputation.ProviderResult("A", "Completed", "")
    hit = reputation.ProviderResult("B", "Findings detected", "")
    down = reputation.ProviderResult("C", "Unavailable", "")
    unknown = reputation.ProviderResult("D", "Inconclusive", "")
    bad = reputation.ProviderResult("E", "Failed", "")
    assert reputation.summarize([ok, down])[0] == "Completed"
    assert reputation.summarize([ok, hit, down])[0] == "Findings detected"
    assert reputation.summarize([down, unknown])[0] == "Inconclusive"
    assert reputation.summarize([down, bad])[0] == "Failed"
    assert reputation.summarize([down, down])[0] == "Unavailable"
    assert reputation.summarize([])[0] == "Unavailable"
    assert "not show" in reputation.summarize([ok])[1]


# ---- privacy: what is sent and what is kept ---------------------------------

def test_query_string_and_key_are_not_in_urls_or_results(tmp_path):
    session = RecordingSession(default=FakeReply(200, vt_body()))
    result = assessment.run_public_observation(
        "https://example.com/shop?session=SECRET#frag", settings=ALL,
        consent=True, session=session)
    sent = json.dumps(session.calls, default=str)
    assert "SECRET" not in sent and "frag" not in sent
    for call in session.calls:
        assert not call["allow_redirects"] and call["timeout"] == 10.0
        assert "key=" not in call["url"] and "secret-key" not in call["url"]
        assert call.get("params") is None or "secret-key" not in json.dumps(
            call["params"])
    keys = {c["headers"].get("x-apikey") or c["headers"].get("X-Goog-Api-Key")
            for c in session.calls}
    assert keys == {"vt-secret-key", "g-secret-key", "wr-secret-key"}
    blob = json.dumps(result.to_dict()) + json.dumps(AuditLog().entries())
    assert "secret-key" not in blob and "SECRET" not in blob
    assert "secret-key" not in repr(ALL)
    assert any("query string" in w for w in result.warnings)


# ---- consent and fail-closed behaviour --------------------------------------

def test_consent_is_required_when_a_provider_is_configured():
    session = RecordingSession()
    with pytest.raises(TargetError, match="before the lookup"):
        assessment.run_public_observation("example.com", settings=VT,
                                          consent=False, session=session)
    assert session.calls == []
    denied = AuditLog().entries(event="denied")
    assert denied and denied[0]["mode"] == PUBLIC_OBSERVATION


def test_invalid_url_is_denied_and_audited():
    with pytest.raises(TargetError):
        assessment.run_public_observation("http://10.0.0.5", settings=VT,
                                          consent=True, session=RecordingSession())
    assert AuditLog().entries(event="denied")[0]["scan_type"] == "reputation"


def test_audit_failure_stops_the_lookup(monkeypatch):
    def broken(self, *a, **k):
        raise AuditError("disk full")
    monkeypatch.setattr(AuditLog, "record_start", broken)
    session = RecordingSession()
    with pytest.raises(TargetError, match="Nothing was sent"):
        assessment.run_public_observation("example.com", settings=VT, consent=True,
                                          session=session)
    assert session.calls == []


def test_audit_trail_of_a_lookup():
    session = RecordingSession(default=FakeReply(200, vt_body()))
    result = assessment.run_public_observation(
        "https://example.com/a?b=c", settings=VT, consent=True, session=session)
    events = [e for e in AuditLog().entries() if e["audit_ref"] == result.audit_ref]
    assert {e["event"] for e in events} == {"started", "completed"}
    started = next(e for e in events if e["event"] == "started")
    assert started["mode"] == PUBLIC_OBSERVATION and started["scan_type"] == "reputation"
    assert started["target"] == "https://example.com"  # no path or query logged
    assert "not contacted" in started["detail"]


def test_observation_rate_limit(monkeypatch):
    limited = replace(VT, observation_scans_per_minute=1)
    session = RecordingSession(default=FakeReply(200, vt_body()))
    assessment.run_public_observation("example.com", settings=limited, consent=True,
                                      session=session)
    calls = len(session.calls)
    with pytest.raises(RateLimitError):
        assessment.run_public_observation("example.org", settings=limited,
                                          consent=True, session=session)
    assert len(session.calls) == calls
    assert any("Rate limit" in e["detail"] for e in AuditLog().entries(event="denied"))


def test_reputation_lookups_do_not_use_up_scan_quotas():
    limited = replace(VT, observation_scans_per_minute=20)
    session = RecordingSession(default=FakeReply(200, vt_body()))
    for _ in range(8):
        assessment.run_public_observation("example.com", settings=limited,
                                          consent=True, session=session)
    assert all(e["mode"] == PUBLIC_OBSERVATION for e in AuditLog().entries(
        event="started"))
