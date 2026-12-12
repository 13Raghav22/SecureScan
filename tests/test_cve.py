"""Tests: CPE parsing, version matching, NVD client and saved matches.

All NVD records here are SIMULATED test data, not real vulnerabilities.
"""
import sqlite3

import pytest
import requests

import config
from modules import cve_lookup
from modules.database import SCHEMA, Database, DatabaseError
from modules.models import PortResult, ScanResult
from modules.vulnerability_engine import (build_match, evaluate,
                                          lookup_vulnerabilities, parse_cpe,
                                          select_cvss)

WIDGET = parse_cpe("cpe:2.3:a:acme:widget:2.5.0")


def entry(version="*", update="*", vulnerable=True, **limits):
    return {"vulnerable": vulnerable,
            "criteria": f"cpe:2.3:a:acme:widget:{version}:{update}:*:*:*:*:*:*",
            **limits}


def record(*entries, operator=None, score=7.5, cve="CVE-2099-0001", **extra):
    configuration = {"nodes": [{"operator": "OR", "cpeMatch": list(entries)}]}
    if operator:
        configuration["operator"] = operator
    metrics = {} if score is None else {"cvssMetricV31": [{
        "type": "Primary", "source": "test",
        "cvssData": {"version": "3.1", "baseScore": score}}]}
    return {"id": cve, "descriptions": [{"lang": "en", "value": "SIMULATED"}],
            "configurations": [configuration], "metrics": metrics, **extra}


def test_nmap_cpe_is_converted():
    cpe = parse_cpe("cpe:/a:openbsd:openssh:4.7p1")
    assert (cpe.version, cpe.update) == ("4.7", "p1")
    assert cpe.name() == "cpe:2.3:a:openbsd:openssh:4.7:p1:*:*:*:*:*:*"


@pytest.mark.parametrize("text", ["cpe:/o:linux:linux_kernel", "openssh 4.7",
                                  "cpe:2.3:a:acme:widget:*", "cpe:/a:acme:widget:-",
                                  "cpe:/a:ac me:widget:1"])
def test_incomplete_cpe_rejected(text):
    with pytest.raises(ValueError):
        parse_cpe(text)


@pytest.mark.parametrize("criteria,confidence,words", [
    (entry("2.5.0"), "Medium", "within"),
    (entry(versionStartIncluding="2.0", versionEndExcluding="3.0"), "Medium", "within"),
    (entry(versionEndIncluding="2.5"), "Medium", "within"),
    (entry(versionEndExcluding="2.5"), "Low", "do not appear"),
    (entry(versionStartExcluding="2.5.0"), "Low", "do not appear"),
    (entry(versionEndExcluding="2.10"), "Medium", "within"),  # not text order
    (entry(versionEndExcluding="3.0-beta"), "Low", "could not be compared"),
    (entry("2.4"), "Low", "do not appear"),
    (entry(), "Low", "every version"),
    (entry("2.5.0", "rc1"), "Low", "could not be compared"),
    (entry("2.5.0", vulnerable=False), "Low", "no readable")])
def test_version_matching(criteria, confidence, words):
    level, _, reason = evaluate(WIDGET, record(criteria))
    assert level == confidence and words in reason


def test_extra_conditions_and_other_products_lower_confidence():
    assert evaluate(WIDGET, record(entry("2.5.0"), operator="AND"))[0] == "Low"
    other = entry("2.5.0")
    other["criteria"] = other["criteria"].replace("widget", "gadget")
    assert evaluate(WIDGET, record(other))[0] == "Low"


def test_cvss_selection_prefers_primary_and_handles_none():
    metrics = {"cvssMetricV40": [{"type": "Secondary", "cvssData":
                                  {"version": "4.0", "baseScore": 9.9}}],
               "cvssMetricV2": [{"type": "Primary", "cvssData":
                                 {"version": "2.0", "baseScore": 5.0}}]}
    assert select_cvss(metrics)[:2] == (5.0, "2.0")
    assert select_cvss({}) == (None, "", "")


def test_keyword_match_is_never_confirmed():
    match = build_match(record(entry("2.5.0"), score=10.0), "widget 2.5")
    assert (match.confidence, match.verification) == ("Low", "Unverified")
    assert "NOT matched" in match.match_reason


def test_unscored_record_and_unsafe_reference():
    data = record(score=None, references=[{"url": "javascript:alert(1)"},
                                          {"url": "https://example.test/a"}])
    match = build_match(data, "x")
    assert match.severity == "Informational" and match.risk_score is None
    assert match.references == ["https://example.test/a"]


class FakeSession:
    def __init__(self, status=200, body=None, error=None):
        self.status, self.body, self.error, self.calls = status, body, error, []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        response = requests.Response()
        response.status_code = self.status
        response._content = self.body or b'{"vulnerabilities": []}'
        return response


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    cve_lookup._cache.clear()
    monkeypatch.setattr(cve_lookup.time, "sleep", lambda seconds: None)


def test_client_uses_official_url_header_key_and_cache():
    session = FakeSession()
    client = cve_lookup.NvdClient(config.Settings(nvd_api_key="dummy"), session)
    client.by_cpe(WIDGET.name())
    client.by_cpe(WIDGET.name())
    url, kwargs = session.calls[0]
    assert len(session.calls) == 1 and url == config.NVD_API_URL
    assert kwargs["headers"]["apiKey"] == "dummy" and "apiKey" not in kwargs["params"]
    assert kwargs["allow_redirects"] is False


@pytest.mark.parametrize("session", [
    FakeSession(403), FakeSession(404), FakeSession(503), FakeSession(body=b"<html>"),
    FakeSession(body=b"[]"), FakeSession(error=requests.Timeout()),
    FakeSession(error=requests.ConnectionError())])
def test_client_errors_are_reported(session):
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup.NvdClient(config.Settings(), session).by_id("CVE-2099-0001")


@pytest.mark.parametrize("kind,value", [("id", "CVE-1; x"), ("keyword", "a")])
def test_bad_searches_send_nothing(kind, value):
    session = FakeSession()
    with pytest.raises(cve_lookup.CveLookupError):
        lookup_vulnerabilities(kind, value,
                               cve_lookup.NvdClient(config.Settings(), session))
    assert session.calls == []


def test_lookup_skips_rejected_and_reports_truncation():
    class Client:
        def by_cpe(self, name):
            return {"totalResults": 9, "vulnerabilities": [
                {"cve": record(entry("2.5.0"))},
                {"cve": record(cve="CVE-2099-0002", vulnStatus="Rejected")}]}
    found = lookup_vulnerabilities("cpe", WIDGET.name(), Client())
    assert [m.cve_id for m in found.matches] == ["CVE-2099-0001"] and found.truncated


def saved_scan(db):
    return db.save_scan(ScanResult("127.0.0.1", "127.0.0.1", "nmap", "now", "now",
                                   open_ports=[PortResult(80)]))


def test_matches_verification_stats_and_cascade():
    db = Database()
    scan_id = saved_scan(db)
    match = build_match(record(entry("2.5.0"), score=9.8), "q", WIDGET, "cpe")
    db.save_matches(scan_id, 80, [match])
    row = db.list_matches(scan_id)[0]
    assert row["risk_score"] == 58.8 and db.stats()["severity"] == {"Critical": 1}
    with pytest.raises(ValueError):
        db.set_verification(row["id"], "Confirmed manually", "yes")
    db.set_verification(row["id"], "Not affected", "Vendor advisory shows backport")
    db.save_matches(scan_id, 80, [match])  # refresh keeps the human decision
    rows = db.list_matches(scan_id)
    assert len(rows) == 1 and rows[0]["verification"] == "Not affected"
    assert rows[0]["risk_score"] == 0 and db.stats()["severity"] == {}
    db.delete_scan(scan_id)
    assert db.list_matches(scan_id) == []


def test_matches_need_an_existing_port():
    db = Database()
    with pytest.raises(DatabaseError):
        db.save_matches(saved_scan(db), 22, [])


def test_phase5_database_is_upgraded_without_losing_history():
    old_schema = SCHEMA[:SCHEMA.index("CREATE TABLE IF NOT EXISTS cve_matches")]
    connection = sqlite3.connect(config.DATABASE_PATH)
    connection.executescript(old_schema + "PRAGMA user_version = 1;")
    connection.execute("INSERT INTO scans (scan_type,target,address,started_at,"
                       "finished_at,result_json) VALUES ('web','a','b','c','d','{}')")
    connection.commit()
    connection.close()
    db = Database()
    assert len(db.list_scans()) == 1 and db.list_matches(1) == []


@pytest.mark.parametrize("limit", ["versionEndIncluding", "versionEndExcluding"])
def test_patch_release_against_plain_limit_is_uncertain(limit):
    cpe = parse_cpe("cpe:/a:acme:widget:4.7p1")
    cpe = type(cpe)(cpe.part, cpe.vendor, cpe.product, "4.7", "p1")
    level, _, reason = evaluate(cpe, record(entry(**{limit: "4.7"})))
    assert level == "Low" and "could not be compared" in reason
