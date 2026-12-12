"""Tests: four-level statuses, authorized behaviour, the unified PDF and storage."""
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import config
from modules import assessment as A
from modules.database import Database
from modules.models import Finding, PortResult, ScanResult
from modules.report_generator import (assessment_filename, assessment_summary,
                                      build_assessment_report)
from modules.reputation import ProviderResult
from modules.target_validator import LOCAL_LAB, PUBLIC_OBSERVATION, PUBLIC_WEB
from modules.web_scanner import EndpointResult, WebScanResult, run_web_scan
from tests.test_report import text_of
from tests.tests_support import FakeReply, RecordingSession, vt_body

VT = replace(config.Settings(), virustotal_api_key="vt-secret-key")
SEVEN = ["Completed", "Findings detected", "Not authorized / skipped",
         "Not applicable", "Unavailable", "Inconclusive", "Failed"]


def web(findings=(), reachable=True):
    return WebScanResult("lab.test", "127.0.0.1", "2026-11-01T10:00:00+00:00",
                         "2026-11-01T10:00:01+00:00", findings=list(findings),
                         endpoints=[EndpointResult("http://lab.test/", reachable,
                                                   200 if reachable else None)],
                         mode=LOCAL_LAB)


def network(ports=()):
    return ScanResult("127.0.0.1", "127.0.0.1", "builtin", "2026-11-01T10:00:00+00:00",
                      "2026-11-01T10:00:01+00:00", ports_scanned=100,
                      open_ports=list(ports))


def build(**kw):
    base = dict(target="lab.test", requested="http://lab.test/", mode=LOCAL_LAB)
    return A.build_assessment(**{**base, **kw})


def test_exactly_the_seven_required_statuses():
    assert list(A.STATUSES) == SEVEN
    with pytest.raises(ValueError):
        A._level(1, "Passed", "x")


# ---- the unauthorized public URL result (the required table) ----------------

def test_unauthorized_public_observation_table():
    session = RecordingSession(default=FakeReply(200, vt_body()))
    r = A.run_public_observation("https://example.com", settings=VT, consent=True,
                                 session=session)
    assert [(l.level, l.name) for l in r.levels] == [
        (1, "Public URL Intelligence"), (2, "Passive Web Assessment"),
        (3, "Network Assessment"), (4, "Advanced Assessment")]
    assert r.level(1).status == "Completed"
    for number in (2, 3, 4):
        level = r.level(number)
        assert level.status == "Not authorized / skipped"
        assert "authorization unavailable" in level.reason
    # Skipped levels contribute nothing that could look like a pass.
    assert not (r.findings or r.ports or r.endpoints or r.tls)


# ---- statuses for authorized assessments -------------------------------------

def test_authorized_web_statuses():
    clean = build(web=web(), reputation=None, overrides={
        1: ("Not applicable", "lab"), 3: ("Not authorized / skipped", "none"),
        4: ("Not applicable", A.LEVEL4_REASON)})
    assert [l.status for l in clean.levels] == [
        "Not applicable", "Completed", "Not authorized / skipped", "Not applicable"]
    found = build(web=web([Finding("Missing header", "medium", "e", "r",
                                   "http://lab.test/")]))
    assert found.level(2).status == "Findings detected"
    assert found.level(2).finding_count == 1
    dead = build(web=web(reachable=False))
    assert dead.level(2).status == "Inconclusive"
    failed = build(overrides={2: ("Failed", "The scan failed: timeout")})
    assert failed.level(2).status == "Failed" and "timeout" in failed.level(2).reason


def test_unrequested_levels_default_to_skipped_never_completed():
    r = build()
    assert [l.status for l in r.levels] == ["Not authorized / skipped"] * 4


def test_level3_ports_and_review_findings():
    r = build(network=network([PortResult(22, "ssh"), PortResult(23, "telnet")]))
    assert r.level(3).status == "Findings detected"
    assert [f.title for f in r.findings] == ["Open port 23 (telnet) should be reviewed"]
    assert r.findings[0].severity == "Informational" and r.findings[0].confidence
    assert len(r.ports) == 2
    quiet = build(network=network([PortResult(22, "ssh")]))
    assert quiet.level(3).status == "Completed" and not quiet.findings


def test_finding_fields_and_cvss_separation():
    legacy = Finding("Missing CSP", "low", "no header", "add header", "http://x/")
    r = build(web=web([legacy]), network=network(), cve_matches=[
        {"cve_id": "CVE-2024-0001", "port": 22, "severity": "High",
         "confidence": "Medium", "verification": "Unverified", "cvss_score": 8.1,
         "risk_score": 40.5, "description": "d", "match_reason": "version match"},
        {"cve_id": "CVE-2024-0002", "port": 80, "severity": "High",
         "confidence": "Low", "verification": "Unverified", "cvss_score": None,
         "risk_score": None, "description": "d", "match_reason": "m"},
        {"cve_id": "CVE-2024-0003", "port": 80, "severity": "Low",
         "confidence": "Low", "verification": "Not affected", "cvss_score": 3.0,
         "risk_score": 0.0, "description": "d", "match_reason": "m"}])
    web_finding = next(f for f in r.findings if f.title == "Missing CSP")
    assert web_finding.severity == "Low" and web_finding.cvss_score is None
    assert web_finding.description and web_finding.source and web_finding.recommendation
    cves = {f.cve_id: f for f in r.findings if f.cve_id}
    assert set(cves) == {"CVE-2024-0001", "CVE-2024-0002"}  # Not affected excluded
    assert cves["CVE-2024-0001"].cvss_score == 8.1
    assert cves["CVE-2024-0001"].internal_risk_score == 40.5  # kept separate
    assert cves["CVE-2024-0002"].cvss_score is None  # never invented


def test_reputation_is_kept_apart_from_findings():
    flagged = ProviderResult("VirusTotal", "Findings detected", "3 engines")
    r = build(mode=PUBLIC_WEB, reputation=[flagged])
    assert r.level(1).status == "Findings detected" and r.findings == []
    assert r.reputation[0].provider == "VirusTotal"


def test_level1_for_authorized_modes(monkeypatch):
    providers, override = A.level1_for_authorized("http://192.168.1.5", LOCAL_LAB,
                                                  config.Settings(), consent=True)
    assert providers is None and override[0] == "Not applicable"
    providers, override = A.level1_for_authorized("https://example.com", PUBLIC_WEB,
                                                  VT, consent=False)
    assert providers is None and override[0] == "Not authorized / skipped"
    providers, override = A.level1_for_authorized(
        "https://example.com", PUBLIC_WEB, VT, consent=True,
        session=RecordingSession(default=FakeReply(200, vt_body())))
    assert override is None and providers[0].status == "Completed"


def test_level1_refusal_is_reported_as_unavailable_not_a_crash():
    providers, override = A.level1_for_authorized(
        "http://10.0.0.5/", PUBLIC_WEB, VT, consent=True,
        session=RecordingSession())
    assert providers is None and override[0] == "Unavailable"


# ---- the existing authorized scanning workflow still works -------------------

@pytest.fixture
def lab_site():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>lab</html>")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_authorized_local_lab_scan_feeds_the_unified_result(lab_site):
    settings = replace(config.Settings(), http_timeout=3, public_web_ports=(80, 443))
    scan = run_web_scan(lab_site, authorized=True, settings=settings, mode=LOCAL_LAB)
    r = A.build_assessment(
        target=scan.target, requested=lab_site, mode=LOCAL_LAB, address=scan.address,
        audit_ref=scan.audit_ref, web=scan, overrides={
            1: ("Not applicable", "Private and lab targets are never sent to "
                "external reputation providers."),
            3: ("Not authorized / skipped", "no network scan"),
            4: ("Not applicable", A.LEVEL4_REASON)})
    assert r.level(2).status in ("Completed", "Findings detected")
    assert r.endpoints and any(e["reachable"] for e in r.endpoints)
    pdf = build_assessment_report(r.to_dict(), compress=False)
    assert pdf.startswith(b"%PDF") and "Localhost" not in text_of(pdf)
    # the original authorization gate is untouched
    with pytest.raises(ValueError):
        run_web_scan(lab_site, authorized=False, settings=settings, mode=LOCAL_LAB)


# ---- PDF -----------------------------------------------------------------------

def _text(result):
    return text_of(build_assessment_report(result.to_dict(), "A Student",
                                           compress=False))


def test_pdf_for_public_observation():
    session = RecordingSession(default=FakeReply(200, vt_body(malicious=2)))
    r = A.run_public_observation("https://example.com", settings=VT, consent=True,
                                 session=session)
    pdf = build_assessment_report(r.to_dict(), "A Student", compress=False)
    assert pdf.startswith(b"%PDF") and pdf.rstrip().endswith(b"%%EOF")
    text = text_of(pdf)
    for expected in (
            "UnifiedFour-LevelAssessmentReport", "PublicObservation", "example.com",
            "Executivesummary", "Executionstatusofthefourlevels",
            "PublicURLIntelligence", "PassiveWebAssessment", "NetworkAssessment",
            "AdvancedAssessment", "Notauthorized/skipped", "authorizationunavailable",
            "Skippedoruntestedassessments", "Reputationintelligence",
            "VirusTotal", "Findingsdetected",
            "Alevelthatwasnottestedisnotalevelthatpassed",
            "Assessmentlimitations", "AStudent", "Assessmentdateandtime",
            "Recommendations"):
        assert expected in text, expected


def test_pdf_states_scope_and_no_security_claim():
    r = A.run_public_observation("https://example.com", settings=config.Settings())
    text = _text(r)
    assert "Norequestwassenttothetargetwebsite" in text
    assert "doesnotcertifythatthetargetissecure" in text
    assert "Unavailable" in text


def test_pdf_for_authorized_assessment_with_findings_and_cve():
    bad = Finding("<b>Bold</b> <img src='file:///etc/passwd'/>", "high",
                  "evidence " * 200, "fix it", "http://lab.test/")
    r = build(web=web([bad]), network=network([PortResult(23, "telnet")]),
              cve_matches=[{"cve_id": "CVE-2024-0001", "port": 23,
                            "severity": "High", "confidence": "Medium",
                            "verification": "Unverified", "cvss_score": 9.8,
                            "risk_score": 55.0, "description": "d",
                            "match_reason": "m"}],
              overrides={1: ("Not applicable", "lab"),
                         4: ("Not applicable", A.LEVEL4_REASON)})
    text = _text(r)
    for expected in ("CVE-2024-0001", "CVSS", "9.8", "SecureScantriagescore(notCVSS)",
                     "Detectionsource", "Confidence", "Supportingtechnicaldata",
                     "Notapplicable", "Openport23", "Recommendation"):
        assert expected in text, expected
    assert "passwd" in text  # shown as plain text, not interpreted as an image


def test_pdf_handles_every_status_and_empty_data():
    r = build(overrides={1: ("Failed", "boom"), 2: ("Inconclusive", "x"),
                         3: ("Unavailable", "y"), 4: ("Not applicable", "z")})
    assert build_assessment_report(r.to_dict()).startswith(b"%PDF")


def test_summary_never_claims_secure():
    r = build(web=web(), overrides={1: ("Not applicable", "x"),
                                    3: ("Not authorized / skipped", "y"),
                                    4: ("Not applicable", "z")})
    joined = " ".join(assessment_summary(r.to_dict()))
    assert "NOT reported as passed" in joined and "does not certify" in joined


# ---- storage ---------------------------------------------------------------------

def test_assessment_round_trip_and_report_from_saved_data():
    r = A.run_public_observation("https://example.com", settings=config.Settings())
    db = Database()
    assessment_id = db.save_assessment(r)
    assert db.list_assessments()[0]["id"] == assessment_id
    saved = db.get_assessment(assessment_id)
    assert saved["mode"] == PUBLIC_OBSERVATION
    assert [l["status"] for l in saved["data"]["levels"]][1:] == [
        "Not authorized / skipped"] * 3
    assert build_assessment_report(saved["data"]).startswith(b"%PDF")
    assert assessment_filename(assessment_id, saved["started_at"]).endswith(".pdf")
    assert db.get_assessment(999) is None
    # Existing scan history is separate and unaffected.
    assert db.list_scans() == []


def test_existing_database_is_upgraded_in_place(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    connection = sqlite3.connect(path)
    connection.executescript(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_type TEXT "
        "NOT NULL CHECK (scan_type IN ('network','web')), target TEXT NOT NULL, "
        "address TEXT NOT NULL, engine TEXT NOT NULL DEFAULT '', started_at TEXT "
        "NOT NULL, finished_at TEXT NOT NULL, result_json TEXT NOT NULL);"
        "INSERT INTO scans (scan_type, target, address, started_at, finished_at, "
        "result_json) VALUES ('web','old.test','1.2.3.4','t','t','{}');"
        "PRAGMA user_version = 2;")
    connection.commit()
    connection.close()
    db = Database(path)
    assert db.list_scans()[0]["target"] == "old.test"  # history preserved
    assert db.list_assessments() == []
