"""Tests: PDF report content, safety and edge cases."""
import re

import pytest

from make_sample_report import sample_inputs
from modules.database import Database
from modules.models import Finding, PortResult, ScanResult
from modules.report_generator import (build_report, recommendations,
                                      report_filename, summary_sentences)
from modules.web_scanner import EndpointResult, WebScanResult


def text_of(pdf: bytes) -> str:
    """Text drawn in an UNCOMPRESSED ReportLab PDF, with spaces removed."""
    pieces = re.findall(rb"\((?:\\.|[^\\)])*\)", pdf)
    joined = b"".join(p[1:-1] for p in pieces).decode("latin-1")
    return re.sub(r"\\(.)", r"\1", joined).replace(" ", "")


def saved(result):
    db = Database()
    scan_id = db.save_scan(result)
    return db.get_scan(scan_id), db.list_matches(scan_id)


def web_result(findings, reachable=True):
    return WebScanResult("localhost", "127.0.0.1", "2026-11-01T10:00:00+00:00",
                         "2026-11-01T10:00:01+00:00", findings=findings,
                         endpoints=[EndpointResult("http://localhost/", reachable)])


def network_result(ports):
    return ScanResult("127.0.0.1", "127.0.0.1", "nmap",
                      "2026-11-01T10:00:00+00:00", "2026-11-01T10:00:01+00:00",
                      ports_scanned=100, open_ports=ports)


def test_report_has_all_sections():
    scan, matches = saved(web_result([Finding("Missing header", "medium",
                                              "evidence here", "add it")]))
    pdf = build_report(scan, matches, "A Student", compress=False)
    assert pdf.startswith(b"%PDF") and pdf.rstrip().endswith(b"%%EOF")
    text = text_of(pdf)
    for expected in ("WebSecurityAssessmentReport", "Executivesummary",
                     "methodology", "Severitybreakdown", "Openports",
                     "technicalevidence", "CVErecords", "Recommendations",
                     "Limitationsanddisclaimer", "AStudent", "Missingheader",
                     "evidencehere"):
        assert expected in text, expected
    assert "SAMPLE" not in text


def test_hostile_text_is_printed_not_interpreted():
    nasty = '<img src="/etc/passwd"/> <b>unclosed & \x1b[31m नम'
    scan, matches = saved(web_result([Finding(nasty, "low", nasty, nasty, nasty)]))
    pdf = build_report(scan, matches, nasty, compress=False)
    assert "<imgsrc=" in text_of(pdf) and b"/Subtype /Image" not in pdf


def test_large_reports_span_pages():
    ports = [PortResult(p, banner="A" * 200) for p in range(1, 301)]
    scan, _ = saved(network_result(ports))
    assert len(re.findall(rb"/Type /Page\b", build_report(scan))) > 5


def test_very_long_finding_does_not_break_layout():
    scan, _ = saved(web_result([Finding("T" * 500, "high", "x" * 8000, "y " * 2000)]))
    assert build_report(scan).startswith(b"%PDF")


def test_empty_network_report():
    scan, _ = saved(network_result([]))
    assert "Noopenportswererecorded" in text_of(build_report(scan, compress=False))


def test_summary_is_honest():
    scan, _ = saved(web_result([], reachable=False))
    summary = " ".join(summary_sentences(scan, []))
    assert "incomplete" in summary and "does not certify" in summary
    assert "does not show that none apply" in summary


def test_recommendations_cover_cves_and_risky_ports():
    scan, _ = saved(network_result([PortResult(23)]))
    match = {"cve_id": "CVE-2099-0001", "verification": "Unverified"}
    advice = " ".join(recommendations(scan, [match]))
    assert "Verify each" in advice and "Telnet" in advice
    assert "Fix manually confirmed" not in advice
    match["verification"] = "Confirmed manually"
    assert "CVE-2099-0001" in recommendations(scan, [match])[0]


def test_sample_report_is_labelled():
    scan, matches = sample_inputs()
    text = text_of(build_report(scan, matches, sample=True, compress=False))
    assert "SAMPLEREPORT" in text and "NOTAREALASSESSMENT" in text


@pytest.mark.parametrize("started", ["2026-11-01T10:00:00", "../../etc"])
def test_filename_is_safe(started):
    name = report_filename({"id": 3, "started_at": started})
    assert "/" not in name and name.endswith(".pdf")
