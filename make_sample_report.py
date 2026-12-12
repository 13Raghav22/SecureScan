"""Create a clearly labelled SAMPLE report from INVENTED data.

Usage: python make_sample_report.py   (writes docs/SecureScan_Sample_Report.pdf)
No scan runs and nothing is added to your history. Addresses, findings and the
CVE record below are made up.
"""
from modules.header_analyzer import (analyze_cookies, analyze_headers,
                                     analyze_misconfigurations)
from modules.report_generator import build_report

import config


def sample_inputs() -> tuple[dict, list[dict]]:
    """An invented web scan and one invented CVE record."""
    url = "http://sample-target.invalid/"
    headers = [("Server", "ExampleServer/1.0"), ("Set-Cookie", "session=x; Path=/")]
    found = (analyze_headers(headers, False, url) + analyze_cookies(headers, False, url)
             + analyze_misconfigurations(headers, "<title>Index of /</title>", url))
    scan = {
        "id": 0, "scan_type": "web", "target": "sample-target.invalid",
        "address": "192.0.2.10 (documentation address)", "engine": "",
        "started_at": "2026-01-01T10:00:00+00:00",
        "finished_at": "2026-01-01T10:00:05+00:00", "ports": [],
        "findings": [{"title": f.title, "priority": f.priority, "evidence": f.evidence,
                      "remediation": f.remediation, "url": f.url} for f in found],
        "data": {"warnings": ["SAMPLE: no website was contacted."], "tls": None,
                 "endpoints": [{"url": url, "reachable": True, "status": 200,
                                "redirects": [], "error": ""}]}}
    match = {
        "port": 80, "cve_id": "CVE-0000-0000", "cvss_score": 7.5,
        "cvss_version": "3.1", "cvss_source": "invented sample", "severity": "High",
        "confidence": "Low", "verification": "Unverified", "risk_score": 22.5,
        "kev": False, "affected": "Invented example", "queried": "Invented example",
        "match_reason": "Invented record to show the report layout.",
        "retrieved_at": "Not retrieved from NVD", "references": [],
        "verification_note": "",
        "description": "SAMPLE ONLY. This is not a real CVE or vulnerability."}
    return scan, [match]


if __name__ == "__main__":
    output = config.BASE_DIR / "docs" / "SecureScan_Sample_Report.pdf"
    output.parent.mkdir(exist_ok=True)
    scan_data, cve_matches = sample_inputs()
    output.write_bytes(build_report(scan_data, cve_matches, sample=True))
    print(f"Wrote {output}")
