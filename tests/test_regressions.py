"""Regression tests for bugs found by hostile-input testing in Phase 8."""
import pytest

from modules import network_scanner as ns
from modules import ssl_checker, web_scanner
from modules.database import Database
from modules.models import Finding, PortResult, ScanResult
from modules.report_generator import build_report
from modules.target_validator import Target
from modules.vulnerability_engine import CveMatch, parse_cpe
from modules.web_scanner import EndpointResult, WebScanResult


def test_report_survives_oversized_table_text():
    """A website's very long redirect used to stop its report being created."""
    huge = "http://localhost/" + "a" * 30000
    db = Database()
    scan_id = db.save_scan(WebScanResult(
        "localhost", "127.0.0.1", "2026-01-01", "2026-01-01",
        endpoints=[EndpointResult(huge, True, 200, [huge] * 6, error=huge)],
        findings=[Finding("t", "low", "e", "r", huge)]))
    assert build_report(db.get_scan(scan_id)).startswith(b"%PDF")


def test_report_survives_oversized_cve_fields():
    db = Database()
    scan_id = db.save_scan(ScanResult("h", "127.0.0.1", "nmap", "2026", "2026",
                                      open_ports=[PortResult(1)]))
    long = "w" * 20000
    db.save_matches(scan_id, 1, [CveMatch("CVE-2099-0001", long, queried=long,
                                          affected=long, match_reason=long)])
    pdf = build_report(db.get_scan(scan_id), db.list_matches(scan_id))
    assert pdf.startswith(b"%PDF")


def test_long_redirect_is_shortened(monkeypatch):
    class Response:
        status = 302

        def __init__(self, location):
            self.location = location

        def getheaders(self):
            return [("Location", self.location)]

        def getheader(self, name):
            return self.location

    class Connection:
        def __init__(self, *args):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return Response("/" + "a" * 30000)

        def close(self):
            pass

    monkeypatch.setattr(web_scanner, "_PinnedConnection", Connection)
    result = web_scanner.fetch(Target("localhost", "127.0.0.1"), "http", 80, "/", 1)
    assert result.redirects and all(len(r) <= 500 for r in result.redirects)


def test_overlong_cpe_rejected():
    with pytest.raises(ValueError):
        parse_cpe("cpe:/a:acme:" + "w" * 600 + ":1.0")


@pytest.mark.parametrize("body", [
    '<port portid="1"/>', '<port portid="x"><state state="open"/></port>',
    '<port portid="99999999"><state state="open"/></port>',
    '<port portid="0"><state state="open"/></port>',
    '<port><state state="open"/></port>',
    '<extraports state="closed" count="x"/>'])
def test_malformed_nmap_ports_raise_scan_error(body):
    xml = (f'<nmaprun><host><ports>{body}</ports></host>'
           '<runstats><finished exit="success"/></runstats></nmaprun>')
    with pytest.raises(ns.ScanError):
        ns.parse_nmap_xml(xml, ScanResult("a", "127.0.0.1", "nmap", "now"))


def test_missing_certificate_does_not_crash(monkeypatch):
    """getpeercert() returns None when a server presents no certificate."""
    class Tls:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self, binary_form=False):
            return None

        def version(self):
            return "TLSv1.3"

    class Context:
        def wrap_socket(self, raw, server_hostname):
            return Tls()

    monkeypatch.setattr(ssl_checker.socket, "create_connection",
                        lambda *args, **kwargs: Tls())
    info = ssl_checker.check_certificate("127.0.0.1", 443, "localhost",
                                         context=Context())
    assert "could not be parsed" in info.error


def test_nvd_cache_is_limited(monkeypatch):
    from modules import cve_lookup
    from tests_support import FakeSession

    cve_lookup._cache.clear()
    monkeypatch.setattr(cve_lookup.time, "sleep", lambda seconds: None)
    client = cve_lookup.NvdClient(session=FakeSession())
    for number in range(cve_lookup.CACHE_ENTRIES + 5):
        client.by_id(f"CVE-2099-{1000 + number}")
    assert len(cve_lookup._cache) == cve_lookup.CACHE_ENTRIES
