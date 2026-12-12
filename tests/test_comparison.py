"""Tests: comparing two saved scans."""
import pytest

from modules.comparison import ComparisonError, compare_scans
from modules.database import Database
from modules.models import Finding, PortResult, ScanResult
from modules.web_scanner import WebScanResult


def network(target="box.lab", day="2026-11-01", ports=()):
    return ScanResult(target, "10.0.0.5", "builtin", f"{day}T10:00:00+00:00",
                      f"{day}T10:00:01+00:00", ports_scanned=len(ports) or 1,
                      open_ports=list(ports))


def web(day="2026-11-01", findings=()):
    return WebScanResult("site.lab", "10.0.0.6", f"{day}T10:00:00+00:00",
                         f"{day}T10:00:01+00:00", findings=list(findings))


@pytest.fixture
def db():
    return Database()


def test_mismatched_types_refused(db):
    a = db.get_scan(db.save_scan(network()))
    b = db.get_scan(db.save_scan(web()))
    with pytest.raises(ComparisonError, match="same type"):
        compare_scans(a, b)


def test_same_scan_refused(db):
    a = db.get_scan(db.save_scan(network()))
    with pytest.raises(ComparisonError, match="two different"):
        compare_scans(a, a)


def test_order_of_arguments_does_not_matter(db):
    older = db.get_scan(db.save_scan(network(day="2026-11-01")))
    newer = db.get_scan(db.save_scan(network(day="2026-11-10")))
    forward = compare_scans(older, newer)
    backward = compare_scans(newer, older)
    assert forward == backward
    assert (forward.older_id, forward.newer_id) == (older["id"], newer["id"])


def test_different_target_is_flagged_but_still_compared(db):
    a = db.get_scan(db.save_scan(network(target="box.lab", day="2026-11-01")))
    b = db.get_scan(db.save_scan(network(target="other.lab", day="2026-11-02")))
    diff = compare_scans(a, b)
    assert not diff.same_target


def test_port_added_removed_changed_and_unchanged(db):
    before = network(day="2026-11-01", ports=[
        PortResult(22, "ssh", "banner", "OpenSSH", "7.0"),
        PortResult(80, "http"),
        PortResult(3306, "mysql")])
    after = network(day="2026-11-10", ports=[
        PortResult(22, "ssh", "banner", "OpenSSH", "9.6"),  # changed
        PortResult(80, "http"),                              # unchanged
        PortResult(8080, "http-proxy")])                     # added (3306 removed)
    diff = compare_scans(db.get_scan(db.save_scan(before)),
                         db.get_scan(db.save_scan(after)))
    assert [p["port"] for p in diff.added_ports] == [8080]
    assert [p["port"] for p in diff.removed_ports] == [3306]
    assert [c.port for c in diff.changed_ports] == [22]
    assert diff.changed_ports[0].before["version"] == "7.0"
    assert diff.changed_ports[0].after["version"] == "9.6"
    assert [p["port"] for p in diff.unchanged_ports] == [80]
    assert diff.has_changes


def test_no_changes(db):
    ports = [PortResult(22, "ssh")]
    a = db.get_scan(db.save_scan(network(day="2026-11-01", ports=ports)))
    b = db.get_scan(db.save_scan(network(day="2026-11-02", ports=ports)))
    diff = compare_scans(a, b)
    assert not diff.has_changes
    assert [p["port"] for p in diff.unchanged_ports] == [22]


def test_findings_new_resolved_and_unchanged_sorted_by_priority(db):
    before = web(day="2026-11-01", findings=[
        Finding("Missing CSP", "medium", "e", "r", "http://site/"),
        Finding("Outdated TLS", "high", "e", "r", "http://site/")])
    after = web(day="2026-11-10", findings=[
        Finding("Missing CSP", "medium", "e2", "r", "http://site/"),  # unchanged
        Finding("Directory listing", "low", "e", "r", "http://site/other")])
    diff = compare_scans(db.get_scan(db.save_scan(before)),
                         db.get_scan(db.save_scan(after)))
    assert [f["title"] for f in diff.resolved_findings] == ["Outdated TLS"]
    assert [f["title"] for f in diff.new_findings] == ["Directory listing"]
    assert [f["title"] for f in diff.unchanged_findings] == ["Missing CSP"]
    # unchanged by (title, url) key even though evidence text differs
    assert diff.unchanged_findings[0]["evidence"] == "e2"


def test_findings_at_different_urls_are_not_the_same_finding(db):
    before = web(day="2026-11-01", findings=[
        Finding("Missing CSP", "medium", "e", "r", "http://site/a")])
    after = web(day="2026-11-10", findings=[
        Finding("Missing CSP", "medium", "e", "r", "http://site/b")])
    diff = compare_scans(db.get_scan(db.save_scan(before)),
                         db.get_scan(db.save_scan(after)))
    assert len(diff.resolved_findings) == 1 and len(diff.new_findings) == 1
