"""Tests: saving, searching, filtering, deleting and statistics."""
from datetime import date

import pytest

import config
from modules.database import Database, DatabaseError
from modules.models import Finding, PortResult, ScanResult
from modules.web_scanner import WebScanResult


def network(target="box_1.lab", day="2026-11-01"):
    return ScanResult(target, "10.0.0.5", "builtin", f"{day}T10:00:00+00:00",
                      f"{day}T10:00:01+00:00", ports_scanned=2,
                      open_ports=[PortResult(22), PortResult(80)])


def web(priority="high"):
    return WebScanResult("localhost", "127.0.0.1", "2026-11-20T10:00:00+00:00",
                         "2026-11-20T10:00:01+00:00",
                         findings=[Finding("t", priority, "e", "r")])


@pytest.fixture
def db():
    return Database()


def test_tests_use_a_temporary_database(db, tmp_path):
    assert db.path == config.DATABASE_PATH and db.path.parent == tmp_path


def test_save_and_load(db):
    saved = db.get_scan(db.save_scan(network()))
    assert [p["port"] for p in saved["ports"]] == [22, 80]
    assert saved["data"]["ports_scanned"] == 2


def test_data_persists_after_reopening(db):
    db.save_scan(web())
    assert len(Database().list_scans()) == 1


def test_search_and_filters(db):
    db.save_scan(network())
    db.save_scan(network("boxA1.lab", "2026-11-10"))
    db.save_scan(web())
    assert [s["target"] for s in db.list_scans(search="box_1")] == ["box_1.lab"]
    assert db.list_scans(search="%") == []
    assert len(db.list_scans(search="10.0.0")) == 2
    assert len(db.list_scans(scan_type="web")) == 1
    assert len(db.list_scans(high_only=True)) == 1
    assert len(db.list_scans(date_from=date(2026, 11, 10),
                             date_to=date(2026, 11, 10))) == 1


@pytest.mark.parametrize("text", ["' OR 1=1 --", "x'; DROP TABLE scans; --", "\\"])
def test_search_text_is_never_run_as_sql(db, text):
    db.save_scan(web())
    assert db.list_scans(search=text) == []
    assert len(db.list_scans()) == 1


def test_delete_only_selected_scan_and_its_rows(db):
    first, second = db.save_scan(network()), db.save_scan(web())
    assert db.delete_scan(first) and not db.delete_scan(first)
    assert db.get_scan(first) is None and db.get_scan(second)
    assert db.stats()["open_ports"] == 0 and db.stats()["findings"] == 1


def test_failed_save_leaves_nothing_behind(db):
    with pytest.raises(DatabaseError):
        db.save_scan(web(priority="invalid"))
    assert db.list_scans() == []


def test_stats(db):
    assert db.stats()["total_scans"] == 0
    for _ in range(6):
        db.save_scan(web("low"))
    stats = db.stats()
    assert stats["priority"] == {"low": 6} and len(stats["recent"]) == 5


def test_damaged_database_gives_clear_error(tmp_path):
    broken = tmp_path / "broken.db"
    broken.write_text("this is not a database" * 100)
    with pytest.raises(DatabaseError):
        Database(broken)
