"""Tests: table rows, CSV safety, JSON export and text escaping."""
import csv
import io
import json

import pytest

from modules.exporter import (PORT_COLUMNS, finding_rows, port_rows, to_csv,
                              to_json)
from modules.models import Finding, PortResult, ScanResult
from modules.web_scanner import EndpointResult, WebScanResult


def scan(banner):
    return ScanResult("127.0.0.1", "127.0.0.1", "builtin", "now",
                      open_ports=[PortResult(port=80, banner=banner)])


@pytest.mark.parametrize("payload", ['=HYPERLINK("x")', "+1+1", "-2", "@SUM(A1)",
                                     "  =1"])
def test_csv_formulas_are_neutralised(payload):
    text = to_csv(port_rows(scan(payload)), PORT_COLUMNS)
    row = next(csv.DictReader(io.StringIO(text)))
    assert row["Banner"] == "'" + payload and row["Port"] == "80"


def test_empty_csv_has_header():
    assert to_csv([], PORT_COLUMNS).startswith("Port,Service")


def test_network_json():
    assert json.loads(to_json(scan("hello")))["open_ports"][0]["banner"] == "hello"


def test_web_json_excludes_headers_and_body():
    end = EndpointResult("http://x/", headers=[("Set-Cookie", "a=SECRET")],
                         body="SECRET")
    result = WebScanResult("x", "127.0.0.1", "now", endpoints=[end],
                           findings=[Finding("t", "low", "e", "r")])
    assert "SECRET" not in to_json(result)
    assert finding_rows(result)[0]["Finding"] == "t"


def test_markdown_is_escaped():
    pytest.importorskip("streamlit")
    from ui.components import escape_markdown
    assert escape_markdown("![x](u)") == r"\!\[x\]\(u\)"
