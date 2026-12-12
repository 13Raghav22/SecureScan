"""Turn scan results into table rows, CSV and JSON."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict

from modules.models import ScanResult
from modules.web_scanner import WebScanResult

PORT_COLUMNS = ["Port", "Service", "Identified by", "Product (unverified)",
                "Version (unverified)", "Banner"]
FINDING_COLUMNS = ["Priority", "Finding", "Evidence", "Remediation", "URL"]


def port_rows(result: ScanResult) -> list[dict]:
    """One row per open port."""
    return [dict(zip(PORT_COLUMNS, (p.port, p.service, p.source, p.product,
                                    p.version, p.banner)))
            for p in result.open_ports]


def finding_rows(result: WebScanResult) -> list[dict]:
    """One row per web finding."""
    return [dict(zip(FINDING_COLUMNS, (f.priority, f.title, f.evidence,
                                       f.remediation, f.url)))
            for f in result.findings]


def saved_port_rows(ports: list[dict]) -> list[dict]:
    """Table rows for ports loaded from the database."""
    keys = ("port", "service", "source", "product", "version", "banner")
    return [dict(zip(PORT_COLUMNS, (p[k] for k in keys))) for p in ports]


def saved_finding_rows(findings: list[dict]) -> list[dict]:
    """Table rows for findings loaded from the database."""
    keys = ("priority", "title", "evidence", "remediation", "url")
    return [dict(zip(FINDING_COLUMNS, (f[k] for k in keys))) for f in findings]


def _safe_cell(value: object) -> object:
    """Stop spreadsheet programs from running target-supplied text as a formula."""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def to_csv(rows: list[dict], columns: list[str]) -> str:
    """CSV text with a header row, safe to open in a spreadsheet."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns)
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _safe_cell(row[key]) for key in columns})
    return buffer.getvalue()


def to_json(result: ScanResult | WebScanResult) -> str:
    """Full result as JSON, without cookie values or page content."""
    data = result.to_dict() if isinstance(result, WebScanResult) else asdict(result)
    return json.dumps(data, indent=2)
