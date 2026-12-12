"""SQLite storage for scan history. All values are passed as query parameters."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from dataclasses import asdict
from datetime import date
from pathlib import Path

import config
from modules.assessment import AssessmentResult
from modules.exporter import to_json
from modules.models import ScanResult, clean_text
from modules.risk_analyzer import NOT_AFFECTED, UNVERIFIED, triage_score
from modules.vulnerability_engine import CveMatch
from modules.web_scanner import WebScanResult

SCHEMA_VERSION = 3  # version 2 added cve_matches, version 3 added assessments
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type     TEXT NOT NULL CHECK (scan_type IN ('network', 'web')),
    target        TEXT NOT NULL,
    address       TEXT NOT NULL,
    engine        TEXT NOT NULL DEFAULT '',
    started_at    TEXT NOT NULL,
    finished_at   TEXT NOT NULL,
    result_json   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ports (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id  INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port     INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    service  TEXT NOT NULL,
    source   TEXT NOT NULL,
    product  TEXT NOT NULL,
    version  TEXT NOT NULL,
    banner   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    priority     TEXT NOT NULL CHECK (priority IN ('high','medium','low','info')),
    evidence     TEXT NOT NULL,
    remediation  TEXT NOT NULL,
    url          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cve_matches (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id            INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port               INTEGER NOT NULL,
    cve_id             TEXT NOT NULL,
    severity           TEXT NOT NULL,
    confidence         TEXT NOT NULL,
    verification       TEXT NOT NULL CHECK (verification IN
                           ('Unverified','Confirmed manually','Not affected')),
    verification_note  TEXT NOT NULL,
    cvss_score         REAL,
    risk_score         REAL,
    match_json         TEXT NOT NULL,
    UNIQUE (scan_id, port, cve_id)
);
CREATE TABLE IF NOT EXISTS assessments (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target       TEXT NOT NULL,
    mode         TEXT NOT NULL,
    started_at   TEXT NOT NULL,
    finished_at  TEXT NOT NULL,
    result_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ports_scan ON ports(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""

_SUMMARY = """
SELECT s.id, s.scan_type, s.target, s.address, s.engine, s.started_at,
       (SELECT COUNT(*) FROM ports p WHERE p.scan_id = s.id) AS open_ports,
       (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS findings,
       (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id
            AND f.priority = 'high') AS high_findings
FROM scans s
"""


class DatabaseError(RuntimeError):
    """The database could not be read or written."""


class Database:
    """Scan history. A connection is opened per operation and always closed."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or config.DATABASE_PATH)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            is_new = not self.path.exists()
            with closing(self._connect()) as connection:
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version > SCHEMA_VERSION:
                    raise DatabaseError("The database was made by a newer version.")
                connection.executescript(SCHEMA)
                connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                connection.commit()
            if is_new:
                os.chmod(self.path, 0o600)  # owner only (limited effect on Windows)
        except (sqlite3.Error, OSError) as exc:
            raise DatabaseError(f"Could not open the database: {exc}") from None

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA secure_delete = ON")
        return connection

    def _query(self, sql: str, values: tuple = ()) -> list[dict]:
        try:
            with closing(self._connect()) as connection:
                return [dict(row) for row in connection.execute(sql, values)]
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not read the database: {exc}") from None

    def save_scan(self, result: ScanResult | WebScanResult) -> int:
        """Save a scan with its ports or findings in one transaction."""
        is_web = isinstance(result, WebScanResult)
        try:
            with closing(self._connect()) as connection, connection:
                scan_id = connection.execute(
                    "INSERT INTO scans (scan_type, target, address, engine, "
                    "started_at, finished_at, result_json) VALUES (?,?,?,?,?,?,?)",
                    ("web" if is_web else "network", result.target, result.address,
                     "" if is_web else result.engine, result.started_at,
                     result.finished_at, to_json(result))).lastrowid
                if is_web:
                    connection.executemany(
                        "INSERT INTO findings (scan_id, title, priority, evidence, "
                        "remediation, url) VALUES (?,?,?,?,?,?)",
                        [(scan_id, f.title, f.priority, f.evidence, f.remediation,
                          f.url) for f in result.findings])
                else:
                    connection.executemany(
                        "INSERT INTO ports (scan_id, port, service, source, product, "
                        "version, banner) VALUES (?,?,?,?,?,?,?)",
                        [(scan_id, p.port, p.service, p.source, p.product,
                          p.version, p.banner) for p in result.open_ports])
            return scan_id
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not save the scan: {exc}") from None

    def save_assessment(self, result: AssessmentResult) -> int:
        """Save a unified four-level assessment (kept apart from `scans`)."""
        try:
            with closing(self._connect()) as connection, connection:
                return connection.execute(
                    "INSERT INTO assessments (target, mode, started_at, "
                    "finished_at, result_json) VALUES (?,?,?,?,?)",
                    (result.target, result.mode, result.started_at,
                     result.finished_at, json.dumps(result.to_dict()))).lastrowid
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not save the assessment: {exc}") from None

    def list_assessments(self, limit: int = 100) -> list[dict]:
        """Newest first, without the full result."""
        return self._query(
            "SELECT id, target, mode, started_at, finished_at FROM assessments "
            "ORDER BY id DESC LIMIT ?", (limit,))

    def get_assessment(self, assessment_id: int) -> dict | None:
        """One assessment with its full result under `data`."""
        rows = self._query("SELECT * FROM assessments WHERE id = ?",
                           (assessment_id,))
        if not rows:
            return None
        try:
            rows[0]["data"] = json.loads(rows[0].pop("result_json"))
        except json.JSONDecodeError:
            raise DatabaseError("The saved assessment is damaged.") from None
        return rows[0]

    def list_scans(self, search: str = "", scan_type: str | None = None,
                   date_from: date | None = None, date_to: date | None = None,
                   high_only: bool = False, limit: int | None = None) -> list[dict]:
        """Newest first. `search` matches target or address. Dates are UTC."""
        where, values = [], []
        if search.strip():
            term = search.strip().replace("\\", "\\\\")
            term = f"%{term.replace('%', chr(92) + '%').replace('_', chr(92) + '_')}%"
            where.append("(s.target LIKE ? ESCAPE '\\' OR s.address LIKE ? ESCAPE '\\')")
            values += [term, term]
        if scan_type:
            where.append("s.scan_type = ?")
            values.append(scan_type)
        if date_from:
            where.append("substr(s.started_at, 1, 10) >= ?")
            values.append(date_from.isoformat())
        if date_to:
            where.append("substr(s.started_at, 1, 10) <= ?")
            values.append(date_to.isoformat())
        if high_only:
            where.append("EXISTS (SELECT 1 FROM findings f WHERE f.scan_id = s.id "
                         "AND f.priority = 'high')")
        sql = _SUMMARY + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY s.id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            values.append(limit)
        return self._query(sql, tuple(values))

    def get_scan(self, scan_id: int) -> dict | None:
        """One scan with `data` (full result), `ports` and `findings`."""
        rows = self._query("SELECT * FROM scans WHERE id = ?", (scan_id,))
        if not rows:
            return None
        scan = rows[0]
        try:
            scan["data"] = json.loads(scan.pop("result_json"))
        except json.JSONDecodeError:
            raise DatabaseError("The saved result is damaged.") from None
        scan["ports"] = self._query(
            "SELECT port, service, source, product, version, banner FROM ports "
            "WHERE scan_id = ? ORDER BY port", (scan_id,))
        scan["findings"] = self._query(
            "SELECT title, priority, evidence, remediation, url FROM findings "
            "WHERE scan_id = ? ORDER BY id", (scan_id,))
        return scan

    def delete_scan(self, scan_id: int) -> bool:
        """Delete one scan and its ports and findings."""
        try:
            with closing(self._connect()) as connection, connection:
                cursor = connection.execute("DELETE FROM scans WHERE id = ?",
                                            (scan_id,))
                return cursor.rowcount == 1
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not delete the scan: {exc}") from None

    def save_matches(self, scan_id: int, port: int,
                     matches: list[CveMatch]) -> int:
        """Attach CVE candidates to a saved scan's port.

        Saving again refreshes NVD data but keeps your verification and note.
        """
        try:
            with closing(self._connect()) as connection, connection:
                if not connection.execute(
                        "SELECT 1 FROM ports WHERE scan_id = ? AND port = ?",
                        (scan_id, port)).fetchone():
                    raise DatabaseError("That scan and port are no longer saved.")
                for match in matches:
                    old = connection.execute(
                        "SELECT verification, verification_note FROM cve_matches "
                        "WHERE scan_id = ? AND port = ? AND cve_id = ?",
                        (scan_id, port, match.cve_id)).fetchone()
                    status, note = tuple(old) if old else (UNVERIFIED, "")
                    connection.execute(
                        "INSERT INTO cve_matches (scan_id, port, cve_id, severity, "
                        "confidence, verification, verification_note, cvss_score, "
                        "risk_score, match_json) VALUES (?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT (scan_id, port, cve_id) DO UPDATE SET "
                        "severity=excluded.severity, confidence=excluded.confidence, "
                        "cvss_score=excluded.cvss_score, "
                        "risk_score=excluded.risk_score, "
                        "match_json=excluded.match_json",
                        (scan_id, port, match.cve_id, match.severity,
                         match.confidence, status, note, match.cvss_score,
                         triage_score(match.cvss_score, match.confidence, status),
                         json.dumps(asdict(match))))
            return len(matches)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not save CVE matches: {exc}") from None

    def list_matches(self, scan_id: int) -> list[dict]:
        """Saved CVE candidates, highest triage score first."""
        rows = self._query(
            "SELECT * FROM cve_matches WHERE scan_id = ? ORDER BY "
            "COALESCE(risk_score, -1) DESC, cve_id, port", (scan_id,))
        results = []
        for row in rows:
            try:
                data = json.loads(row.pop("match_json"))
            except json.JSONDecodeError:
                raise DatabaseError("A saved CVE match is damaged.") from None
            results.append({**data, **row})  # database columns take priority
        return results

    def set_verification(self, match_id: int, status: str, note: str) -> None:
        """Record a human decision. Anything but Unverified needs evidence."""
        note = clean_text(note, 1000)
        if status != UNVERIFIED and len(note) < 10:
            raise ValueError("Describe your evidence (at least 10 characters).")
        rows = self._query("SELECT cvss_score, confidence FROM cve_matches "
                           "WHERE id = ?", (match_id,))
        if not rows:
            raise DatabaseError("That CVE match no longer exists.")
        score = triage_score(rows[0]["cvss_score"], rows[0]["confidence"], status)
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute(
                    "UPDATE cve_matches SET verification = ?, verification_note = ?, "
                    "risk_score = ? WHERE id = ?", (status, note, score, match_id))
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not update the match: {exc}") from None

    def stats(self) -> dict:
        """Totals across all saved scans (repeat scans are counted each time)."""
        totals = self._query(
            "SELECT (SELECT COUNT(*) FROM scans) AS total_scans, "
            "(SELECT COUNT(*) FROM ports) AS open_ports, "
            "(SELECT COUNT(*) FROM findings) AS findings")[0]
        totals["priority"] = {row["priority"]: row["n"] for row in self._query(
            "SELECT priority, COUNT(*) AS n FROM findings GROUP BY priority")}
        totals["severity"] = {row["severity"]: row["n"] for row in self._query(
            "SELECT severity, COUNT(*) AS n FROM cve_matches "
            "WHERE verification != ? GROUP BY severity", (NOT_AFFECTED,))}
        totals["recent"] = self.list_scans(limit=5)
        return totals
