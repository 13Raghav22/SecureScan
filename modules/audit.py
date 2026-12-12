"""Audit log of authorization decisions and scan outcomes.

Entries are append-only through SecureScan: database triggers block UPDATE and
DELETE, and deleting a scan from history leaves them in place. This is NOT
tamper-proof: anyone who can edit the database file can change it.
"""
from __future__ import annotations

import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import config
from modules.models import clean_text

EVENTS = ("denied", "cancelled", "started", "completed", "failed", "saved")
COLUMNS = ["id", "timestamp", "event", "mode", "scan_type", "target", "addresses",
           "ports", "operator", "reference", "audit_ref", "detail", "scan_id"]
_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    event      TEXT NOT NULL CHECK (event IN {EVENTS}),
    mode       TEXT NOT NULL,
    scan_type  TEXT NOT NULL,
    target     TEXT NOT NULL,
    addresses  TEXT NOT NULL,
    ports      TEXT NOT NULL,
    operator   TEXT NOT NULL,
    reference  TEXT NOT NULL,
    audit_ref  TEXT NOT NULL,
    detail     TEXT NOT NULL,
    scan_id    INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS audit_one_start ON audit_log(audit_ref)
    WHERE event = 'started';
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
"""


class AuditError(RuntimeError):
    """The audit log could not be read or written."""


class RateLimitError(ValueError):
    """Too many scans were started recently."""


class ReusedApprovalError(ValueError):
    """A confirmation was used a second time."""


def safe_target(raw: object) -> str:
    """The target as logged: no password, path, query string or control characters.

    Those parts of a web address can carry secrets.
    """
    text = clean_text(str(raw), 2000)
    match = re.match(r"([A-Za-z][A-Za-z0-9+.-]*://)?(.*)", text, re.S)
    scheme, rest = match.group(1) or "", match.group(2)
    authority = re.split(r"[/\\?#]", rest, maxsplit=1)[0]
    if "@" in rest[len(authority):]:
        # Either part of a path or query, or a password containing / ? or #.
        # It cannot be told apart safely, so none of it is kept.
        return scheme[:40] + "[ambiguous address removed]"
    if "@" in authority:
        authority = "[credentials removed]@" + authority.rpartition("@")[2]
    return (scheme + authority)[:300]


class AuditLog:
    """Writes and reads audit entries in the SecureScan database file."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or config.DATABASE_PATH)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            is_new = not self.path.exists()
            with closing(self._connect()) as connection:
                connection.executescript(_SCHEMA)
            if is_new:
                os.chmod(self.path, 0o600)
        except (sqlite3.Error, OSError) as exc:
            raise AuditError(f"Could not open the audit log: {exc}") from None

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def _insert(connection: sqlite3.Connection, event: str, fields: dict) -> None:
        row = {name: "" for name in COLUMNS[3:-1]}
        row.update(fields)
        row["target"] = safe_target(row["target"])
        for name, limit in (("operator", 100), ("reference", 200),
                            ("detail", 1000), ("mode", 40), ("scan_type", 20),
                            ("addresses", 500), ("ports", 6000), ("audit_ref", 64)):
            row[name] = clean_text(str(row[name]), limit)
        row.update(timestamp=datetime.now(timezone.utc).isoformat(), event=event,
                   scan_id=fields.get("scan_id"))
        names = COLUMNS[1:]
        connection.execute(
            f"INSERT INTO audit_log ({', '.join(names)}) "
            f"VALUES ({', '.join('?' * len(names))})", [row[n] for n in names])

    def record(self, event: str, **fields: object) -> None:
        try:
            with closing(self._connect()) as connection, connection:
                self._insert(connection, event, fields)
        except sqlite3.Error as exc:
            raise AuditError(f"Could not write the audit log: {exc}") from None

    def record_start(self, per_minute: int, **fields: object) -> None:
        """Atomically enforce the scan rate and single use, then log the start."""
        since = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        try:
            with closing(self._connect()) as connection:
                connection.isolation_level = None
                connection.execute("BEGIN IMMEDIATE")  # one writer at a time
                try:
                    if connection.execute(
                            "SELECT 1 FROM audit_log WHERE event = 'started' AND "
                            "audit_ref = ?", (fields["audit_ref"],)).fetchone():
                        raise ReusedApprovalError(
                            "This confirmation was already used. Confirm again.")
                    recent = connection.execute(
                        "SELECT COUNT(*) FROM audit_log WHERE event = 'started' "
                        "AND mode = ? AND timestamp > ?",
                        (fields["mode"], since)).fetchone()[0]
                    if recent >= per_minute:
                        raise RateLimitError(
                            f"Rate limit reached: at most {per_minute} scans per "
                            "minute in this mode. Wait and try again.")
                    self._insert(connection, "started", fields)
                    connection.execute("COMMIT")
                except BaseException:
                    connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise AuditError(f"Could not write the audit log: {exc}") from None

    def entries(self, limit: int = 500, mode: str = "", event: str = "") -> list[dict]:
        """Newest first."""
        sql, values = "SELECT * FROM audit_log WHERE 1=1", []
        for name, value in (("mode", mode), ("event", event)):
            if value:
                sql += f" AND {name} = ?"
                values.append(value)
        try:
            with closing(self._connect()) as connection:
                return [dict(row) for row in connection.execute(
                    sql + " ORDER BY id DESC LIMIT ?", (*values, limit))]
        except sqlite3.Error as exc:
            raise AuditError(f"Could not read the audit log: {exc}") from None
