# SecureScan database

SQLite file: `database/securescan.db` (created on first use, not encrypted).
Schema version (`PRAGMA user_version`): 2.

## Relationships

```mermaid
erDiagram
    scans ||--o{ ports : has
    scans ||--o{ findings : has
    scans ||--o{ cve_matches : has
```

- Deleting a scan cascades to its ports, findings and CVE records.
- `cve_matches` is unique per (scan_id, port, cve_id). The application checks that
  the port exists when saving; there is no foreign key from it to `ports`.
- `scan_type` is network or web. `priority` is high, medium, low or info.
  `verification` is Unverified, Confirmed manually or Not affected.
- `result_json` and `match_json` keep the full structured result.
- `priority` is SecureScan's rating. `cvss_score` is CVSS (empty means unknown).
  `risk_score` is the internal triage score.

## Schema

Taken from `modules/database.py`:

```sql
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
CREATE INDEX IF NOT EXISTS idx_ports_scan ON ports(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
```

## Audit log table

**audit_log** (created by modules/audit.py): id, timestamp, event, mode, scan_type,
target, addresses, ports, operator, reference, audit_ref, detail, scan_id. It has
no foreign key, so deleting a scan keeps its entries. Triggers block UPDATE and
DELETE, and a unique index allows one start per confirmation. Existing databases
gain the table automatically.
