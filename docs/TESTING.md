# SecureScan testing guide

## Automated tests

    source .venv/bin/activate
    pip install -r requirements-dev.txt
    python -m pytest -v

Tests use temporary databases and temporary localhost servers. NVD responses and
Nmap XML are SIMULATED, so the tests need neither Internet access nor Nmap.

| File | What it covers |
|---|---|
| test_config.py | Settings limits, allowed networks, API key hidden |
| test_scanner.py | Target validation, port parsing and scanning, banners, Nmap |
| test_web_scanner.py | Headers, cookies, redirects, TLS certificates |
| test_risk_engine.py | CVSS band boundaries and triage score |
| test_cve.py | CPE parsing, version matching, NVD client errors, saved matches |
| test_database.py | Save, search, SQL injection text, delete, statistics |
| test_report.py | PDF sections, hostile text, long reports, sample labels |
| test_exporter.py | CSV formula injection, JSON export, text escaping |
| test_ui.py | Streamlit pages (skipped if Streamlit is missing) |
| test_regressions.py | Bugs fixed in Phase 8 |
| test_integration.py | Scan, save, lookup, review, report, delete |

## Not covered by automated tests
Live NVD service, real Nmap, how pages look in a browser, Windows behaviour,
performance with very large histories. Line coverage has not been measured.

## Manual test cases (localhost)

Start a test website that serves an empty folder:

    mkdir -p ~/securescan-demo
    python3 -m http.server 8000 --bind 127.0.0.1 --directory ~/securescan-demo

Then run `streamlit run app.py`. Record your own result for each case.

| ID | Steps | Expected result | Pass/Fail |
|---|---|---|---|
| M01 | Network Scanner: 127.0.0.1, Custom 8000, Built-in, authorized | Port 8000 open; saved message | |
| M02 | Same with Nmap engine | Port 8000 open | |
| M03 | Network Scanner: 8.8.8.8 | Refused with the reason (public Internet address); nothing saved | |
| M04 | Review a scan, then confirm with the dialog box unticked | Error in the dialog; no scan | |
| M05 | Custom ports `80;id` | Invalid port message | |
| M06 | Web Scanner: http://127.0.0.1:8000, authorized | Missing header and directory listing findings | |
| M07 | Web Scanner: a port with nothing listening, e.g. http://127.0.0.1:1 | No response warning | |
| M08 | Download CSV and JSON | Files open and match the screen | |
| M09 | Restart the app, open Scan History | Earlier scans still listed | |
| M10 | Filter by type and search 127.0.0.1 | Only matching scans | |
| M11 | Delete one scan after ticking the confirmation | Only that scan removed | |
| M12 | Dashboard, sample preview off | Totals match history | |
| M13 | Intelligence: CVE ID CVE-2021-44228 (Internet) | Record shown; confidence Not assessed | |
| M14 | Intelligence: disconnect Internet, search a different CVE ID | Clear connection error | |
| M15 | Record a decision with an empty note on a saved match | Evidence required message | |
| M16 | Reports: generate for a web and a network scan | PDFs open and match history | |
| M17 | Settings: change a timeout and accent colour, switch pages | Values stay for the session | |
| M18 | Narrow the browser window | Pages stay readable | |
| M19 | Scan History: run the same network scan twice with one port changed, then Compare two scans | Correct added/removed/changed ports shown | |
| M20 | Scan History: compare the same scan with itself | Compare button disabled; message shown | |

M15 needs a saved candidate (see the Intelligence page, "Saved network scan").

## Lab targets for demonstrations

Use only isolated virtual machines or containers on a host-only network.
- OWASP Juice Shop: a deliberately vulnerable web application.
- Metasploitable: a deliberately vulnerable Linux VM.

Never give either one an Internet-facing or bridged network. SecureScan performs
no exploitation, so it will not find most of Juice Shop's application flaws.

## Authorization checks

| ID | Steps | Expected result | Pass/Fail |
|---|---|---|---|
| A01 | Enter 127.0.0.1 and press Review and authorize | Dialog shows addresses, ports and rate; nothing scanned yet | |
| A02 | Press Cancel | No scan; "cancelled" in the audit log | |
| A03 | Tick the box and confirm | One scan runs; started, completed and saved are logged | |
| A04 | Authorized Network Mode with an empty scope | Warning shown and target rejected | |
| A05 | Add a lab IP to AUTHORIZED_NETWORKS, restart, leave the name empty | Dialog asks for your name | |
| A06 | Public Web Mode with an unlisted name | Rejected with the reason; logged as denied | |
| A07 | Delete a scan in Scan History | Its audit entries remain | |

## v1.3.0 additions

| File | Covers |
|---|---|
| test_public_observation.py | URL eligibility, no DNS, no scanner/Nmap/subprocess/socket use, import guard, CLI |
| test_reputation.py | VirusTotal/Google results, missing keys, timeouts, rate limits, bad answers, consent, audit |
| test_assessment.py | Seven statuses, four-level table, findings/CVSS separation, PDFs for both modes, storage |
| test_platform.py | Nmap discovery (Windows simulated), NMAP_PATH, .env BOM/CRLF, secrets scan |
| test_ui_observation.py | Dashboard flow, fallback offer, unified result, reports page |

Not tested: real VirusTotal/Google calls (no keys or network), and Windows itself.
