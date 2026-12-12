# SecureScan

Intelligent Automated Vulnerability Assessment and Security Reporting Platform.

A Python and Streamlit platform for defensive assessment of authorized lab
systems: TCP port and service discovery (built-in or Nmap), web security checks,
NVD CVE lookup with manual verification, SQLite history and PDF reports.

## Documentation

| Document | Contents |
|---|---|
| docs/ARCHITECTURE.md, docs/architecture.png | Design and module responsibilities |
| docs/DATABASE.md | Database schema |
| docs/TESTING.md | Automated and manual tests |
| docs/SecureScan_Sample_Report.pdf | Sample report with invented data |
| docs/PRESENTATION.md | Slide outline and live demo plan |
| docs/VIVA.md | Viva questions and answers |
| docs/SCHEDULING.md | Running scans on a schedule with cron or Task Scheduler |

## Authorized use only
Scan only systems you own or have written permission to test. A private IP
address does **not** by itself mean you are authorized (for example, college
or office Wi-Fi). Use an isolated lab for Juice Shop and Metasploitable, and
never expose either to the Internet.

## Target authorization

Scan only systems you own or have written permission to test. SecureScan cannot
verify ownership; it limits where a scan can go and records what you confirmed.

| Mode | Accepts | Needs |
|---|---|---|
| Local Lab (default) | localhost, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and names in `LAB_HOSTNAMES` that resolve only to those | Acknowledgement |
| Authorized Network | Addresses inside `AUTHORIZED_NETWORKS`; names must also be in `AUTHORIZED_HOSTS` | Scope entry, acknowledgement, your name, permission reference, retyped target |
| Authorized Public Web | Public IPv4 addresses or names in `PUBLIC_WEB_TARGETS`; web checks only, on `PUBLIC_WEB_PORTS` | Same as Authorized Network |

- The second and third modes can scan **nothing** until you add scope to `.env` and
  restart. The dashboard cannot widen the scope.
- Blocked in every mode: IPv6, link-local (including cloud metadata), multicast,
  reserved ranges and the others in `BLOCKED_NETWORKS` in `config.py`.
- Public ranges in `AUTHORIZED_NETWORKS` must be /24 or smaller.
- One disallowed DNS answer rejects a name. If the answers change after you
  confirm, nothing is scanned. Sites whose DNS answers rotate may need a new
  confirmation, or you can enter an IP address that you have listed.
- Redirects are followed only to the same hostname and a confirmed scheme and port.
- A confirmation works once and expires after `APPROVAL_SECONDS` (300).

Example `.env` entries (replace them with targets you are permitted to test):

    LAB_HOSTNAMES=metasploitable.lab,juiceshop.lab
    AUTHORIZED_NETWORKS=10.20.0.0/24
    AUTHORIZED_HOSTS=
    PUBLIC_WEB_TARGETS=your-own-site.example
    PUBLIC_WEB_PORTS=80,443

### Limits (defaults, adjustable in `.env` within fixed bounds)

| Mode | Max ports | New connections per second | Scans per minute |
|---|---|---|---|
| Local Lab | 1024 | 500 | 30 |
| Authorized Network | 256 | 20 | 6 |
| Authorized Public Web | the listed web ports | 2 | 3 |

Rates are shared by scans in one running program; the dashboard and a terminal do
not share them. Nmap's `--max-rate` does not cover its version detection probes.

### Audit log

The Target Authorization page lists denied, cancelled, started, completed, failed
and saved events with time, mode, target, addresses, name and reference. Web paths,
query strings and passwords are not logged as targets. A scan does not start if its
start cannot be logged. SecureScan blocks editing and deleting entries, but anyone
with access to the database file can still change it.

### Terminal, outside Local Lab Mode

    python scan.py web https://your-own-site.example --mode public-web --authorized \
        --operator "Your Name" --reference "my own server" \
        --confirm-target your-own-site.example

Use `--mode network` for Authorized Network Mode. In the terminal you confirm the
target name; the resolved addresses are printed as the scan starts, without a pause.
The dashboard dialog shows them before you confirm.

## Public Observation and the four assessment levels (v1.3.0)

| Level | What it is | Needs authorization |
|---|---|---|
| 1 Public URL Intelligence | Reputation lookups (VirusTotal, Google Safe Browsing / Web Risk) | No, but you must agree to the address being sent to the providers |
| 2 Passive Web Assessment | The existing passive web scanner | Yes |
| 3 Network Assessment | The existing TCP port scan | Yes (not allowed in Authorized Public Web mode) |
| 4 Advanced Assessment | No such module exists in this version | Always "Not applicable" when authorized |

**Public Observation** (a fourth choice on the Web Security Scanner page, and
`python scan.py observe URL`) runs Level 1 only. It sends nothing to the website:
no web requests, no DNS probing, no port scan, no Level 2/3/4, and it never asks you
to claim ownership. Levels 2 to 4 are reported as *Not authorized / skipped*, never
as passed. When an authorized request for a public site is refused, the page offers
to switch to Public Observation; it never grants authorization itself.

Each level shows one of: Completed, Findings detected, Not authorized / skipped,
Not applicable, Unavailable, Inconclusive, Failed. Reputation results are kept
apart from vulnerability findings, and CVSS appears only on findings that cite a CVE.
VirusTotal is queried for existing analyses only; SecureScan never submits a URL.
Query strings are removed before anything is sent. Only ports 80 and 443 are accepted.

The unified PDF is available right after the assessment and on the Reports page.
Add keys to `.env` (see `.env.example`): `VIRUSTOTAL_API_KEY`,
`GOOGLE_SAFE_BROWSING_API_KEY`, `GOOGLE_WEB_RISK_API_KEY`. With none set, Level 1 is
reported as Unavailable. Nmap can be pointed to with `NMAP_PATH`.

## Setup

### Windows 10/11 + VS Code (PowerShell)

Install Python 3.10+ (python.org, tick "Add to PATH") and, optionally, Nmap
(nmap.org; the built-in engine works without it). In VS Code open the folder
(File > Open Folder), then Terminal > New Terminal (PowerShell):

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt
    copy .env.example .env
    notepad .env
    python check_environment.py
    python -m pytest -q
    streamlit run app.py

Select the `.venv` interpreter in VS Code (Ctrl+Shift+P > Python: Select Interpreter).
If activation is blocked: `Set-ExecutionPolicy -Scope Process RemoteSigned`.
If Nmap is not on PATH, set `NMAP_PATH=C:\Program Files (x86)\Nmap\nmap.exe` in `.env`.
Terminal example: `python scan.py observe https://example.com --allow-external-lookup --pdf reports\example.pdf`

### Kali Linux (Terminal)

    sudo apt update
    sudo apt install python3-venv nmap
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements-dev.txt
    cp .env.example .env
    nano .env
    python check_environment.py
    python -m pytest -q
    streamlit run app.py

### Other Linux (Ubuntu):

    sudo apt update
    sudo apt install python3-venv nmap
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements-dev.txt
    cp .env.example .env

Windows (PowerShell), short form:

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt
    copy .env.example .env

If PowerShell blocks activation, run this in the same window first:
`Set-ExecutionPolicy -Scope Process RemoteSigned`

## Verify

    python check_environment.py
    python -m pytest -v

## Dashboard

From the project folder, with the virtual environment active:

    streamlit run app.py

Open http://127.0.0.1:8501 and stop it with Ctrl+C. Use the scanner pages, confirm
authorization, then download results as CSV or JSON. Stay on the page during a scan.
Leaving can interrupt it and lose the result.

## Try it on your own computer

Terminal 1: start a temporary website that serves one **empty** folder, on localhost only.

    mkdir -p ~/securescan-demo
    python3 -m http.server 8000 --bind 127.0.0.1 --directory ~/securescan-demo

Terminal 2 (in the project folder, with the virtual environment active):

    python scan.py ports 127.0.0.1 --profile quick --authorized
    python scan.py ports 127.0.0.1 --profile custom --ports 8000 --engine nmap --authorized
    python scan.py web http://127.0.0.1:8000 --authorized

Expect port 8000 to be open, plus web findings for missing headers, directory
listing and version disclosure. HTTPS should be reported as unavailable on the
HTTPS port checked (443), unless something else is listening there.
Stop the website with Ctrl+C. On Windows use `py` and a new empty folder.

## How to read results
- Service names and versions come from port numbers, banners or Nmap. None is verified.
- `priority` is SecureScan's own rating, not a CVSS score.
- No findings does not mean a target is secure.

## Scan history and database

Successful scans from the dashboard or `scan.py` are saved to
`database/securescan.db`. It is **not encrypted** and holds sensitive details
about your lab, so do not share or commit it. Back it up by copying the file
while no scan is running. Deleting a scan also deletes its ports, findings and
CVE records; downloaded files are not affected. See docs/DATABASE.md.

## CVE intelligence

Needs Internet access. An API key is optional (`NVD_API_KEY` in `.env`).
This product uses data from the NVD API but is not endorsed or certified by the NVD.

- Only a CPE, search words or CVE ID are sent to NVD, never your target.
- Confidence is at most **Medium** until you verify a match yourself.
- Confirmed or Not affected requires a written evidence note.
- A missing CVSS score means unknown, not low risk. NIST announced in April 2026
  that NVD enriches only prioritized CVEs right away.
- Version comparison handles plain numbers (plus OpenSSH-style p1). Others are
  marked Low confidence.
- The triage score (CVSS x 10 x confidence weight) is SecureScan's own, not CVSS.
- Table `cve_matches` stores selected candidates and your decisions.

## PDF reports

Open **Reports**, choose a saved scan, generate, then download. Reports include only
CVE records saved with that scan. The PDF fonts cover Western characters; others
print as "?". A report is not encrypted, so handle it as sensitive.

Sample with invented data (written to docs/): `python make_sample_report.py`

## Current limitations
- One host per scan; TCP only.
- Only one page is requested (plus same-host redirects). Single-page apps are not crawled.
- TLS reports the negotiated version only; it does not test for older protocols.
- Certificate trust uses this computer's trust store; revocation is not checked.

## Troubleshooting

| Problem | What to do |
|---|---|
| "No such file" for app.py or scan.py | `cd` into the folder that contains app.py |
| `import file mismatch` in pytest | Move any extra copy of the project out of the project folder, then delete `__pycache__` folders outside .venv |
| `streamlit` or a module not found | Activate the virtual environment: `source .venv/bin/activate` |
| `ConnectionResetError` in the Python demo web server during a scan | A client reset the connection. If the scan succeeded, ignore it |
| Nmap not found | Install Nmap and check `which nmap` (Windows: `where.exe nmap`) |
| NVD refuses requests | Wait 30 seconds; check the API key if one is set |
| Database permission error | The file may have been created as root; fix its ownership. SecureScan does not need root |

## Project layout

| Path | Purpose |
|---|---|
| app.py | Dashboard entry point |
| views/, ui/, assets/ | Pages, interface helpers, stylesheet |
| modules/ | Backend: scanning, CVE, risk, database, reports, export |
| config.py | Settings and allowed target networks |
| scan.py | Terminal runner |
| check_environment.py | Checks requirements |
| make_sample_report.py | Builds the sample PDF |
| tests/ | Test suite |
| docs/ | Documentation |
| database/, logs/ | Created data and logs |
| reports/ | Spare folder; the dashboard downloads PDFs instead of saving them here |
