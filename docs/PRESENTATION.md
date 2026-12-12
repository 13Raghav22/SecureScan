# SecureScan presentation outline (about 10 minutes, plus a live demo)

| # | Slide | Key points | What to say |
|---|---|---|---|
| 1 | Title | SecureScan; your name, roll number, college, guide | One line: assessment and reporting for authorized lab systems. |
| 2 | Problem | Separate tools, scattered output, easily overstated results | The aim is one workflow with honest results. |
| 3 | Objectives and scope | Discover, check, look up, record, report. No exploitation | Say what it does not do. |
| 4 | Ethics and safety | Local lab by default, explicit scope and confirmation, audit log, no stealth or brute force | A private address is not permission. |
| 5 | Architecture | Use docs/architecture.png | Interfaces call scanning, CVE, database and report modules. |
| 6 | Technology | Python, Streamlit, Nmap, SQLite, ReportLab, Plotly, NVD API | Give one reason for each main choice. |
| 7 | Network scanning | TCP connect, banners, optional Nmap | Open port is not the same as vulnerability. |
| 8 | Web checks | Headers, cookies, HTTPS, certificates, misconfigurations | Ordinary GET requests, no attack payloads. |
| 9 | CVE intelligence and risk | CPE matching, confidence, verification, CVSS bands, triage score | A candidate is not a confirmed vulnerability. |
| 10 | Data and reports | Four tables; PDF sections | Show your own lab report. |
| 11 | Testing | 196 tests passed on Kali (29 Nov 2026); NVD and Nmap simulated in tests | Describe one bug found by unusual input. |
| 12 | Limitations and future work | TCP only, no crawling, version uncertainty; advisories, comparison, coverage | State limits before you are asked. |
| 13 | Conclusion and questions | Complete workflow, honest reporting | Invite questions. |

Use only your own screenshots. Label any sample data as SAMPLE.
If you changed the code or the test count, update slide 11.

## Live demo (about 5 minutes)

Prepare before the examiner arrives:

1. Run `python -m pytest -q` and `python check_environment.py`.
2. Terminal 1:

       mkdir -p ~/securescan-demo
       python3 -m http.server 8000 --bind 127.0.0.1 --directory ~/securescan-demo

3. Terminal 2, in the project folder: `source .venv/bin/activate`, then `streamlit run app.py`.

| Step | Action | Point to make |
|---|---|---|
| 1 | Show the dashboard | Totals come from saved scans |
| 2 | Try 8.8.8.8 with the box ticked (it is refused before any scan traffic) | Public targets are blocked |
| 3 | Nmap scan of 127.0.0.1, custom port 8000 | Source and unverified version |
| 4 | Web scan of http://127.0.0.1:8000 | Read one finding and its fix |
| 5 | Scan History | Saved and searchable |
| 6 | Intelligence: CVE ID CVE-2021-44228 | Not linked to your target: Not assessed |
| 7 | Reports: generate and open the PDF | Evidence, remediation, limitations |

**Backup plan:** NVD needs Internet. Take screenshots of a successful run in
advance and keep your own lab PDF. If you show a screenshot or the sample report,
say clearly what it is. The dashboard works with a local fallback font offline;
check the whole demo once with the Internet disconnected.
