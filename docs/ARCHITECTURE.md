# SecureScan architecture

The diagram uses Mermaid. GitHub and Mermaid viewers draw it automatically; a
rendered copy is in `docs/architecture.png`.

```mermaid
flowchart TB
    U[User]
    subgraph UI["Interfaces"]
        D["Streamlit dashboard<br/>app.py, views/, ui/"]
        C["Terminal runner<br/>scan.py"]
    end
    subgraph SCAN["Scanning"]
        V["target_validator"]
        N["network_scanner<br/>port_scanner, service_detection"]
        W["web_scanner<br/>header_analyzer, ssl_checker"]
    end
    subgraph INTEL["CVE intelligence"]
        E["vulnerability_engine"]
        L["cve_lookup"]
        R["risk_analyzer"]
    end
    DB["database.py"]
    P["report_generator"]
    T[("Authorized lab target")]
    A[("NVD CVE API")]
    S[("SQLite file")]

    U --> D
    U --> C
    D --> N
    D --> W
    C --> N
    C --> W
    N --> V
    W --> V
    N --> T
    W --> T
    D --> E
    E --> L --> A
    E --> R
    D --> DB
    C --> DB
    DB --> S
    DB --> R
    D --> P
```

## Responsibilities

| Module | Responsibility |
|---|---|
| config.py | Settings, limits, allowed networks |
| models.py | Shared result structures, text cleaning |
| target_validator.py | One lab host, authorization, address pinning |
| port_scanner.py | TCP connect checks and port profiles |
| service_detection.py | Port-number guesses and banner reading |
| network_scanner.py | Runs the built-in or Nmap engine |
| web_scanner.py | HTTP/HTTPS requests and same-host redirects (each header read is bounded by one overall deadline, not just a per-read socket timeout) |
| comparison.py | Diff between two saved scans of the same type (ports or findings) |
| authorization.py | Modes, limits, confirmations, the scan gate |
| audit.py | Append-only audit log |
| rate_limiter.py | Connection rate per mode |
| header_analyzer.py | Headers, cookies, visible misconfigurations |
| ssl_checker.py | Certificate trust and dates |
| cve_lookup.py | NVD client: rate limit, cache, errors |
| vulnerability_engine.py | CPE parsing, version matching, confidence |
| risk_analyzer.py | CVSS bands and internal triage score |
| database.py | History, CVE records, review decisions, statistics |
| report_generator.py | PDF reports |
| exporter.py | CSV and JSON export |
| logger.py | Console and rotating file logs |

## Design decisions
- **One authorization gate.** authorization.py plans, confirms, rate limits and
  audits every scan. A confirmation covers the shown mode, addresses and ports once.
- **Explicit hostnames.** Apart from localhost, a name must be listed in
  LAB_HOSTNAMES. One disallowed DNS answer rejects it.
- **Validate once, connect to that address.** A hostname is not resolved again, so
  it cannot be switched to a public address between the check and the connection.
- **Backend independent of Streamlit.** The same modules serve the terminal and tests.
- **No shell.** Nmap receives a fixed argument list.
- **Uncertainty is stored.** Source, confidence and verification travel with results.

## v1.3.0: Level 1 and unified results

`public_observation.py` (URL eligibility, no DNS), `reputation.py` (providers, audited
lookup), `assessment.py` (four-level result, Public Observation runner),
`nmap_locator.py` (Windows/Kali discovery). Public Observation is in `ALL_MODES` but
not `MODES`, so `plan_scan`, `authorize` and `limits_for` refuse it and no scanner can
start. The observation modules must not import the scanners (tested). Unified results
are stored in the new `assessments` table (schema version 3).
