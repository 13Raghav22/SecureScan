# Scheduled scans

SecureScan's dashboard is a Streamlit page: it only runs while a browser tab has
it open, so it cannot schedule anything by itself. `scan.py`, the terminal
command the dashboard itself uses underneath, has no such limit and is the
right tool for a recurring scan. This runs it on your operating system's own
scheduler (cron on Linux, Task Scheduler on Windows) instead of adding a
scheduler inside SecureScan.

Scheduling does **not** relax authorization. Every run of `scan.py` still goes
through target validation, scope checking, confirmation and the audit log,
exactly as an interactive run does (see `AUTHORIZATION.md` or the Target
Authorization page). The difference is only that the confirmation answers
(`--operator`, `--reference`, `--confirm-target`) are written once into the
scheduled command line instead of being typed fresh each time.

## 1. Decide what to schedule

Pick a target you already have listed in `.env` for the mode you intend to use
(Local Lab needs nothing extra; Authorized Network or Public Web need the
target in `AUTHORIZED_NETWORKS`/`AUTHORIZED_HOSTS` or `PUBLIC_WEB_TARGETS`
first, and a real permission reference). A schedule does not add permission
you do not already have; it only repeats a scan you are already authorized to
run.

## 2. Build and test the command once, by hand

```bash
cd /path/to/SecureScan
source .venv/bin/activate
python scan.py ports 127.0.0.1 --profile quick --authorized --json \
    > "reports/scheduled_$(date +%F_%H%M).json"
```

For Authorized Network or Public Web mode, add the confirmation flags:

```bash
python scan.py web https://your-own-site.example --mode public-web \
    --authorized --operator "Your Name" --reference "my own server" \
    --confirm-target your-own-site.example --json \
    > "reports/scheduled_$(date +%F_%H%M).json"
```

Run it once from the terminal first. Check the exit code (`echo $?`: 0 is
success, 2 is a refused or failed scan, 130 is Ctrl+C) and that a file appeared
under `reports/`. Only once this works by hand should you schedule it.

## 3. Schedule it

### Linux / Kali (cron)

```bash
crontab -e
```

Add one line. This example runs a Local Lab port scan every day at 02:00 and
keeps the dated JSON output, with normal console messages appended to a log:

```cron
0 2 * * * cd /home/rags/Documents/SecureScan_Phase1/SecureScan && \
  .venv/bin/python scan.py ports 127.0.0.1 --profile quick --authorized --json \
  > "reports/scheduled_$(date +\%F).json" 2>> logs/cron.log
```

Inside a crontab line, write `%` as `\%` (cron treats a bare `%` as a newline).
Use absolute paths for the project folder and the virtual environment's
`python`; cron does not run your shell profile, so `source .venv/bin/activate`
does not work here the way it does interactively.

### Windows (Task Scheduler)

```powershell
schtasks /create /tn "SecureScan nightly" /sc daily /st 02:00 ^
  /tr "C:\Users\you\SecureScan\.venv\Scripts\python.exe C:\Users\you\SecureScan\scan.py ports 127.0.0.1 --profile quick --authorized --json"
```

Redirect output in the action, or wrap the command in a small `.bat` or
PowerShell script that writes to a dated file, the same way the cron example
does.

## 4. Mind the rate and scan limits

A schedule that fires too often can run into the per-mode limits on the
Target Authorization page (`NETWORK_SCANS_PER_MINUTE`, `PUBLIC_SCANS_PER_MINUTE`,
etc.) or simply produce more history than you want to read. Space scheduled
runs well apart (hourly at the very fastest for anything other than Local
Lab; once or twice a day is usually enough for a student project), and check
the audit log afterwards if a run reports a failure.

## 5. Compare scheduled runs

Each scheduled run is saved to Scan History like any other scan, so you can
use the **Compare two scans** section there (added alongside this feature) to
see what changed between two runs: new or closed ports, or new and resolved
web findings.

To compare automatically from a script instead of the dashboard (for example,
to fail a cron job when a new high-priority finding appears), call the same
function the dashboard uses:

```python
from modules.database import Database
from modules.comparison import compare_scans

db = Database()
scans = db.list_scans(limit=2)   # the two most recent saved scans
diff = compare_scans(db.get_scan(scans[0]["id"]), db.get_scan(scans[1]["id"]))
if diff.has_changes:
    print("Change detected since the previous scheduled scan.")
```

This performs no scanning itself; it only compares two already-saved results,
so it is safe to run as often as you like.

## What this does not do

- It does not add a scheduler to the Streamlit dashboard; the dashboard still
  only runs while it is open.
- It does not bypass or loosen the authorization, scope or rate-limit checks;
  a misconfigured schedule fails exactly the way a misconfigured interactive
  run does, and the audit log records every attempt.
- It does not email or alert you on its own. Piping to a file and checking it
  (or scripting the comparison above) is the project's answer to "alert me if
  something changes"; a real notification channel is future work.
