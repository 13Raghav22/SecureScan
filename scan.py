"""Terminal runner for the same backend the dashboard uses.

Examples:
    python scan.py ports 127.0.0.1 --profile quick --authorized
    python scan.py web http://127.0.0.1:8000 --authorized
    python scan.py web https://your-site.example --mode public-web --authorized \\
        --operator "Your Name" --reference "my own server" \\
        --confirm-target your-site.example
    python scan.py observe https://some-public-site.example --allow-external-lookup \\
        --pdf report.pdf
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

import config
from modules.authorization import (NETWORK_SCAN, STATEMENT, WEB_SCAN, approve,
                                   plan_scan, record_refusal, record_saved)
from modules.database import Database, DatabaseError
from modules.network_scanner import ENGINES, ScanError, run_network_scan
from modules.port_scanner import PROFILES
from modules.target_validator import AUTHORIZED_NETWORK, LOCAL_LAB, PUBLIC_WEB
from modules.web_scanner import run_web_scan


CLI_MODES = {"local": LOCAL_LAB, "network": AUTHORIZED_NETWORK,
             "public-web": PUBLIC_WEB}


def _confirm(kind, args, mode, options, settings):
    """Plan the scan, show exactly what it will contact and build the approval."""
    try:
        plan = plan_scan(kind, args.target, mode, settings, **options)
        approval = approve(plan, acknowledged=args.authorized,
                           operator=args.operator, reference=args.reference,
                           typed_target=args.confirm_target)
    except ValueError as exc:
        record_refusal(kind, args.target, mode, str(exc), operator=args.operator,
                       reference=args.reference)
        raise
    print(f"Confirmed with --authorized: {STATEMENT}\n"
          f"Target {plan.host} -> {', '.join(plan.addresses)}; connecting to "
          f"{plan.address}; ports {', '.join(map(str, plan.ports))}", file=sys.stderr)
    return approval


def _observe(args, settings) -> int:
    """Public Observation: Level 1 reputation lookups only. Nothing is scanned."""
    from modules.assessment import run_public_observation
    from modules.reputation import provider_labels
    labels = provider_labels(settings)
    if labels:
        print("Public Observation sends the public address (no query string) to: "
              + ", ".join(labels) + ". The target website itself is not "
              "contacted.", file=sys.stderr)
    else:
        print("No reputation provider is configured (see .env.example); Level 1 "
              "will be reported as Unavailable.", file=sys.stderr)
    try:
        result = run_public_observation(
            args.target, settings=settings, consent=args.allow_external_lookup)
    except ValueError as exc:  # TargetError, including missing consent
        print(f"Error: {exc}", file=sys.stderr)
        if labels and not args.allow_external_lookup:
            print("Add --allow-external-lookup to agree to the lookup.",
                  file=sys.stderr)
        return 2
    try:
        scan_id = Database().save_assessment(result)
    except DatabaseError as exc:
        print(f"Warning: the assessment was not saved. {exc}", file=sys.stderr)
        scan_id = 0
    else:
        record_saved(result, "reputation", scan_id)
        print(f"Saved as assessment #{scan_id}.", file=sys.stderr)
    if args.pdf:
        from pathlib import Path
        from modules.report_generator import build_assessment_report
        path = Path(args.pdf)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(build_assessment_report(
                result.to_dict(), args.operator))
        except OSError as exc:
            print(f"Warning: the PDF could not be written. {exc}", file=sys.stderr)
        else:
            print(f"PDF report written to {path}", file=sys.stderr)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    print(f"\nTarget: {result.requested} (mode: Public Observation)")
    for level in result.levels:
        print(f"  Level {level.level} {level.name}: {level.status}")
        if level.reason:
            print(f"      {level.reason}")
    for p in result.reputation:
        print(f"  [{p.provider}] {p.status}: {p.summary}")
    print("Reputation results are not vulnerability findings, and a clean result "
          "does not show that a website is secure.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run a scan and print the result."""
    parser = argparse.ArgumentParser(description="SecureScan (authorized lab use only)")
    commands = parser.add_subparsers(dest="command", required=True)
    ports = commands.add_parser("ports", help="scan TCP ports on one lab host")
    ports.add_argument("target")
    ports.add_argument("--profile", choices=[*PROFILES, "custom"], default="quick")
    ports.add_argument("--ports", default="", help='for custom, e.g. "22,80,8000-8010"')
    ports.add_argument("--engine", choices=ENGINES, default="builtin")
    web = commands.add_parser("web", help="check one lab website")
    web.add_argument("target")
    observe = commands.add_parser(
        "observe", help="Public Observation: reputation lookups only, no scanning")
    observe.add_argument("target", help="public website address")
    observe.add_argument("--allow-external-lookup", action="store_true",
                         help="agree to send the public address to the configured "
                              "reputation providers")
    observe.add_argument("--pdf", default="", help="write the unified PDF report here")
    observe.add_argument("--operator", default="", help="name shown in the PDF")
    observe.add_argument("--json", action="store_true", help="print JSON")
    for sub in (ports, web):
        sub.add_argument("--mode", choices=list(CLI_MODES), default="local",
                         help="scanning mode (default: local)")
        sub.add_argument("--operator", default="", help="your name, for the audit log")
        sub.add_argument("--reference", default="",
                         help="permission reference (required outside local mode)")
        sub.add_argument("--confirm-target", default="",
                         help="retype the target host (required outside local mode)")
        sub.add_argument("--authorized", action="store_true",
                         help="confirm you have permission to test this target")
        sub.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    settings = config.load_settings()
    if args.command == "observe":
        return _observe(args, settings)
    mode = CLI_MODES[args.mode]
    kind = NETWORK_SCAN if args.command == "ports" else WEB_SCAN
    options = ({"profile": args.profile, "custom_ports": args.ports,
                "engine": args.engine} if kind == NETWORK_SCAN else {})
    try:
        approval = None
        if mode != LOCAL_LAB or args.operator or args.reference:
            approval = _confirm(kind, args, mode, options, settings)
        run = run_network_scan if kind == NETWORK_SCAN else run_web_scan
        result = run(args.target, authorized=args.authorized, mode=mode,
                     approval=approval, settings=settings, **options)
    except (ValueError, ScanError) as exc:  # TargetError is a ValueError
        print(f"Error: {exc}", file=sys.stderr)
        if kind == WEB_SCAN:
            from modules.public_observation import is_eligible
            if is_eligible(args.target):
                print("This looks like a public website. Without authorization you "
                      "can still run reputation lookups only:\n  python scan.py "
                      f"observe {args.target} --allow-external-lookup",
                      file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Scan cancelled.", file=sys.stderr)
        return 130

    try:
        scan_id = Database().save_scan(result)
    except DatabaseError as exc:
        print(f"Warning: the scan was not saved. {exc}", file=sys.stderr)
    else:
        record_saved(result, kind, scan_id)
        print(f"Saved as scan #{scan_id}.", file=sys.stderr)

    if args.json:
        data = result.to_dict() if args.command == "web" else asdict(result)
        print(json.dumps(data, indent=2))
        return 0

    print(f"\nTarget: {result.target} ({result.address})")
    if args.command == "ports":
        print(f"Open: {len(result.open_ports)}  Closed: {result.closed}  "
              f"Filtered: {result.filtered}  Errors: {result.errors}")
        for p in result.open_ports:
            detail = f"{p.product} {p.version}".strip()
            print(f"  {p.port:>5}/tcp  {p.service:<14} [{p.source}] {detail}")
        print("Service names and versions are unverified.")
    else:
        for e in result.endpoints:
            state = f"status {e.status}" if e.reachable else "not reachable"
            print(f"  {e.url}: {state}")
        if result.tls and result.tls.available:
            print(f"  TLS: trusted={result.tls.trusted}, "
                  f"expires {result.tls.not_after}")
        print(f"Findings: {len(result.findings)} (SecureScan priority, not CVSS)")
        for f in result.findings:
            print(f"\n  [{f.priority.upper()}] {f.title}\n"
                  f"    Evidence: {f.evidence}\n    Fix: {f.remediation}")
    for warning in result.warnings:
        print(f"Warning: {warning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
