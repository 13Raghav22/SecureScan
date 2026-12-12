"""PDF security reports built from saved scans with ReportLab.

All scan and NVD text is escaped: ReportLab paragraphs interpret markup, so
unescaped target text could change the report or make it load files.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame,
                                NextPageTemplate, PageBreak, PageTemplate,
                                Paragraph, Spacer, Table, TableStyle)

import config
from modules.cve_lookup import ATTRIBUTION
from modules.assessment import LEVEL4_REASON, STATUSES  # noqa: F401
from modules.target_validator import ALL_MODES, MODES  # noqa: F401
from modules.risk_analyzer import CONFIRMED, NOT_AFFECTED, UNVERIFIED

NAVY, ACCENT = colors.HexColor("#0B1724"), colors.HexColor("#0E8F57")
GRID, SHADE = colors.HexColor("#CBD5DF"), colors.HexColor("#EEF2F6")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
PRIORITIES = ("high", "medium", "low", "info")
LEVEL_COLORS = {
    "Critical": "#B4123F", "High": "#C2540A", "Medium": "#8A6D00",
    "Low": "#1463A5", "Informational": "#52606D"}
LEVEL_COLORS.update({"high": LEVEL_COLORS["High"], "medium": LEVEL_COLORS["Medium"],
                     "low": LEVEL_COLORS["Low"], "info": LEVEL_COLORS["Informational"]})
WIDTH = A4[0] - 36 * mm
# A table row cannot split across pages, so each cell's length is limited.
MAX_CELL = 600
# Services that usually deserve review when found open (not proof of a flaw).
REVIEW_PORTS = {
    21: "FTP normally sends passwords unencrypted. Disable it or use SFTP.",
    23: "Telnet is unencrypted. Disable it and use SSH.",
    512: "rexec is a legacy remote-access service. Disable it.",
    513: "rlogin is a legacy remote-access service. Disable it.",
    514: "rsh is a legacy remote-access service. Disable it if this is rsh.",
    1524: "Port 1524 is a known backdoor port on some lab images. Investigate.",
    3306: "Limit database access to the hosts that need it.",
    5432: "Limit database access to the hosts that need it.",
    5900: "Restrict VNC access and require strong authentication.",
}

_base = getSampleStyleSheet()
STYLES = {
    "body": ParagraphStyle("body", parent=_base["BodyText"], fontSize=9.5, leading=13.5),
    "small": ParagraphStyle("small", parent=_base["BodyText"], fontSize=8, leading=10.5),
    "h1": ParagraphStyle("h1", parent=_base["Heading1"], fontSize=15, textColor=NAVY,
                         spaceBefore=10, spaceAfter=8),
    "h2": ParagraphStyle("h2", parent=_base["Heading2"], fontSize=11, textColor=NAVY,
                         spaceBefore=8, spaceAfter=3),
}


def _clean(value: object) -> str:
    """Printable text the built-in PDF fonts can draw (others become '?')."""
    text = "".join(c if c.isprintable() else " " for c in str(value))
    return text.replace("≥", ">=").replace("≤", "<=").encode(
        "cp1252", "replace").decode("cp1252")


def _p(value: object, style: str = "body") -> Paragraph:
    """Paragraph from untrusted text."""
    return Paragraph(escape(_clean(value)), STYLES[style])


def _labelled(label: str, value: object, style: str = "body") -> Paragraph:
    return Paragraph(f"<b>{escape(label)}:</b> {escape(_clean(value))}", STYLES[style])


def _table(rows: list[list[object]], widths: list[float], header: bool = True) -> Table:
    cells = []
    rows = [[text if len(text) <= MAX_CELL
             else text[:MAX_CELL] + " ... [shortened in this report]"
             for text in map(str, row)] for row in rows]
    for index, row in enumerate(rows):
        cells.append([
            Paragraph(f"<b>{escape(_clean(c))}</b>", STYLES["small"])
            if header and index == 0 else _p(c, "small") for c in row])
    table = Table(cells, colWidths=[WIDTH * w for w in widths],
                  repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, GRID),
             ("VALIGN", (0, 0), (-1, -1), "TOP")]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), SHADE))
    table.setStyle(TableStyle(style))
    return table


def _heading(text: str) -> list:
    return [CondPageBreak(35 * mm), _p(text, "h1")]


def _bars(counts: dict[str, int], names: tuple[str, ...]) -> Table:
    """Severity breakdown with labelled counts and proportional bars."""
    largest = max([counts.get(n, 0) for n in names] + [1])
    rows = []
    for name in names:
        count = counts.get(name, 0)
        length = WIDTH * 0.62 * count / largest
        bar = ""
        if count:
            bar = Table([[""]], colWidths=[max(length, 2)], rowHeights=[8], hAlign="LEFT")
            bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1),
                                      colors.HexColor(LEVEL_COLORS[name]))]))
        rows.append([_p(name.capitalize()), _p(count), bar])
    table = Table(rows, colWidths=[WIDTH * 0.22, WIDTH * 0.1, WIDTH * 0.68])
    table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    return table


def _count(items: list[dict], key: str) -> dict[str, int]:
    totals: dict[str, int] = {}
    for item in items:
        totals[item[key]] = totals.get(item[key], 0) + 1
    return totals


def summary_sentences(scan: dict, matches: list[dict]) -> list[str]:
    """Executive summary built only from what was recorded."""
    sentences = []
    if scan["scan_type"] == "network":
        data = scan["data"]
        sentences.append(
            f"A TCP assessment requested {data.get('ports_scanned', 0)} port(s) on "
            f"{scan['target']} and recorded {len(scan['ports'])} open. An open port "
            "shows that a service accepts connections; it is not by itself a "
            "vulnerability.")
        if data.get("errors") or data.get("filtered"):
            sentences.append(
                f"{data.get('filtered', 0)} port(s) were filtered and "
                f"{data.get('errors', 0)} could not be checked, so their state is "
                "not fully known.")
    else:
        found = _count(scan["findings"], "priority")
        reachable = any(e.get("reachable") for e in scan["data"].get("endpoints", []))
        if not reachable:
            sentences.append(
                "The website did not return a usable response, so page security "
                "checks could not be performed. This assessment is incomplete.")
        sentences.append(
            f"The web assessment of {scan['target']} recorded {len(scan['findings'])} "
            f"observation(s): {found.get('high', 0)} high, {found.get('medium', 0)} "
            f"medium, {found.get('low', 0)} low and {found.get('info', 0)} "
            "informational by SecureScan priority.")
    if matches:
        status = _count(matches, "verification")
        sentences.append(
            f"{len(matches)} CVE record(s) were saved with this scan: "
            f"{status.get(CONFIRMED, 0)} confirmed manually, "
            f"{status.get(UNVERIFIED, 0)} unverified and "
            f"{status.get(NOT_AFFECTED, 0)} marked not affected. Unverified records "
            "are candidates, not proven vulnerabilities.")
    else:
        sentences.append(
            "No CVE records were saved with this scan. This does not show that none "
            "apply: a lookup may not have been performed or saved.")
    sentences.append("This report does not certify that the target is secure.")
    return sentences


def recommendations(scan: dict, matches: list[dict]) -> list[str]:
    """Ordered actions drawn from the recorded results."""
    actions: list[str] = []
    if any(m["verification"] == CONFIRMED for m in matches):
        ids = ", ".join(sorted({m["cve_id"] for m in matches
                                if m["verification"] == CONFIRMED}))
        actions.append(f"Fix manually confirmed issues first using vendor advisories: {ids}.")
    if any(m["verification"] == UNVERIFIED for m in matches):
        actions.append(
            "Verify each unverified CVE candidate: check the installed package "
            "version, the vendor or distribution advisory, and required conditions.")
    ordered = sorted(scan["findings"], key=lambda f: PRIORITIES.index(f["priority"]))
    actions += [f"{f['title']}: {f['remediation']}" for f in ordered]
    for port in scan["ports"]:
        if port["port"] in REVIEW_PORTS:
            actions.append(f"Port {port['port']}: {REVIEW_PORTS[port['port']]}")
    if scan["ports"]:
        actions.append("Close or firewall every open port that is not required, and "
                       "keep the remaining services updated.")
    actions.append("Repeat the assessment after changes and compare the results.")
    return list(dict.fromkeys(actions))


def _methodology(scan: dict) -> list:
    if scan["scan_type"] == "web":
        steps = ("Ordinary GET requests to the supplied page over HTTP and HTTPS, "
                 "following redirects on the same hostname only. Response headers, "
                 "cookie flags, a few visible misconfigurations and the TLS "
                 "certificate were examined. No attack payloads, logins or crawling.")
    elif scan["engine"] == "nmap":
        steps = ("Nmap TCP connect scan with light service version detection "
                 "(-sT -sV --version-light). No Nmap scripts were selected by "
                 "SecureScan beyond those version detection uses itself.")
    else:
        steps = ("SecureScan TCP connect scan followed by one banner read per open "
                 "port (a HEAD request on common web ports).")
    data = scan.get("data", {})
    mode = ALL_MODES.get(data.get("mode"), "not recorded")
    return [_p(steps),
            _p(f"Scanning mode: {mode}. Targets are limited to the mode's scope and "
               "the user must confirm authorization before a scan runs. SecureScan "
               "cannot verify ownership of a target."),
            _labelled("Audit reference", data.get("audit_ref") or "not recorded")]


def _cover(scan: dict, prepared_by: str, sample: bool) -> list:
    kind = "Web Security" if scan["scan_type"] == "web" else "Network"
    white = ParagraphStyle("cover", parent=STYLES["body"], textColor=colors.white,
                           fontSize=12, leading=18)
    big = ParagraphStyle("big", parent=white, fontName="Helvetica-Bold",
                         fontSize=30, leading=36)

    def line(text: str, style=white) -> Paragraph:
        return Paragraph(escape(_clean(text)), style)

    story = [Spacer(1, 55 * mm), line(config.APP_NAME, big),
             line(f"{kind} Assessment Report", ParagraphStyle(
                 "sub", parent=white, fontSize=18, leading=26)),
             Spacer(1, 18 * mm), line(f"Target: {scan['target']} ({scan['address']})"),
             line(f"Scan started: {scan['started_at']}"),
             line("Report generated: "
                  f"{datetime.now(timezone.utc).isoformat(timespec='seconds')}"),
             line(f"Saved scan ID: {scan['id']}")]
    if prepared_by.strip():
        story.append(line(f"Prepared by: {prepared_by.strip()[:100]}"))
    story += [Spacer(1, 25 * mm), line(
        "SAMPLE REPORT: all target data and findings are invented for demonstration."
        if sample else "Confidential: for authorized readers only.")]
    return story


def _cve_section(matches: list[dict]) -> list:
    story = _heading("6. CVE records and verification status")
    if not matches:
        return story + [_p("No CVE records were saved with this scan.")]
    story.append(_p("CVSS is the published rating. The triage score is SecureScan's "
                    "own ordering aid (CVSS x 10 x confidence weight), not CVSS or a "
                    "probability. A missing score means unknown, not low risk."))
    for match in matches:
        score = ("Not available" if match["cvss_score"] is None
                 else f"{match['cvss_score']:.1f} (CVSS {match['cvss_version']}, "
                      f"{match['cvss_source']})")
        triage = ("Not calculated" if match["risk_score"] is None
                  else f"{match['risk_score']:.1f} of 100")
        story += [CondPageBreak(45 * mm),
                  _p(f"{match['cve_id']} on port {match['port']}", "h2"),
                  _table([["CVSS", score], ["Severity", match["severity"]],
                          ["Match confidence", match["confidence"]],
                          ["Verification", match["verification"]],
                          ["SecureScan triage score", triage],
                          ["CISA KEV listed", "Yes" if match.get("kev") else "No"],
                          ["Affected criteria", match["affected"]],
                          ["Match reason", match["match_reason"]],
                          ["Searched", match["queried"]],
                          ["NVD data retrieved", match["retrieved_at"]]],
                         [0.27, 0.73], header=False),
                  _labelled("Description", match["description"])]
        if match.get("verification_note"):
            story.append(_labelled("Analyst evidence", match["verification_note"]))
        story.append(_labelled(
            "NVD record", f"https://nvd.nist.gov/vuln/detail/{match['cve_id']}", "small"))
        story += [_labelled("Reference", url, "small")
                  for url in match.get("references", [])[:5]]
    return story


def build_report(scan: dict, matches: list[dict] | None = None,
                 prepared_by: str = "", sample: bool = False,
                 compress: bool = True) -> bytes:
    """Return a PDF as bytes.

    `scan` is the dictionary from Database.get_scan(); `matches` comes from
    Database.list_matches().
    """
    matches = matches or []
    buffer = io.BytesIO()
    document = BaseDocTemplate(
        buffer, pagesize=A4, pageCompression=int(compress),
        title=f"{config.APP_NAME} report", author=_clean(prepared_by) or config.APP_NAME)

    def draw_cover(canvas, _):
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, *A4, fill=1, stroke=0)
        canvas.setFillColor(ACCENT)
        canvas.rect(0, A4[1] - 12 * mm, A4[0], 12 * mm, fill=1, stroke=0)

    def draw_page(canvas, doc):
        canvas.saveState()
        if sample:
            canvas.setFillColor(colors.HexColor("#F3D9DF"))
            canvas.setFont("Helvetica-Bold", 90)
            canvas.translate(A4[0] / 2, A4[1] / 2)
            canvas.rotate(45)
            canvas.drawCentredString(0, 0, "SAMPLE")
            canvas.restoreState()
            canvas.saveState()
        canvas.setStrokeColor(ACCENT)
        canvas.line(18 * mm, A4[1] - 14 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52606D"))
        label = "SAMPLE DATA - NOT A REAL ASSESSMENT" if sample else "Confidential"
        canvas.drawString(18 * mm, A4[1] - 11 * mm, f"{config.APP_NAME} | {label}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    frame = Frame(18 * mm, 16 * mm, WIDTH, A4[1] - 34 * mm, id="main")
    document.addPageTemplates([
        PageTemplate("cover", [Frame(22 * mm, 20 * mm, A4[0] - 44 * mm,
                                     A4[1] - 40 * mm)], onPage=draw_cover),
        PageTemplate("normal", [frame], onPage=draw_page)])

    data = scan["data"]
    story = _cover(scan, prepared_by, sample) + [NextPageTemplate("normal"), PageBreak()]

    story += _heading("1. Executive summary")
    story += [_p(s) for s in summary_sentences(scan, matches)]

    story += _heading("2. Target information and methodology")
    story += [_table([["Target", scan["target"]], ["IP address", scan["address"]],
                      ["Assessment type", f"{scan['scan_type']} {scan['engine']}".strip()],
                      ["Started (UTC)", scan["started_at"]],
                      ["Finished (UTC)", scan["finished_at"]]],
                     [0.27, 0.73], header=False), Spacer(1, 6)] + _methodology(scan)
    story += [_labelled("Warning", w) for w in data.get("warnings", [])]

    story += _heading("3. Severity breakdown")
    if scan["scan_type"] == "web":
        story += [_p("Web observations by SecureScan priority (not CVSS)", "h2"),
                  _bars(_count(scan["findings"], "priority"), PRIORITIES)]
    relevant = [m for m in matches if m["verification"] != NOT_AFFECTED]
    story.append(_p("CVE records by CVSS severity, excluding Not affected", "h2"))
    if relevant:
        story.append(_bars(_count(relevant, "severity"), SEVERITIES))
    else:
        story.append(_p("No applicable CVE records are saved with this scan."))

    story += _heading("4. Open ports and connection evidence")
    if scan["scan_type"] == "network":
        story.append(_table([["Ports requested", "Open", "Closed", "Filtered", "Errors"],
                             [data.get("ports_scanned", 0), len(scan["ports"]),
                              data.get("closed", 0), data.get("filtered", 0),
                              data.get("errors", 0)]], [0.2] * 5))
        story.append(Spacer(1, 6))
        if scan["ports"]:
            story.append(_table(
                [["Port", "Service", "Source", "Product / version (unverified)", "Banner"]]
                + [[p["port"], p["service"], p["source"],
                    f"{p['product']} {p['version']}".strip() or "-", p["banner"] or "-"]
                   for p in scan["ports"]], [0.09, 0.15, 0.13, 0.27, 0.36]))
        else:
            story.append(_p("No open ports were recorded among those checked."))
    else:
        story.append(_p("Port scanning is not part of a web assessment."))
        endpoints = data.get("endpoints", [])
        story.append(_table(
            [["Address", "Reachable", "Status", "Redirects / note"]]
            + [[e["url"], "Yes" if e["reachable"] else "No", e["status"] or "-",
                " > ".join(e["redirects"] + ([e["error"]] if e["error"] else [])) or "-"]
               for e in endpoints], [0.38, 0.12, 0.1, 0.4]))
        tls = data.get("tls") or {}
        if tls.get("available"):
            story += [Spacer(1, 6), _table(
                [["Certificate trusted", "Yes" if tls["trusted"] else "No"],
                 ["Protocol", tls["protocol"]], ["Subject", tls["subject"]],
                 ["Issuer", tls["issuer"]], ["Valid until", tls["not_after"]]],
                [0.27, 0.73], header=False)]
        else:
            story.append(_p("No TLS certificate was retrieved."))

    story += _heading("5. Findings, technical evidence and remediation")
    if not scan["findings"]:
        story.append(_p(
            "A network scan records ports and services rather than findings. See "
            "sections 4 and 6." if scan["scan_type"] == "network" else
            "No observations were recorded. This does not prove the website is secure."))
    ordered = sorted(scan["findings"], key=lambda f: PRIORITIES.index(f["priority"]))
    for number, finding in enumerate(ordered, 1):
        level = finding["priority"]
        story += [CondPageBreak(35 * mm),
                  _p(f"5.{number} {finding['title']}", "h2"),
                  Paragraph(f'<font color="{LEVEL_COLORS[level]}"><b>SecureScan '
                            f'priority: {level.upper()}</b></font>', STYLES["body"]),
                  _labelled("Evidence", finding["evidence"]),
                  _labelled("Remediation", finding["remediation"])]
        if finding["url"]:
            story.append(_labelled("Location", finding["url"], "small"))

    story += _cve_section(matches)

    story += _heading("7. Recommendations")
    story += [_p(f"{n}. {text}") for n, text in
              enumerate(recommendations(scan, matches), 1)]

    story += _heading("8. Limitations and disclaimer")
    story += [_p(text) for text in (
        "Results describe only what was checked at the time of the scan. TCP only; "
        "web checks do not crawl the site or test application logic.",
        "Service names and versions may be wrong. Distributions may fix flaws without "
        "changing the main version number. NVD data may be incomplete or change.",
        "Automated checks can produce false positives and miss real problems. Manual "
        "confirmation is an analyst's recorded decision, not independent proof.",
        "This is an educational, defensive tool for authorized testing. It is not a "
        "certification, penetration test or guarantee of security.")]
    if matches:
        story.append(_p(ATTRIBUTION, "small"))

    document.build(story)
    return buffer.getvalue()


def report_filename(scan: dict) -> str:
    """File name made only from safe values."""
    stamp = "".join(c for c in scan["started_at"][:10] if c.isdigit() or c == "-")
    return f"SecureScan_report_{int(scan['id'])}_{stamp}.pdf"


# ---- Unified four-level assessment report -----------------------------------

STATUS_COLORS = {
    "Completed": "#0E8F57", "Findings detected": "#C2540A",
    "Not authorized / skipped": "#52606D", "Not applicable": "#52606D",
    "Unavailable": "#8A6D00", "Inconclusive": "#8A6D00", "Failed": "#B4123F"}
RAN = ("Completed", "Findings detected")
MODE_SCOPE = {
    "public_observation": (
        "Public Observation performs Level 1 reputation lookups only. No request "
        "was sent to the target website, no DNS-based probing or port scanning "
        "was done, and no ownership or authorization was claimed. Levels 2 to 4 "
        "were not tested."),
    "local_lab": "Local Lab: this computer and private lab machines.",
    "authorized_network": "Authorized Network: hosts inside the configured scope.",
    "public_web": ("Authorized Public Web: web checks on a public destination "
                   "listed in PUBLIC_WEB_TARGETS and confirmed by the operator."),
}


def _status_cell(status: str) -> Paragraph:
    color = STATUS_COLORS.get(status, "#52606D")
    return Paragraph(f'<font color="{color}"><b>{escape(_clean(status))}</b></font>',
                     STYLES["small"])


def _level_table(levels: list[dict]) -> Table:
    rows = [[Paragraph("<b>Level</b>", STYLES["small"]),
             Paragraph("<b>Assessment</b>", STYLES["small"]),
             Paragraph("<b>Status</b>", STYLES["small"]),
             Paragraph("<b>Detail</b>", STYLES["small"])]]
    for lv in levels:
        detail = lv["summary"] + (f" {lv['reason']}" if lv.get("reason") else "")
        rows.append([_p(lv["level"], "small"), _p(lv["name"], "small"),
                     _status_cell(lv["status"]), _p(detail[:MAX_CELL], "small")])
    table = Table(rows, colWidths=[WIDTH * w for w in (0.08, 0.24, 0.2, 0.48)],
                  repeatRows=1)
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, GRID),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (-1, 0), SHADE)]))
    return table


def assessment_summary(a: dict) -> list[str]:
    """Executive summary from what was recorded. Never claims the target is secure."""
    levels = a["levels"]
    ran = [l for l in levels if l["status"] in RAN]
    not_tested = [l for l in levels if l["status"] not in RAN]
    out = [f"This is a unified four-level assessment of {a['target']} in "
           f"{ALL_MODES.get(a['mode'], a['mode'])} mode. "
           f"{len(ran)} of 4 levels produced results."]
    if not_tested:
        out.append("Not tested or without a usable result: " + "; ".join(
            f"Level {l['level']} ({l['status']})" for l in not_tested)
            + ". These levels are NOT reported as passed.")
    l1 = next((l for l in levels if l["level"] == 1), None)
    if l1 and l1["status"] == "Findings detected":
        out.append("Level 1: one or more reputation providers flagged this address. "
                   "Reputation intelligence is not a vulnerability finding.")
    elif l1 and l1["status"] == "Completed":
        out.append("Level 1: the providers that answered reported no detections. "
                   "This does not show the website is secure.")
    if a["findings"]:
        counts = _count([{"s": f["severity"]} for f in a["findings"]], "s")
        out.append(f"{len(a['findings'])} finding(s) were recorded: " + ", ".join(
            f"{counts[s]} {s.lower()}" for s in SEVERITIES if s in counts) + ".")
    out.append("This report does not certify that the target is secure.")
    return out


def assessment_recommendations(a: dict) -> list[str]:
    actions = []
    if any(r["status"] == "Findings detected" for r in a["reputation"]):
        actions.append("Review the reputation listing with each flagged provider. "
                       "If you own the site, check it for compromise and request a "
                       "review once it is clean.")
    order = {s: i for i, s in enumerate(SEVERITIES)}
    for f in sorted(a["findings"], key=lambda f: order.get(f["severity"], 9)):
        actions.append(f"{f['title']}: {f['recommendation']}")
    skipped = [l["level"] for l in a["levels"]
               if l["status"] == "Not authorized / skipped"]
    if skipped:
        actions.append(
            "Levels " + ", ".join(map(str, skipped)) + " were not tested because "
            "authorization was unavailable. Only the owner, or someone with their "
            "written permission, should authorize them (Local Lab, Authorized "
            "Network or Authorized Public Web mode).")
    actions.append("Repeat the assessment after changes and compare the results.")
    return list(dict.fromkeys(actions))


def build_assessment_report(a: dict, prepared_by: str = "",
                            compress: bool = True) -> bytes:
    """PDF for a unified assessment dictionary (AssessmentResult.to_dict())."""
    buffer = io.BytesIO()
    document = BaseDocTemplate(
        buffer, pagesize=A4, pageCompression=int(compress),
        title=f"{config.APP_NAME} unified assessment report",
        author=_clean(prepared_by) or config.APP_NAME)

    def draw_cover(canvas, _):
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, *A4, fill=1, stroke=0)
        canvas.setFillColor(ACCENT)
        canvas.rect(0, A4[1] - 12 * mm, A4[0], 12 * mm, fill=1, stroke=0)

    def draw_page(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(ACCENT)
        canvas.line(18 * mm, A4[1] - 14 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52606D"))
        canvas.drawString(18 * mm, A4[1] - 11 * mm, f"{config.APP_NAME} | Confidential")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document.addPageTemplates([
        PageTemplate("cover", [Frame(22 * mm, 20 * mm, A4[0] - 44 * mm,
                                     A4[1] - 40 * mm)], onPage=draw_cover),
        PageTemplate("normal", [Frame(18 * mm, 16 * mm, WIDTH, A4[1] - 34 * mm,
                                      id="main")], onPage=draw_page)])

    mode_label = ALL_MODES.get(a["mode"], a["mode"])
    white = ParagraphStyle("cover", parent=STYLES["body"], textColor=colors.white,
                           fontSize=12, leading=18)
    big = ParagraphStyle("big", parent=white, fontName="Helvetica-Bold",
                         fontSize=30, leading=36)

    def line(text: str, style=white) -> Paragraph:
        return Paragraph(escape(_clean(text)), style)

    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    story = [Spacer(1, 55 * mm), line(config.APP_NAME, big),
             line("Unified Four-Level Assessment Report", ParagraphStyle(
                 "sub", parent=white, fontSize=18, leading=26)),
             Spacer(1, 18 * mm), line(f"Target: {a['target']}"),
             line(f"Assessment mode: {mode_label}"),
             line(f"Assessment started: {a['started_at']}"),
             line(f"Report generated: {generated}")]
    if prepared_by.strip():
        story.append(line(f"Prepared by: {prepared_by.strip()[:100]}"))
    story += [Spacer(1, 25 * mm), line("Confidential: for authorized readers only."),
              NextPageTemplate("normal"), PageBreak()]

    story += _heading("1. Executive summary")
    story += [_p(t) for t in assessment_summary(a)]

    story += _heading("2. Target information and assessment mode")
    rows = [["Target", a["target"]], ["Address assessed", a["requested"]]]
    if a.get("address"):
        rows.append(["IP address", a["address"]])
    rows += [["Assessment mode", mode_label],
             ["Started (UTC)", a["started_at"]], ["Finished (UTC)", a["finished_at"]],
             ["Audit reference", a.get("audit_ref") or "not recorded"]]
    story += [_table(rows, [0.27, 0.73], header=False), Spacer(1, 6),
              _p(MODE_SCOPE.get(a["mode"], ""))]
    story += [_labelled("Note", w) for w in a.get("warnings", [])]

    story += _heading("3. Execution status of the four levels")
    story += [_level_table(a["levels"])]

    story += _heading("4. Skipped or untested assessments and reasons")
    untested = [l for l in a["levels"] if l["status"] not in RAN]
    if not untested:
        story.append(_p("Every level produced a result."))
    for l in untested:
        story += [CondPageBreak(25 * mm),
                  _p(f"Level {l['level']}: {l['name']}", "h2"),
                  _status_cell(l["status"]),
                  _labelled("Reason", l.get("reason") or l["summary"])]
    if untested:
        story.append(_p("A level that was not tested is not a level that passed. "
                        "Nothing can be concluded from it."))

    story += _heading("5. Reputation intelligence (Level 1)")
    story.append(_p("Reputation intelligence reports what third-party providers "
                    "already know about a public address. It is separate from the "
                    "vulnerability findings in section 6."))
    if not a["reputation"]:
        story.append(_p("No reputation lookup was performed."))
    else:
        story.append(Spacer(1, 4))
        table = [["Provider", "Status", "Result", "Evidence / confidence"]]
        for r in a["reputation"]:
            extra = r.get("confidence") or r.get("reason") or "-"
            table.append([r["provider"], r["status"], r["summary"], extra])
        story.append(_table(table, [0.2, 0.17, 0.38, 0.25]))
        story += [_labelled("Reference", r["reference_url"], "small")
                  for r in a["reputation"] if r.get("reference_url")]
        story.append(_p("Reputation data can be out of date, incomplete or wrong. "
                        "A clean result does not show that a website is secure.",
                        "small"))

    story += _heading("6. Findings, evidence and recommendations")
    if not a["findings"]:
        story.append(_p("No findings were recorded. This does not prove the target "
                        "is secure, and untested levels contribute no findings."))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    ordered = sorted(a["findings"], key=lambda f: order.get(f["severity"], 9))
    for number, f in enumerate(ordered, 1):
        color = LEVEL_COLORS.get(f["severity"], "#52606D")
        story += [CondPageBreak(40 * mm), _p(f"6.{number} {f['title']}", "h2"),
                  Paragraph(f'<font color="{color}"><b>Severity (SecureScan '
                            f'rating): {escape(_clean(f["severity"]).upper())}'
                            "</b></font>", STYLES["body"]),
                  _labelled("Description", f["description"]),
                  _labelled("Evidence", f["evidence"]),
                  _labelled("Recommendation", f["recommendation"]),
                  _labelled("Detection source", f["source"]),
                  _labelled("Confidence", f.get("confidence") or "Not rated")]
        if f.get("cve_id"):
            cvss = ("not available" if f.get("cvss_score") is None
                    else f"{f['cvss_score']:.1f} (as published for {f['cve_id']})")
            risk = ("not calculated" if f.get("internal_risk_score") is None
                    else f"{f['internal_risk_score']:.1f} of 100")
            story += [_labelled("CVE", f["cve_id"]), _labelled("CVSS", cvss),
                      _labelled("SecureScan triage score (not CVSS)", risk)]
        if f.get("location"):
            story.append(_labelled("Location", f["location"], "small"))

    if a.get("endpoints") or a.get("ports") or a.get("tls"):
        story += _heading("7. Supporting technical data")
        if a.get("endpoints"):
            story.append(_table([["Address", "Reachable", "Status", "Redirects / note"]]
                                + [[e["url"], "Yes" if e["reachable"] else "No",
                                    e["status"] or "-",
                                    " > ".join(e["redirects"] + ([e["error"]]
                                               if e["error"] else [])) or "-"]
                                   for e in a["endpoints"]], [0.38, 0.12, 0.1, 0.4]))
        tls = a.get("tls") or {}
        if tls.get("available"):
            story += [Spacer(1, 6), _table(
                [["Certificate trusted", "Yes" if tls["trusted"] else "No"],
                 ["Protocol", tls["protocol"]], ["Subject", tls["subject"]],
                 ["Issuer", tls["issuer"]], ["Valid until", tls["not_after"]]],
                [0.27, 0.73], header=False)]
        if a.get("ports"):
            story += [Spacer(1, 6), _table(
                [["Port", "Service", "Source", "Product / version (unverified)"]]
                + [[p["port"], p["service"], p["source"],
                    f"{p['product']} {p['version']}".strip() or "-"]
                   for p in a["ports"]], [0.1, 0.2, 0.2, 0.5])]

    story += _heading("8. Recommendations")
    story += [_p(f"{n}. {t}") for n, t in enumerate(assessment_recommendations(a), 1)]

    story += _heading("9. Assessment limitations")
    story += [_p(t) for t in a["limitations"]]
    story.append(_p(f"Assessment date and time (UTC): {a['started_at']}", "small"))

    document.build(story)
    return buffer.getvalue()


def assessment_filename(assessment_id: int, started_at: str) -> str:
    """File name made only from safe values."""
    stamp = "".join(c for c in started_at[:10] if c.isdigit() or c == "-")
    return f"SecureScan_assessment_{int(assessment_id)}_{stamp}.pdf"
