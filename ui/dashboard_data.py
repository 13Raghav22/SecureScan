"""Data shown on the dashboard."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class DashboardData:
    """Numbers and rows for the dashboard.

    `priority` counts SecureScan ratings. `severity` is reserved for CVSS.
    """

    total_scans: int = 0
    open_ports: int = 0
    findings: int = 0
    priority: dict[str, int] = field(default_factory=dict)
    severity: dict[str, int] = field(default_factory=dict)
    recent: list[dict] = field(default_factory=list)
    is_sample: bool = False


def from_stats(stats: dict) -> DashboardData:
    """Build dashboard data from Database.stats()."""
    recent = [{"Started (UTC)": s["started_at"][:19].replace("T", " "),
               "Target": s["target"], "Type": s["scan_type"],
               "Open ports": s["open_ports"], "Findings": s["findings"]}
              for s in stats["recent"]]
    return DashboardData(
        total_scans=stats["total_scans"], open_ports=stats["open_ports"],
        findings=stats["findings"], priority=stats["priority"],
        severity=stats["severity"], recent=recent)


def sample_data() -> DashboardData:
    """INVENTED data, used only when the user switches on the design preview."""
    priority = {"high": 4, "medium": 6, "low": 4, "info": 5}
    severity = {"Critical": 1, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}
    recent = [
        {"Time": "SAMPLE", "Target": "sample-host-a", "Type": "Network", "Findings": 7},
        {"Time": "SAMPLE", "Target": "sample-host-b", "Type": "Web", "Findings": 12},
    ]
    return DashboardData(total_scans=2, open_ports=9,
                         findings=sum(priority.values()), priority=priority,
                         severity=severity, recent=recent, is_sample=True)


def status_message(data: DashboardData) -> tuple[str, str]:
    """(level, message) for the security overview. Never claims a target is secure."""
    if data.total_scans == 0:
        return "info", "No saved scans yet, so there is no security status to report."
    if (data.priority.get("high", 0) or data.severity.get("Critical", 0)
            or data.severity.get("High", 0)):
        return "error", "Saved scans contain high-priority items that need review."
    if data.findings or sum(data.severity.values()):
        return "warning", "Findings were recorded. Review them and plan fixes."
    return "info", "No findings were recorded. This does not prove a target is secure."
