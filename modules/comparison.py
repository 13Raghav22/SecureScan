"""Compare two saved scans of the same type.

This only compares data already saved by Database.get_scan(). It does not
scan anything itself and sends no network traffic.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class ComparisonError(ValueError):
    """The two scans cannot be compared."""


@dataclass(frozen=True)
class PortChange:
    """A port that was open in both scans, with a different service or version."""

    port: int
    before: dict
    after: dict


@dataclass(frozen=True)
class ScanDiff:
    """What changed between an older and a newer scan of the same target type.

    "older" and "newer" are decided by `started_at`, whichever order the two
    scans were given in. `same_target` is False when the host or IP differs,
    which does not stop the comparison but is worth showing: a difference
    between two different hosts is not a change over time.
    """

    scan_type: str
    older_id: int
    newer_id: int
    older_target: str
    newer_target: str
    older_started_at: str
    newer_started_at: str
    same_target: bool
    # Network scans
    added_ports: tuple[dict, ...] = ()
    removed_ports: tuple[dict, ...] = ()
    changed_ports: tuple[PortChange, ...] = ()
    unchanged_ports: tuple[dict, ...] = ()
    # Web scans. A finding's identity is its title and URL: the evidence text
    # (e.g. "12 days remaining") can still differ between two "unchanged" findings.
    new_findings: tuple[dict, ...] = ()
    resolved_findings: tuple[dict, ...] = ()
    unchanged_findings: tuple[dict, ...] = ()

    @property
    def has_changes(self) -> bool:
        return bool(self.added_ports or self.removed_ports or self.changed_ports
                    or self.new_findings or self.resolved_findings)


_PORT_FIELDS = ("service", "source", "product", "version", "banner")


def _finding_key(finding: dict) -> tuple[str, str]:
    return (finding["title"], finding["url"])


def compare_scans(scan_a: dict, scan_b: dict) -> ScanDiff:
    """Compare two scans loaded with Database.get_scan().

    Raises ComparisonError if they are not the same scan_type (network vs web).
    The scan with the earlier started_at becomes "older" regardless of the
    order they are passed in.
    """
    if scan_a["scan_type"] != scan_b["scan_type"]:
        raise ComparisonError(
            "Compare two scans of the same type: both network scans or both "
            "web scans.")
    if scan_a["id"] == scan_b["id"]:
        raise ComparisonError("Choose two different saved scans to compare.")
    older, newer = sorted((scan_a, scan_b), key=lambda s: s["started_at"])
    same_target = (older["target"], older["address"]) == (newer["target"],
                                                           newer["address"])
    common = dict(scan_type=older["scan_type"], older_id=older["id"],
                 newer_id=newer["id"], older_target=older["target"],
                 newer_target=newer["target"],
                 older_started_at=older["started_at"],
                 newer_started_at=newer["started_at"], same_target=same_target)

    if older["scan_type"] == "network":
        before = {p["port"]: p for p in older["ports"]}
        after = {p["port"]: p for p in newer["ports"]}
        added = sorted(after.keys() - before.keys())
        removed = sorted(before.keys() - after.keys())
        common_ports = sorted(before.keys() & after.keys())
        changed = [PortChange(p, before[p], after[p]) for p in common_ports
                  if any(before[p][f] != after[p][f] for f in _PORT_FIELDS)]
        unchanged = [before[p] for p in common_ports
                    if p not in {c.port for c in changed}]
        return ScanDiff(**common,
                        added_ports=tuple(after[p] for p in added),
                        removed_ports=tuple(before[p] for p in removed),
                        changed_ports=tuple(changed),
                        unchanged_ports=tuple(unchanged))

    before_findings = {_finding_key(f): f for f in older["findings"]}
    after_findings = {_finding_key(f): f for f in newer["findings"]}
    new_keys = after_findings.keys() - before_findings.keys()
    resolved_keys = before_findings.keys() - after_findings.keys()
    unchanged_keys = before_findings.keys() & after_findings.keys()
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}

    def ordered(keys, source):
        return tuple(sorted((source[k] for k in keys),
                            key=lambda f: order.get(f["priority"], 9)))

    return ScanDiff(**common,
                    new_findings=ordered(new_keys, after_findings),
                    resolved_findings=ordered(resolved_keys, before_findings),
                    unchanged_findings=ordered(unchanged_keys, after_findings))
