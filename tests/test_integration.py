"""End to end on localhost: scan, save, look up (SIMULATED NVD), review, report."""
import socket

import config
from modules.database import Database
from modules.network_scanner import run_network_scan
from modules.report_generator import build_report
from modules.vulnerability_engine import lookup_vulnerabilities


class SimulatedNvd:
    def by_keyword(self, words):
        return {"totalResults": 1, "vulnerabilities": [{"cve": {
            "id": "CVE-2099-0001", "metrics": {},
            "descriptions": [{"lang": "en", "value": "SIMULATED"}]}}]}


def test_full_workflow():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]
        result = run_network_scan(
            "127.0.0.1", authorized=True, profile="custom", custom_ports=str(port),
            settings=config.Settings(connect_timeout=0.3))
    db = Database()
    scan_id = db.save_scan(result)
    found = lookup_vulnerabilities("keyword", "example 1.0", SimulatedNvd())
    db.save_matches(scan_id, port, found.matches)
    match_id = db.list_matches(scan_id)[0]["id"]
    db.set_verification(match_id, "Not affected", "SIMULATED advisory evidence")
    assert build_report(db.get_scan(scan_id),
                        db.list_matches(scan_id)).startswith(b"%PDF")
    assert db.delete_scan(scan_id) and db.stats()["total_scans"] == 0
