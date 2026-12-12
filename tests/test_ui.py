"""Dashboard tests. The page tests need Streamlit and are skipped without it."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from modules.audit import AuditLog
from modules.database import Database
from ui.dashboard_data import DashboardData, sample_data, status_message

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ["dashboard", "network", "web", "intelligence", "reports", "history",
         "settings", "authorization"]


def test_empty_dashboard_does_not_claim_security():
    assert "no security status" in status_message(DashboardData())[1]
    assert "does not prove" in status_message(DashboardData(total_scans=1))[1]


def test_sample_data_is_labelled():
    data = sample_data()
    assert data.is_sample and all(r["Time"] == "SAMPLE" for r in data.recent)
    assert data.findings == sum(data.priority.values())


def test_every_view_file_exists():
    for name in VIEWS:
        assert (ROOT / "views" / f"{name}.py").is_file()


def run_page(relative):
    testing = pytest.importorskip("streamlit.testing.v1")
    return testing.AppTest.from_file(str(ROOT / relative), default_timeout=30).run()


@pytest.mark.parametrize("relative", ["app.py"] + [f"views/{v}.py" for v in VIEWS])
def test_page_runs_without_errors(relative):
    assert not run_page(relative).exception


def test_sample_toggle_shows_warning():
    page = run_page("views/dashboard.py")
    assert not page.error
    page.toggle[0].set_value(True).run()
    assert not page.exception and "SAMPLE DATA" in page.error[0].value


@pytest.fixture
def website():
    """A temporary website on localhost."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def labelled(elements, label):
    return next(e for e in elements if e.label.startswith(label))


def confirm(page, acknowledged):
    """Answer the confirmation dialog, if the request got that far."""
    if any(c.label.startswith("I own this target") for c in page.checkbox):
        labelled(page.checkbox, "I own this target").set_value(acknowledged)
        labelled(page.button, "Confirm and start").click().run()
    return page


def submit_network(target, port):
    page = run_page("views/network.py")
    page.text_input[0].input(target)
    page.selectbox[0].select("custom")
    page.text_input[1].input(str(port))
    return labelled(page.button, "Review and authorize").click().run()


def network_page(target, port, authorized=True):
    return confirm(submit_network(target, port), authorized)


def submit_web(url):
    page = run_page("views/web.py")
    page.text_input[0].input(url)
    return labelled(page.button, "Review and authorize").click().run()


def web_page(url, authorized=True):
    return confirm(submit_web(url), authorized)


def test_network_scan_shows_open_port(website):
    page = network_page("127.0.0.1", website)
    assert not page.exception and not page.error
    assert website in list(page.dataframe[0].value["Port"])


def test_web_scan_shows_findings(website):
    page = web_page(f"http://127.0.0.1:{website}")
    assert not page.exception and not page.error
    assert any("Content" in item.label for item in page.expander)


@pytest.mark.parametrize("target,authorized", [("8.8.8.8", True), ("127.0.0.1", False)])
def test_network_scan_refused(target, authorized):
    page = network_page(target, 8000, authorized)
    assert not page.exception and page.error
    assert "network_result" not in page.session_state


@pytest.mark.parametrize("url,authorized", [("http://8.8.8.8", True),
                                            ("http://127.0.0.1", False)])
def test_web_scan_refused(url, authorized):
    page = web_page(url, authorized)
    assert not page.exception and page.error and not page.expander


def test_failed_scan_clears_old_result(website):
    page = network_page("127.0.0.1", website)
    page.text_input[0].input("8.8.8.8")
    labelled(page.button, "Review and authorize").click().run()
    assert page.error and not page.dataframe


def test_timeout_setting_is_applied():
    page = run_page("views/settings.py")
    page.number_input[0].set_value(2.5)
    page.button[0].click().run()
    assert not page.exception
    assert page.session_state["timeout_overrides"]["connect_timeout"] == 2.5


def test_scan_is_saved_and_shown(website):
    network_page("127.0.0.1", website)
    assert len(Database().list_scans()) == 1
    dashboard = run_page("views/dashboard.py")
    assert not dashboard.exception and len(dashboard.dataframe) == 1
    history = run_page("views/history.py")
    assert not history.exception and len(history.dataframe) == 2


def test_submitting_the_form_does_not_scan(website):
    page = submit_network("127.0.0.1", website)
    assert not page.exception and Database().list_scans() == []
    assert any(b.label == "Confirm and start scan" for b in page.button)


def test_cancel_discards_the_request(website):
    page = submit_web(f"http://127.0.0.1:{website}")
    labelled(page.button, "Cancel").click().run()
    assert not page.exception and Database().list_scans() == []
    assert "pending_web" not in page.session_state
    assert AuditLog().entries()[0]["event"] == "cancelled"


def test_refused_scan_is_not_saved():
    network_page("8.8.8.8", 80)
    assert Database().list_scans() == []


def test_delete_needs_confirmation(website):
    web_page(f"http://127.0.0.1:{website}")
    history = run_page("views/history.py")
    delete = next(b for b in history.button if b.label == "Delete this scan")
    assert delete.disabled
    next(c for c in history.checkbox if "permanently delete" in c.label).check().run()
    next(b for b in history.button if b.label == "Delete this scan").click().run()
    assert not history.exception and Database().list_scans() == []


def test_cve_search_with_simulated_nvd(monkeypatch):
    from modules import cve_lookup

    record = {"id": "CVE-2099-0001", "metrics": {},
              "descriptions": [{"lang": "en", "value": "SIMULATED"}]}
    monkeypatch.setattr(cve_lookup.NvdClient, "get", lambda self, params: {
        "totalResults": 1, "vulnerabilities": [{"cve": record}]})
    page = run_page("views/intelligence.py")
    page.radio[0].set_value("CVE ID").run()
    page.text_input[0].input("CVE-2099-0001").run()
    next(b for b in page.button if b.label == "Search NVD").click().run()
    assert not page.exception and not page.error
    assert list(page.dataframe[0].value["CVE ID"]) == ["CVE-2099-0001"]
    assert list(page.dataframe[0].value["CVSS"]) == ["Not available"]


def test_report_page_generates_pdf(website):
    web_page(f"http://127.0.0.1:{website}")
    page = run_page("views/reports.py")
    next(b for b in page.button if b.label == "Generate PDF report").click().run()
    assert not page.exception and not page.error
    assert page.session_state["report"][2].startswith(b"%PDF")
