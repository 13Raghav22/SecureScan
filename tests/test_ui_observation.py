"""Dashboard tests for Public Observation, the fallback offer and unified results."""
import pytest

pytest.importorskip("streamlit.testing.v1")

from modules import network_scanner, reputation, web_scanner  # noqa: E402
from modules.audit import AuditLog  # noqa: E402
from modules.database import Database  # noqa: E402
from tests.test_ui import labelled, run_page, web_page  # noqa: E402
from tests.test_ui import website as website_server  # noqa: E402,F401
from tests.tests_support import FakeReply, RecordingSession, vt_body  # noqa: E402

KEYS = ("VIRUSTOTAL_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY", "GOOGLE_WEB_RISK_API_KEY")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in KEYS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("config.BASE_DIR", __import__("pathlib").Path("/nonexistent"))


@pytest.fixture
def website(website_server):
    return website_server


@pytest.fixture
def no_scanning(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("active scanning was started")
    for owner, name in ((web_scanner, "run_web_scan"), (web_scanner, "fetch"),
                        (network_scanner, "run_network_scan"),
                        (network_scanner, "_run_nmap")):
        monkeypatch.setattr(owner, name, boom)


def observation_page(url=""):
    page = run_page("views/web.py")
    page.radio[0].set_value("public_observation").run()
    if url:
        page.text_input(key="observe_url").set_value(url)
    return page


def run_observation(page):
    return labelled(page.button, "Run Public Observation").click().run()


def test_mode_is_offered_next_to_the_existing_modes():
    page = run_page("views/web.py")
    assert page.radio[0].options == ["Local Lab", "Authorized Network",
                                     "Authorized Public Web", "Public Observation"]
    assert page.radio[0].value == "local_lab"  # the default is unchanged
    network = run_page("views/network.py")
    assert "Public Observation" not in network.radio[0].options


def test_scope_explanation_and_no_ownership_claim_are_shown():
    page = observation_page()
    text = " ".join(i.value for i in page.info)
    assert "nothing" in text.lower() and "Level 2, 3 or 4" in text
    assert not any(c.label.startswith("I own this target") for c in page.checkbox)
    assert not any("Confirm and start" in b.label for b in page.button)


def test_observation_shows_four_levels_without_scanning(no_scanning):
    page = run_observation(observation_page("https://example.com/path?token=1"))
    assert not page.exception and not page.error
    table = page.dataframe[0].value
    assert list(table["Level"]) == ["Level 1", "Level 2", "Level 3", "Level 4"]
    assert list(table["Status"])[1:] == ["⏭️ Not authorized / skipped"] * 3
    assert "Unavailable" in table["Status"][0]
    assert [d.label for d in page.get("download_button")] == [
        "Download unified PDF report", "Download JSON (unified result)"]
    assert Database().list_scans() == [] and len(Database().list_assessments()) == 1
    assert any(e["event"] == "saved" for e in AuditLog().entries())


def test_observation_rejects_private_and_invalid_addresses(no_scanning):
    for url in ("http://127.0.0.1:8000", "http://192.168.1.5", "localhost", ""):
        page = run_observation(observation_page(url))
        assert not page.exception and page.error
    assert Database().list_assessments() == []


def test_observation_needs_consent_before_sending(monkeypatch, no_scanning):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k" * 20)
    session = RecordingSession(default=FakeReply(200, vt_body()))
    monkeypatch.setattr(reputation.requests, "Session", lambda: session)
    page = observation_page("https://example.com")
    assert "VirusTotal" in " ".join(w.value for w in page.warning)
    page = run_observation(page)
    assert page.error and session.calls == []
    page.checkbox(key="observe_consent").check()
    page = run_observation(page)
    assert not page.error and session.calls
    assert page.dataframe[0].value["Status"][0].endswith("Completed")


def test_unlisted_public_site_in_authorized_mode_offers_the_fallback(no_scanning):
    page = run_page("views/web.py")
    page.radio[0].set_value("public_web").run()
    page.text_input[0].input("https://example.com")
    page = labelled(page.button, "Review and authorize").click().run()
    assert page.error and "pending_web" not in page.session_state
    assert any("Public Observation" in i.value for i in page.info)
    assert Database().list_scans() == []  # nothing was scanned or granted
    next(b for b in page.button if b.label == "Switch to Public Observation"
         ).click().run()
    assert page.radio[0].value == "public_observation"
    assert page.text_input(key="observe_url").value == "https://example.com"


def test_private_target_gets_no_observation_offer():
    page = run_page("views/web.py")
    page.text_input[0].input("http://8.8.8.8")  # refused in Local Lab, but public IP
    page = labelled(page.button, "Review and authorize").click().run()
    assert page.error
    page = run_page("views/web.py")
    page.text_input[0].input("http://10.1.2.3")
    page = labelled(page.button, "Review and authorize").click().run()
    assert not any(b.label == "Switch to Public Observation" for b in page.button)


def test_authorized_scan_gets_a_unified_assessment(website):
    page = web_page(f"http://127.0.0.1:{website}")
    assert not page.exception and not page.error
    saved = Database().list_assessments()
    assert len(saved) == 1 and saved[0]["mode"] == "local_lab"
    levels = Database().get_assessment(saved[0]["id"])["data"]["levels"]
    assert [l["status"] for l in levels][0] == "Not applicable"  # lab: never sent out
    assert levels[1]["status"] in ("Completed", "Findings detected")
    assert levels[3]["status"] == "Not applicable"
    labels = [d.label for d in page.get("download_button")]
    assert "Download unified PDF report" in labels
    assert "Download CSV (all findings)" in labels  # existing exports are kept


def test_reports_page_lists_saved_assessments_and_still_works(website):
    web_page(f"http://127.0.0.1:{website}")
    page = run_page("views/reports.py")
    assert not page.exception and not page.error
    assert any("Unified four-level" in e.label for e in page.expander)
    assert any(d.label == "Download unified PDF" for d in page.get("download_button"))
    next(b for b in page.button if b.label == "Generate PDF report").click().run()
    assert page.session_state["report"][2].startswith(b"%PDF")


def test_settings_and_authorization_pages_show_the_new_mode():
    settings = run_page("views/settings.py")
    assert not settings.exception
    assert any(d.value["Status"].eq("Not configured").all() for d in settings.dataframe
               if "Provider" in d.value)
    auth = run_page("views/authorization.py")
    assert not auth.exception
    assert any("Public Observation" in m.value for m in auth.markdown)
