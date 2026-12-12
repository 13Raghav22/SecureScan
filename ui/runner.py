"""Run a scan from a page and turn failures into readable messages."""
from __future__ import annotations

from typing import Callable

import streamlit as st

from modules.authorization import record_saved
from modules.database import Database, DatabaseError
from modules.logger import get_logger
from modules.network_scanner import ScanError
from ui.components import escape_markdown


def run_safely(state_key: str, scan: Callable[[], object]) -> None:
    """Store the new result in the session. A failed scan clears the old result."""
    st.session_state.pop(state_key, None)
    try:
        result = scan()
        st.session_state[state_key] = result
    except (ValueError, ScanError) as exc:  # TargetError is a ValueError
        st.error(escape_markdown(str(exc)))
    except Exception:  # keep the page usable; details go to the log
        get_logger("ui").exception("Unexpected scan error")
        st.error("The scan failed unexpectedly. See logs/securescan.log.")
    else:
        try:
            scan_id = Database().save_scan(result)
        except DatabaseError as exc:  # keep the result even if saving fails
            st.warning(escape_markdown(
                f"The scan finished but was NOT saved. Download it now. {exc}"))
        else:
            record_saved(result, state_key.split("_")[0], scan_id)
            st.success(f"Saved to Scan History as scan #{scan_id}.")
