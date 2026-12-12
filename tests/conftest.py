"""Make the project root importable from the tests."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402


@pytest.fixture(autouse=True)
def temporary_database(tmp_path, monkeypatch):
    """Tests must never touch the real scan history."""
    monkeypatch.setattr(config, "DATABASE_PATH", tmp_path / "test.db")
