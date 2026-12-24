from __future__ import annotations

from pathlib import Path

import pytest

from app.config import settings
from app.db.seed import seed_db


@pytest.fixture()
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "test_finguard.db"
    seed_db(db_file, reset=True)
    monkeypatch.setattr(settings, "database_path", str(db_file))
    return db_file
