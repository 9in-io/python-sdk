from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import nine
from nine import _framework
from support import FakeTenant


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Each test starts with empty process-wide caches and no NINE_* settings."""
    for key in list(os.environ):
        if key.startswith("NINE_") and not key.startswith("NINE_E2E"):
            monkeypatch.delenv(key, raising=False)
    nine.clear_caches()
    _framework.reset_default_verifier()
    yield
    nine.clear_caches()
    _framework.reset_default_verifier()


@pytest.fixture
def tenant() -> FakeTenant:
    return FakeTenant()
