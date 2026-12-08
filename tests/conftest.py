"""Pytest fixtures to isolate tests from live external LLM APIs by default."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _disable_live_llm_by_default(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker("live_llm") is None:
        monkeypatch.setenv("ARCHSIM_LLM_DISABLED", "1")
