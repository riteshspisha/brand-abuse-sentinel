"""Fixtures for the served dashboard. These tests need the `dashboard` dependency group;
without it they are skipped with that reason (plain `uv sync`, CI). Candidate validation
runs them with the group installed."""

from __future__ import annotations

import os
import warnings

import pytest

pytest.importorskip("fastapi", reason="dashboard dependency group not installed")
pytest.importorskip("httpx", reason="dashboard dependency group not installed")

PORT = 18765
ORIGIN = f"http://127.0.0.1:{PORT}"


@pytest.fixture
def served(published, tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from fastapi.testclient import TestClient

    from brandsentinel.dashboard.app import build_app
    from brandsentinel.dashboard.config import DashboardConfig
    from brandsentinel.dashboard.holder import SnapshotHolder
    from brandsentinel.dashboard.security import LoginTokens, Sessions

    store, ids, unscored, root, snapshot_dir = published
    config = DashboardConfig(
        snapshot_root=str(root), publisher_uid=os.geteuid(), port=PORT,
        runtime_dir=str(tmp_path / "run"), development=True,
    )  # fmt: skip
    holder = SnapshotHolder(config)
    assert holder.refresh()
    tokens = LoginTokens(config.runtime_dir)
    sessions = Sessions(config.session_seconds)
    app = build_app(config, holder, tokens, sessions)
    client = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    yield {
        "client": client, "config": config, "holder": holder, "tokens": tokens,
        "sessions": sessions, "ids": ids, "unscored": unscored, "store": store,
        "root": root, "snapshot_dir": snapshot_dir, "app": app,
    }  # fmt: skip
    holder.stop()


def login(served) -> None:
    token = served["tokens"].path.read_text().strip()
    r = served["client"].post(
        "/login", data={"token": token},
        headers={"origin": ORIGIN, "sec-fetch-site": "same-origin"},
    )  # fmt: skip
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/today"
