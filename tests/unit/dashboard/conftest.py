"""Dashboard tests: a seeded scratch store and a published development snapshot of it.

Scoped to tests/unit/dashboard only (no autouse fixture outside this directory)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from tests.detection_support import REPO, lab_registry, lab_site, scorer, seed_case
from tests.unit.dashboard.snapshot_support import make_snapshot

import brandsentinel


@pytest.fixture(autouse=True, scope="session")
def _imports_this_checkout():
    """Tests may run with another checkout's interpreter; the code under test must be
    this checkout's (PYTHONPATH first). Stop at once otherwise."""
    checkout = Path(__file__).resolve().parents[3]
    here = Path(brandsentinel.__file__).resolve()
    assert here.is_relative_to(checkout / "src"), f"brandsentinel from {here}, not {checkout}"
    assert REPO.resolve() == checkout, f"tests helpers from {REPO}, not {checkout}"


@pytest.fixture
def seeded(store, monkeypatch):
    """Four engine-scored lab cases, one unscored submission and two analyst labels."""
    from brandsentinel.discovery.submit import submit
    from brandsentinel.matching.matcher import Matcher
    from brandsentinel.triage import record_label

    monkeypatch.chdir(REPO)
    ids = []
    for site in ("donation-fraud", "disguised-credential", "typosquat-parked", "unrelated-tourism"):
        expected, html = lab_site(site)
        case_id = seed_case(store, html, expected["url"], registry=lab_registry())
        scorer(store).score(case_id)
        ids.append(case_id)
    record_label(
        store.conn, ids[0], "overall", "abusive", labelled_by="analyst-a", now=1_760_000_100.0
    )
    record_label(
        store.conn, ids[0], "brand_related", "yes", labelled_by="analyst-a", now=1_760_000_200.0
    )
    unscored = submit(store, Matcher(lab_registry()), "http://new-luminafoundation.test/").case_id
    return store, ids, unscored


@pytest.fixture
def snap_root(tmp_path) -> Path:
    root = tmp_path / "snapshots"
    yield root
    # Restore write bits so pytest can clean up.
    for dirpath, dirnames, _files in os.walk(root):
        os.chmod(dirpath, 0o700)
        for d in dirnames:
            os.chmod(os.path.join(dirpath, d), 0o700)


@pytest.fixture
def published(seeded, snap_root):
    store, ids, unscored = seeded
    snapshot_dir = make_snapshot(store.conn, snap_root)
    return store, ids, unscored, snap_root, snapshot_dir
