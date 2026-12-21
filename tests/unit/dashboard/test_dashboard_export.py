"""PV5-1 exporter: closed-store source safety, reduced content, publication lifecycle."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

import pytest
from tests.detection_support import lab_registry, lab_site, scorer, seed_case
from tests.unit.dashboard.snapshot_support import provenance

from brandsentinel.dashboard import export as X
from brandsentinel.dashboard import schema_dashboard_v3 as D
from brandsentinel.dashboard.snapshot import open_snapshot


def _tree(path: Path) -> dict:
    out = {}
    for p in sorted(path.rglob("*")):
        st = p.lstat()
        out[str(p.relative_to(path))] = (
            st.st_mode, st.st_size, st.st_mtime_ns, st.st_ino,
            p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest(),
        )  # fmt: skip
    return out


@pytest.fixture
def closed_store(tmp_path, monkeypatch):
    """A development store written by the engine, then closed (no -wal/-shm)."""
    from tests.detection_support import REPO

    from brandsentinel.config import Config, SandboxSettings
    from brandsentinel.store import open_store
    from brandsentinel.store.records import add_fact
    from brandsentinel.triage import record_label

    monkeypatch.chdir(REPO)
    data = tmp_path / "data"
    store = open_store(Config(data_dir=data, sandbox=SandboxSettings(enabled=False)))
    ids = []
    for site in ("donation-fraud", "typosquat-parked"):
        expected, html = lab_site(site)
        ids.append(seed_case(store, html, expected["url"], registry=lab_registry()))
        scorer(store).score(ids[-1])
    # A second, different score row for case 0 (history), via a policy-visible change.
    store.conn.execute(
        "INSERT INTO scores (case_id, analysis_round, policy_version, bundle_schema, bundle_sha256,"
        " bundle_json, result_json, priority, category, score, created_at) SELECT case_id,"
        " analysis_round, policy_version, bundle_schema, bundle_sha256, bundle_json, result_json,"
        " priority, category, score, created_at + 10 FROM scores WHERE case_id = ?",
        (ids[0],),
    )
    store.conn.execute("UPDATE cases SET score_id = (SELECT MAX(id) FROM scores WHERE case_id = ?)"
                       " WHERE id = ?", (ids[0], ids[0]))  # fmt: skip
    add_fact(store.conn, ids[1], source="analyst", name="render_request",
             value={"analysis_round": 3, "requested_by": "someone", "note": "x"},
             collector_version="t")  # fmt: skip
    add_fact(store.conn, ids[1], source="analyst", name="render_request",
             value={"analysis_round": "2"}, collector_version="t")  # fmt: skip
    record_label(store.conn, ids[0], "overall", "abusive", labelled_by="analyst-a")
    store.close()
    assert not any(p.name.endswith(("-wal", "-shm")) for p in data.iterdir())
    return data, ids


def _publish(source, root, **kw):
    return X.publish(root, source, mode="development", prov=provenance(), **kw)


# --- the closed source -------------------------------------------------------------------


def test_exporting_a_closed_store_changes_nothing_in_it(closed_store, tmp_path):
    data, _ = closed_store
    before = _tree(data)
    src = X.open_closed_store(str(data))
    final = _publish(src, tmp_path / "snaps")
    src.close()
    assert _tree(data) == before  # bytes, inodes, mtimes, listing: no new files
    with open_snapshot(str(tmp_path / "snaps"), allow_same_owner=True) as snap:
        assert snap.manifest.counts["cases"] == 2 and snap.unreadable == {}
    assert final.name in (tmp_path / "snaps" / "CURRENT").read_text()


def test_an_open_live_store_is_refused_not_opened(store, config, tmp_path):
    # The `store` fixture holds the store open in WAL mode: -wal and -shm exist.
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(config.data_dir))
    assert e.value.code == "export_source_busy"


def test_root_relative_paths_and_production_stores_are_refused(closed_store, monkeypatch):
    data, _ = closed_store
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store("relative/data")
    assert e.value.code == "export_bad_path"
    monkeypatch.setattr(X.os, "geteuid", lambda: 0)
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(data))
    assert e.value.code == "export_refused_root"


def test_a_marked_store_is_classified_production_and_refused(closed_store):
    from brandsentinel.store.identity import MARKER_NAME

    data, _ = closed_store
    (data / MARKER_NAME).write_text(json.dumps({"brandsentinel_store": 1, "class": "production"}))
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(data))
    assert e.value.code in ("export_production_store", "export_store_integrity")


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_a_linked_database_file_is_refused(closed_store, tmp_path, kind):
    data, _ = closed_store
    db = data / X.DB_NAME
    if kind == "symlink":
        real = tmp_path / "elsewhere.db"
        db.rename(real)
        db.symlink_to(real)
    else:
        os.link(db, tmp_path / "second-name.db")
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(data))
    assert e.value.code == "export_store_integrity"


def test_a_source_over_the_size_limit_is_refused_before_reading(closed_store):
    data, _ = closed_store
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(data), max_source_bytes=1024)
    assert e.value.code == "export_source_too_large"


def test_a_store_that_changes_while_it_is_read_is_refused(closed_store, monkeypatch):
    data, _ = closed_store
    real = os.pread
    done = []

    def pread(fd, n, off):
        chunk = real(fd, n, off)
        if not done:
            done.append(1)
            with open(data / X.DB_NAME, "ab") as f:
                f.write(b"\0" * 4096)
        return chunk

    monkeypatch.setattr(X.os, "pread", pread)
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(data))
    assert e.value.code == "export_source_changed"


def test_a_journal_appearing_during_the_read_is_refused(closed_store, monkeypatch):
    data, _ = closed_store
    real = os.pread

    def pread(fd, n, off):
        (data / f"{X.DB_NAME}-journal").touch()
        return real(fd, n, off)

    monkeypatch.setattr(X.os, "pread", pread)
    with pytest.raises(X.ExportError) as e:
        X.open_closed_store(str(data))
    assert e.value.code == "export_source_changed"


def test_another_engine_schema_is_refused(tmp_path):
    src = sqlite3.connect(":memory:", isolation_level=None)
    src.execute("CREATE TABLE schema_migrations (version INTEGER, applied_at REAL)")
    src.execute("INSERT INTO schema_migrations VALUES (6, 0)")
    with pytest.raises(X.ExportError) as e:
        _publish(src, tmp_path / "snaps")
    assert e.value.code == "export_source_schema"
    assert not (tmp_path / "snaps" / "CURRENT").exists()


# --- reduced content ---------------------------------------------------------------------


def _snapshot_db(root: Path) -> sqlite3.Connection:
    sid = (root / "CURRENT").read_text().strip()
    return sqlite3.connect(f"file:{root / sid / 'store.sqlite'}?mode=ro", uri=True)


def test_only_the_reduced_tables_and_columns_are_exported(closed_store, tmp_path):
    data, ids = closed_store
    src = X.open_closed_store(str(data))
    _publish(src, tmp_path / "snaps")
    src.close()
    db = _snapshot_db(tmp_path / "snaps")
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert tables == {*D.TABLES, *D.DERIVED, "dashboard_schema"}
    for excluded in (
        "jobs",
        "judgments",
        "features",
        "artifacts",
        "discovery_events",
        "health_samples",
        "enrichment_cache",
        "reference_corpus",
        "schema_migrations",
    ):
        assert excluded not in tables
    rows = db.execute(
        "SELECT s.id, c.score_id, s.bundle_json IS NOT NULL FROM scores s"
        " JOIN cases c ON c.id = s.case_id WHERE s.case_id = ?",
        (ids[0],),
    ).fetchall()
    assert len(rows) == 2
    assert [carries for sid, current, carries in rows] == [
        sid == current for sid, current, _ in rows
    ]
    facts = db.execute("SELECT name, value_json FROM facts").fetchall()
    assert {n for n, _ in facts} <= set(D.FACT_NAMES)
    values = sorted((json.loads(v)["analysis_round"] for _, v in facts if v != "{}"), key=str)
    assert values == ["2", 3]  # JSON types kept: 3 stays int, "2" stays str
    assert all(set(json.loads(v)) <= {"analysis_round"} for _, v in facts)
    db.close()


def test_engine_readers_give_the_same_case_data_on_the_snapshot_as_on_the_source(
    closed_store, tmp_path
):
    import dataclasses

    from brandsentinel.triage import list_cases, load_case

    data, ids = closed_store
    src = X.open_closed_store(str(data))
    _publish(src, tmp_path / "snaps")
    with open_snapshot(str(tmp_path / "snaps"), allow_same_owner=True) as snap:
        assert list_cases(snap.conn) == list_cases(src)
        for case_id in ids:
            a, b = load_case(snap.conn, case_id), load_case(src, case_id)
            assert dataclasses.asdict(a) == dataclasses.asdict(b)
    src.close()


# --- publication lifecycle ---------------------------------------------------------------


@pytest.mark.parametrize("step", ["manifest", "after_rename", "before_current"])
def test_an_interrupted_export_keeps_the_last_valid_snapshot(closed_store, tmp_path, step):
    data, _ = closed_store
    root = tmp_path / "snaps"
    src = X.open_closed_store(str(data))
    first = _publish(src, root)
    with pytest.raises(X.ExportError):
        _publish(src, root, _fail_at=step)
    assert (root / "CURRENT").read_text().strip() == first.name
    with open_snapshot(str(root), allow_same_owner=True) as snap:
        assert snap.manifest.snapshot_id == first.name
    # The next run recovers: no abandoned work or temporary CURRENT remains.
    third = _publish(src, root)
    src.close()
    assert list((root / ".incoming").iterdir()) == []
    assert not (root / ".CURRENT.tmp").exists()
    assert (root / "CURRENT").read_text().strip() == third.name


def test_a_second_exporter_is_refused_while_one_runs(closed_store, tmp_path):
    data, _ = closed_store
    root = tmp_path / "snaps"
    src = X.open_closed_store(str(data))
    _publish(src, root)
    fd = os.open(root / ".lock", os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with pytest.raises(X.ExportError) as e:
            _publish(src, root)
        assert e.value.code == "export_locked"
    finally:
        os.close(fd)
        src.close()


def test_retention_keeps_current_recent_and_newest_snapshots(closed_store, tmp_path):
    data, _ = closed_store
    root = tmp_path / "snaps"
    src = X.open_closed_store(str(data))
    base = time.time()
    made = [_publish(src, root, now=base + i) for i in range(6)]  # ids sort by time
    old = time.time() - 2 * X.KEEP_YOUNGER_THAN
    for p in made:
        os.utime(p, (old, old))
    (root / "CURRENT").write_text(made[0].name + "\n")  # an old one is current
    removed = X.recover_and_retain(root, base + 10)
    src.close()
    left = {p.name for p in root.iterdir() if p.is_dir() and p.name != ".incoming"}
    assert made[0].name in left  # current is never removed
    assert {m.name for m in made[-3:]} <= left  # the newest three stay
    assert set(removed) == {m.name for m in made[1:3]}


def test_published_files_are_sealed_and_the_control_files_are_private(closed_store, tmp_path):
    data, _ = closed_store
    root = tmp_path / "snaps"
    src = X.open_closed_store(str(data))
    final = _publish(src, root)
    src.close()
    mode = lambda p: p.stat().st_mode & 0o777  # noqa: E731
    assert mode(root) == 0o750 and mode(final) == 0o550
    assert mode(final / "store.sqlite") == 0o440 and mode(final / "manifest.json") == 0o440
    assert mode(root / ".lock") == 0o600 and mode(root / ".incoming") == 0o700
    assert mode(root / "CURRENT") == 0o640


def test_the_snapshot_size_limit_is_enforced(closed_store, tmp_path):
    data, _ = closed_store
    src = X.open_closed_store(str(data))
    with pytest.raises(X.ExportError) as e:
        X.publish(tmp_path / "snaps", src, mode="development", prov=provenance(),
                  max_snapshot_bytes=4096)  # fmt: skip
    src.close()
    assert e.value.code in ("export_snapshot_too_large", "export_no_space")
    assert not (tmp_path / "snaps" / "CURRENT").exists()


def test_a_pv5_0_format_snapshot_is_refused(published):
    from tests.unit.dashboard.snapshot_support import rewrite_manifest

    *_, root, snapshot_dir = published
    rewrite_manifest(snapshot_dir, lambda m: m.update(format="bs-snapshot/1"))
    from brandsentinel.dashboard.snapshot import SnapshotError

    with pytest.raises(SnapshotError) as e:
        open_snapshot(str(root), allow_same_owner=True)
    assert e.value.code == "manifest_invalid"


def test_the_export_entry_point_end_to_end(closed_store, tmp_path, capsys):
    from tests.detection_support import REPO

    data, _ = closed_store
    code = X.main(["--data-dir", str(data), "--root", str(tmp_path / "snaps"),
                   "--policy", str(REPO / "config/policy.yaml"),
                   "--registry", str(REPO / "registry/lab-overlay.yaml")])  # fmt: skip
    assert code == 0 and "published" in capsys.readouterr().out


# --- the publication root (PV5-1 review, L1/L2) -------------------------------------------


def test_a_linked_work_area_is_refused_and_nothing_it_points_at_is_removed(closed_store, tmp_path):
    """A `.incoming` link (for example to the data directory) must never be followed by
    recovery, which deletes everything this account owns in the work area."""
    data, _ = closed_store
    root = tmp_path / "snaps"
    root.mkdir(mode=0o750)
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("x")
    (root / ".incoming").symlink_to(victim)
    src = X.open_closed_store(str(data))
    try:
        with pytest.raises(X.ExportError) as e:
            _publish(src, root)
    finally:
        src.close()
    assert e.value.code == "export_bad_path"
    assert (victim / "keep.txt").exists() and not (root / "CURRENT").exists()


def test_a_linked_root_is_refused(closed_store, tmp_path):
    data, _ = closed_store
    real = tmp_path / "real"
    real.mkdir(mode=0o750)
    link = tmp_path / "snaps"
    link.symlink_to(real)
    src = X.open_closed_store(str(data))
    try:
        with pytest.raises(X.ExportError) as e:
            _publish(src, link)
    finally:
        src.close()
    assert e.value.code == "export_bad_path" and list(real.iterdir()) == []


@pytest.mark.parametrize(
    ("root", "ok"),
    [
        ("{data}", False),
        ("{data}/snaps", False),
        ("{parent}", False),
        ("/var/lib/brandsentinel/snaps", False),
        ("/opt/brandsentinel-dashboard/snaps", False),
        ("/etc/brandsentinel", False),
        ("{tmp}/snaps", True),
    ],
)
def test_the_root_must_be_outside_the_store_and_production_paths(tmp_path, root, ok):
    data = tmp_path / "store" / "data"
    path = root.format(data=data, parent=data.parent, tmp=tmp_path)
    assert X.root_placement_ok(Path(path), data) is ok


def test_the_entry_point_refuses_a_root_inside_the_store(closed_store, capsys):
    from tests.detection_support import REPO

    data, _ = closed_store
    code = X.main(["--data-dir", str(data), "--root", str(data / "snaps"),
                   "--policy", str(REPO / "config/policy.yaml"),
                   "--registry", str(REPO / "registry/lab-overlay.yaml")])  # fmt: skip
    assert code == X.ERRORS["export_bad_path"] and not (data / "snaps").exists()


def test_restoring_write_bits_never_follows_a_link(tmp_path):
    """PV5-1 review L2: a link swapped in for a directory is refused, not chmod-ed."""
    target = tmp_path / "target"
    target.mkdir(mode=0o500)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        X._chmod_dir_nofollow(str(link))
    assert (target.stat().st_mode & 0o777) == 0o500
    target.chmod(0o700)
