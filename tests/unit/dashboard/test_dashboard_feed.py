"""The automatic development feed (PV5-ISHA): live reads, change detection, no repeated
exports, failures that stay visible, and the state the served pages show."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from tests.detection_support import REPO, lab_registry, lab_site, scorer, seed_case

from brandsentinel.dashboard import export as X
from brandsentinel.dashboard import feed as F
from brandsentinel.dashboard.snapshot import open_snapshot


@pytest.fixture
def live(tmp_path, monkeypatch):
    """A development store held open by a writer (WAL: -wal and -shm present)."""
    from brandsentinel.config import Config, SandboxSettings
    from brandsentinel.store import open_store

    monkeypatch.chdir(REPO)
    data = tmp_path / "data"
    store = open_store(Config(data_dir=data, sandbox=SandboxSettings(enabled=False)))
    expected, html = lab_site("typosquat-parked")
    case_id = seed_case(store, html, expected["url"], registry=lab_registry())
    scorer(store).score(case_id)
    assert (data / "brandsentinel.db-wal").exists() and (data / "brandsentinel.db-shm").exists()
    yield store, data, case_id
    store.close()


def _priority(conn, case_id):
    return conn.execute("SELECT priority FROM cases WHERE id = ?", (case_id,)).fetchone()[0]


def _feed(data: Path, root: Path, **kw) -> F.Feed:
    return F.Feed(
        data, root, policy=REPO / "config" / "policy.yaml",
        registry=REPO / "registry" / "lab-overlay.yaml", **kw,
    )  # fmt: skip


def _snapshots(root: Path) -> list[str]:
    return sorted(p.name for p in root.iterdir() if p.is_dir() and p.name[0].isdigit())


# --- reading a store a running pipeline holds open ----------------------------------------


def test_a_live_store_is_copied_at_one_committed_state_without_blocking_the_writer(live):
    store, data, case_id = live
    before = _priority(store.conn, case_id)
    store.conn.execute("BEGIN IMMEDIATE")
    store.conn.execute("UPDATE cases SET priority = 'P1' WHERE id = ?", (case_id,))
    copy = X.open_live_store(str(data))  # while the write is still open
    try:
        assert _priority(copy, case_id) == before  # never an uncommitted row
    finally:
        copy.close()
    store.conn.execute("COMMIT")  # the writer was not blocked by the reader
    copy = X.open_live_store(str(data))
    try:
        assert _priority(copy, case_id) == "P1"
        with pytest.raises(Exception, match=r"readonly|read-only|query_only"):
            copy.execute("UPDATE cases SET priority = 'P2'")
    finally:
        copy.close()
    assert not (data / "brandsentinel.db-journal").exists()


def test_open_store_copy_reads_closed_stores_as_bytes_and_open_ones_live(live, tmp_path):
    store, data, _ = live
    conn, how = X.open_store_copy(str(data))
    conn.close()
    assert how == "live"
    store.close()
    conn, how = X.open_store_copy(str(data))
    conn.close()
    assert how == "closed"


@pytest.mark.parametrize("name", ["brandsentinel.db-wal", "brandsentinel.db-shm"])
def test_a_linked_wal_or_shm_is_refused(live, tmp_path, name):
    _, data, _ = live
    target = data / name
    other = tmp_path / "elsewhere"
    os.link(target, other)  # a second link to the same file
    with pytest.raises(X.ExportError) as e:
        X.open_live_store(str(data))
    assert e.value.code == "export_store_integrity"


def test_a_store_that_is_not_open_in_wal_mode_is_not_read_live(tmp_path, live):
    store, data, _ = live
    store.close()
    with pytest.raises(X.ExportError) as e:
        X.open_live_store(str(data))
    assert e.value.code == "export_source_busy"


def test_a_production_store_is_refused_on_the_live_path(live, monkeypatch):
    _, data, _ = live
    from brandsentinel.store import identity

    monkeypatch.setattr(
        identity, "classify",
        lambda *a, **k: type("Found", (), {"production": True, "signal": "anchor"})(),
    )  # fmt: skip
    with pytest.raises(X.ExportError) as e:
        X.open_live_store(str(data))
    assert e.value.code == "export_production_store"


# --- the feed ---------------------------------------------------------------------------------


def test_the_feed_publishes_on_change_and_never_repeats_an_export(live, tmp_path):
    store, data, case_id = live
    root = tmp_path / "snaps"
    feed = _feed(data, root)
    assert feed.tick() == "published"
    first = _snapshots(root)
    assert feed.tick() == "unchanged" and _snapshots(root) == first  # nothing read
    # A commit that changes no exported data: read, compared, discarded unpublished.
    store.conn.execute("UPDATE cases SET priority = priority WHERE id = ?", (case_id,))
    assert feed.tick() == "same_data" and _snapshots(root) == first
    # A development observation: published, and the dashboard reader accepts it.
    store.conn.execute("UPDATE cases SET priority = 'P1' WHERE id = ?", (case_id,))
    assert feed.tick() == "published"
    assert len(_snapshots(root)) == 2
    with open_snapshot(str(root), allow_same_owner=True) as snap:
        row = snap.conn.execute("SELECT priority FROM cases WHERE id = ?", (case_id,)).fetchone()
        assert row[0] == "P1"
    status = F.read_status(str(root), publisher_uid=os.geteuid(), allow_same_owner=True)
    assert status.snapshot_id == (root / "CURRENT").read_text().strip() and status.read == "live"
    assert status.unchanged == 1 and status.error is None


def test_a_failed_export_is_recorded_by_code_and_keeps_the_last_snapshot(live, tmp_path):
    _, data, _ = live
    root = tmp_path / "snaps"
    feed = _feed(data, root)
    assert feed.tick() == "published"
    current = (root / "CURRENT").read_text()
    os.link(data / "brandsentinel.db-wal", tmp_path / "second-link")
    (data / "brandsentinel.db-wal").touch()  # a change, so the feed reads again
    assert feed.tick() == "export_store_integrity"
    assert (root / "CURRENT").read_text() == current
    raw = (root / "FEED").read_text()
    status = json.loads(raw)
    assert status["error"] == "export_store_integrity"
    assert str(data) not in raw and "Traceback" not in raw  # codes and times only
    assert oct((root / "FEED").stat().st_mode & 0o777) == "0o640"


def test_the_feed_main_refuses_a_root_inside_the_store(live):
    _, data, _ = live
    code = F.main([
        "--data-dir", str(data), "--root", str(data / "snaps"),
        "--policy", str(REPO / "config/policy.yaml"),
        "--registry", str(REPO / "registry/lab-overlay.yaml"), "--once",
    ])  # fmt: skip
    assert code == X.ERRORS["export_bad_path"] and not (data / "snaps").exists()


# --- the FEED file and the state the pages show ------------------------------------------------


def _status(**kw) -> F.FeedStatus:
    return F.FeedStatus(format=F.FEED_FORMAT, interval=10.0, started_at=1000.0, **kw)


@pytest.mark.parametrize(
    "status, refused, served, state",
    [
        (_status(checked_at=1995.0), None, "20270101T000000Z-0000abcd", "live"),
        (_status(checked_at=1000.0), None, "20270101T000000Z-0000abcd", "stale"),
        (_status(checked_at=1995.0, error="export_source_busy"), None, "x", "error"),
        (_status(checked_at=1995.0), "snapshot_digest_mismatch", "x", "refused"),
        (_status(checked_at=1500.0, stopped_at=1600.0), None, "x", "stopped"),
        (None, None, "x", "manual"),
        (None, None, None, "no_snapshot"),
    ],
)
def test_describe_names_every_state(status, refused, served, state):
    out = F.describe(status, served_id=served, created_at=1.0, refused=refused, now=2000.0)
    assert out["state"] == state and out["message"] == F.STATES[state]
    assert "discovery" in out["note"]  # never a claim of continuous discovery


@pytest.mark.parametrize(
    "content",
    [
        b"{not json",
        json.dumps(
            {
                "format": "bs-dashboard-feed/1",
                "interval": 10.0,
                "started_at": 1.0,
                "extra": "<script>",
            }
        ).encode(),
        json.dumps(
            {
                "format": "bs-dashboard-feed/1",
                "interval": 10.0,
                "started_at": 1.0,
                "error": "Errno 2: /home/x",
            }
        ).encode(),
        b" " * (F.MAX_FEED_BYTES + 1),
    ],
)
def test_a_malformed_or_oversized_feed_file_is_ignored(tmp_path, content):
    (tmp_path / "FEED").write_bytes(content)
    assert F.read_status(str(tmp_path), publisher_uid=os.geteuid(), allow_same_owner=True) is None


def test_a_linked_feed_file_is_not_followed(tmp_path):
    real = tmp_path / "real"
    real.write_text(_status().model_dump_json())
    (tmp_path / "FEED").symlink_to(real)
    assert F.read_status(str(tmp_path), publisher_uid=os.geteuid(), allow_same_owner=True) is None


def test_fifo_controls_are_nonblocking(tmp_path):
    import subprocess
    import sys

    for name in ("FEED", "CURRENT"):
        os.mkfifo(tmp_path / name)
    subprocess.run(  # noqa: S603 - fixed local test program
        [
            sys.executable,
            "-c",
            """
import os, sys
from brandsentinel.dashboard.feed import read_status
from brandsentinel.dashboard.holder import SnapshotHolder
from types import SimpleNamespace
assert read_status(sys.argv[1], publisher_uid=os.geteuid(), allow_same_owner=True) is None
cfg = SimpleNamespace(snapshot_root=sys.argv[1], publisher_uid=os.geteuid(), development=True)
assert SnapshotHolder(cfg)._published_id() is None
""",
            str(tmp_path),
        ],
        check=True,
        timeout=4,
    )


def test_status_rejects_nonfinite_time(tmp_path):
    (tmp_path / "FEED").write_text(
        _status(checked_at=123.5).model_dump_json().replace("123.5", "1e999")
    )
    assert F.read_status(str(tmp_path), publisher_uid=os.geteuid(), allow_same_owner=True) is None


def test_status_never_truncates_existing_file(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    os.link(victim, tmp_path / ".FEED.tmp")
    F.write_status(tmp_path, _status())
    assert victim.read_text() == "keep"


def test_feed_refuses_linked_parent_even_on_failure(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    with pytest.raises(X.ExportError):
        _feed(tmp_path / "missing", link / "root").tick()
    assert not (tmp_path / "root").exists()


def test_live_sqlite_only_opens_private_copy(live, monkeypatch):
    _, data, _ = live
    before = {p: p.read_bytes() for p in data.glob("brandsentinel.db*")}
    connect = X.sqlite3.connect

    def checked(name, *args, **kwargs):
        assert str(data) not in str(name)
        return connect(name, *args, **kwargs)

    monkeypatch.setattr(X.sqlite3, "connect", checked)
    X.open_live_store(str(data)).close()
    assert before == {p: p.read_bytes() for p in before}


def test_feed_rechecks_current_and_recovers(live, tmp_path):
    _, data, _ = live
    root = tmp_path / "root"
    feed = _feed(data, root)
    assert feed.tick() == "published"
    (root / "CURRENT").unlink()
    assert feed.tick() == "published"
    assert feed.status.snapshot_id == (root / "CURRENT").read_text().strip()


def test_live_wal_replaced_before_open_is_refused(live, monkeypatch):
    _, data, _ = live
    wal = data / (X.DB_NAME + "-wal")
    saved = data / "saved"
    original = os.open

    def swap(name, *args, **kwargs):
        if name == wal.name and not saved.exists():
            wal.rename(saved)
            wal.write_bytes(saved.read_bytes())
        return original(name, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap)
    with pytest.raises(X.ExportError, match="export_source_changed"):
        X.open_live_store(str(data))
    saved.replace(wal)


def test_stale_until_the_served_snapshot_catches_up():
    sid = "20270101T000000Z-0000abcd"
    status = _status(checked_at=1995.0, snapshot_id=sid)
    for served, now, state in (
        ("old", 2000, "stale"),
        (sid, 1994, "stale"),
        (sid, 2030, "stale"),
        (sid, 2000, "live"),
    ):
        result = F.describe(status, served_id=served, created_at=1, refused=None, now=now)
        assert result["state"] == state


def test_error_heartbeat_cannot_enter_store_through_alias(live, tmp_path):
    _, data, _ = live
    alias = tmp_path / "alias"
    alias.symlink_to(data)
    with pytest.raises(X.ExportError, match="export_bad_path"):
        _feed(alias, data / "nested").tick()
    assert not (data / "nested").exists()
