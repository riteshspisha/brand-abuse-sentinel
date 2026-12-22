"""PV5-0 snapshot boundary: every refusal, the positive path, and no write to anything."""

from __future__ import annotations

import ast
import hashlib
import os
import sqlite3
from pathlib import Path

import pytest
from tests.unit.dashboard.snapshot_support import (
    make_snapshot,
    refresh_digest,
    reseal,
    rewrite_manifest,
    writable,
)

from brandsentinel.dashboard import snapshot as S
from brandsentinel.dashboard.snapshot import (
    ERRORS,
    PHASE2_FUNCTIONS,
    PHASE2_READ,
    SnapshotError,
    open_snapshot,
)

DASHBOARD = Path(S.__file__).parent


def opened(root, **kw):
    return open_snapshot(str(root), allow_same_owner=True, **kw)


def refused(root, code, **kw):
    with pytest.raises(SnapshotError) as e:
        open_snapshot(str(root), allow_same_owner=kw.pop("allow_same_owner", True), **kw)
    assert e.value.code == code, e.value
    assert e.value.exit_code == ERRORS[code]
    return e.value


def state(path: Path) -> dict:
    out = {}
    for p in sorted(path.rglob("*")):
        st = p.lstat()
        out[str(p)] = (
            st.st_mode,
            st.st_size,
            st.st_mtime_ns,
            p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest(),
        )
    return out


# --- positive path --------------------------------------------------------------------------


def test_a_published_development_snapshot_opens_and_reads(published):
    _store, ids, _unscored, root, _ = published
    with opened(root) as snap:
        assert snap.manifest.mode == "development" and snap.same_owner_allowed
        assert snap.unreadable == {}
        rows = snap.conn.execute("SELECT id FROM cases").fetchall()
        assert len(rows) == len(ids) + 1


def test_reading_writes_nothing_and_creates_no_sibling_files(published):
    from brandsentinel.dashboard.views import case_ids, case_view, queue_view

    *_, root, _ = published
    before = state(root)
    with opened(root) as snap:
        for case_id in case_ids(queue_view(snap)):
            case_view(snap, case_id)
    assert state(root) == before


def test_the_snapshot_connection_refuses_writes_attach_and_pragmas(published):
    *_, root, _ = published
    with opened(root) as snap:
        for sql in (
            "INSERT INTO labels (case_id, question, value, created_at) VALUES (1, 'x', 'y', 0)",
            "ATTACH DATABASE ':memory:' AS other",
            "PRAGMA journal_mode = WAL",
            "PRAGMA table_info(cases)",
            "SELECT * FROM jobs",
            "SELECT * FROM judgments",
            "SELECT count(*) FROM cases",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                snap.conn.execute(sql).fetchall()


def test_the_phase2_allowlist_is_exactly_what_the_readers_use(published):
    """Record every authorizer callback while the readers run; none may be denied, and the
    allowlist holds nothing they do not use."""
    from brandsentinel.dashboard import overview
    from brandsentinel.dashboard.views import case_ids, case_view, queue_view

    *_, root, _ = published
    seen = []
    with opened(root) as snap:

        def recording(action, a1, a2, db, trig):
            result = S.phase2_authorizer(action, a1, a2, db, trig)
            seen.append((action, a1, a2, result))
            return result

        snap.conn.set_authorizer(recording)
        queue = queue_view(snap)
        from brandsentinel.dashboard import insight, pages

        found = insight.build(snap)
        pages.build(snap, queue, overview.build(snap, queue, found), found)
        for case_id in case_ids(queue):
            case_view(snap, case_id)
    assert not [s for s in seen if s[3] != sqlite3.SQLITE_OK]
    reads = {a1 for action, a1, _, _ in seen if action == sqlite3.SQLITE_READ}
    funcs = {a2.lower() for action, _, a2, _ in seen if action == sqlite3.SQLITE_FUNCTION}
    assert reads <= PHASE2_READ and funcs <= PHASE2_FUNCTIONS
    # schema_migrations is read only by the checks; max by the pre-pass (run at open).
    assert PHASE2_READ - reads <= {"schema_migrations"}
    assert PHASE2_FUNCTIONS - funcs <= {"max"}


def test_the_dashboard_never_references_the_live_store_writers():
    banned = {"open_store", "migrate", "load_config", "Config", "connect"}
    for path in DASHBOARD.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.ImportFrom):
                names.update(a.name for a in node.names)
                assert node.module != "brandsentinel.store.db", path
                assert node.module != "brandsentinel.config", path
        allowed = {"connect"} if path.name in ("snapshot.py", "export.py") else set()
        hits = (names & banned) - allowed
        assert not hits, (path.name, hits)
    # snapshot.py connects exactly once, to an in-memory database that receives the
    # hashed bytes through deserialize; SQLite never opens a file.
    text = (DASHBOARD / "snapshot.py").read_text(encoding="utf-8")
    assert text.count("sqlite3.connect(") == 1
    assert 'sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)' in text
    assert text.count("conn.deserialize(data)") == 1
    # export.py connects to in-memory copies of the source (closed: deserialized bytes;
    # live: backup of a private copy) and its own new snapshot. No source URI.
    text = (DASHBOARD / "export.py").read_text(encoding="utf-8")
    assert text.count("sqlite3.connect(") == 4
    assert text.count('sqlite3.connect(":memory:", isolation_level=None)') == 2
    assert "sqlite3.connect(db, isolation_level=None)" in text
    assert text.count("sqlite3.connect(uri, uri=True, isolation_level=None)") == 1
    assert text.count("mode=ro") == 1
    live = text[text.index("def open_live_store(") : text.index("def open_store_copy(")]
    assert 'uri = (Path(scratch) / DB_NAME).as_uri() + "?mode=ro"' in live
    assert "sqlite3.connect(uri," in live and "copy.backup(mem" in live
    # feed.py reads the store only through the exporter.
    feed = (DASHBOARD / "feed.py").read_text(encoding="utf-8")
    assert "sqlite3" not in feed


def test_views_render_with_the_store_openers_disabled(published, monkeypatch):
    import brandsentinel.store as store_pkg
    import brandsentinel.store.db as store_db
    from brandsentinel.dashboard.render import render_case, render_queue
    from brandsentinel.dashboard.views import case_ids, case_view, queue_view

    *_, root, _ = published

    def boom(*a, **k):
        raise AssertionError("the dashboard opened the live store")

    monkeypatch.setattr(store_pkg, "open_store", boom)
    monkeypatch.setattr(store_db, "connect", boom)
    monkeypatch.setattr(store_db, "migrate", boom)
    with opened(root) as snap:
        q = queue_view(snap)
        render_queue(q)
        for case_id in case_ids(q):
            render_case(case_view(snap, case_id))


# --- refusals: path and publication ---------------------------------------------------------


def test_a_relative_root_is_refused(published):
    refused("relative/path", "snapshot_live_path")


def test_dot_dot_in_the_root_is_refused(published):
    *_, root, _ = published
    refused(f"{root}/../snapshots", "snapshot_live_path")


def test_a_missing_root_and_a_missing_current_are_refused(tmp_path):
    refused(tmp_path / "nope", "snapshot_missing")
    (tmp_path / "empty").mkdir()
    refused(tmp_path / "empty", "snapshot_missing")


@pytest.mark.parametrize(
    "content", ["", "../x\n", "20261214T120000Z-zzzzzzzz\n", "a\nb\n", "x" * 100]
)
def test_an_invalid_current_is_refused(published, content):
    *_, root, _ = published
    (root / "CURRENT").write_text(content, encoding="ascii")
    refused(root, "snapshot_missing")


def test_a_current_naming_a_removed_directory_is_vanished(published):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    for f in snapshot_dir.iterdir():
        f.unlink()
    snapshot_dir.rmdir()
    refused(root, "snapshot_vanished")


def test_a_link_as_root_ancestor_or_snapshot_is_refused(published, tmp_path):
    *_, root, _snapshot_dir = published
    link = tmp_path / "link-root"
    link.symlink_to(root)
    refused(link, "snapshot_linked")
    anc = tmp_path / "link-anc"
    anc.symlink_to(tmp_path)
    refused(anc / "snapshots", "snapshot_linked")
    # CURRENT itself as a link
    (root / "CURRENT").unlink()
    (root / "CURRENT").symlink_to(root / "nothing")
    refused(root, "snapshot_linked")


def test_a_linked_database_file_is_refused(published, tmp_path):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    real = tmp_path / "real.sqlite"
    (snapshot_dir / "store.sqlite").rename(real)
    (snapshot_dir / "store.sqlite").symlink_to(real)
    os.chmod(snapshot_dir, 0o550)  # noqa: S103  test permissions, read-only seal or a deliberate fault
    refused(root, "snapshot_linked")


def test_a_root_under_a_marker_holding_directory_is_refused(seeded, tmp_path):
    from brandsentinel.store.identity import MARKER_NAME

    store, *_ = seeded
    base = tmp_path / "store-like"
    base.mkdir()
    from brandsentinel.dashboard.export import ExportError

    make_snapshot(store.conn, base / "snaps")
    (base / MARKER_NAME).write_text("{}", encoding="utf-8")
    with pytest.raises(ExportError, match="export_bad_path"):
        make_snapshot(store.conn, base / "other")
    assert not (base / "other").exists()
    refused(base / "snaps", "snapshot_live_path")


def test_a_marker_inside_the_snapshot_is_refused(published):
    from brandsentinel.store.identity import MARKER_NAME

    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    (snapshot_dir / MARKER_NAME).write_text("{}", encoding="utf-8")
    os.chmod(snapshot_dir, 0o550)  # noqa: S103  test permissions, read-only seal or a deliberate fault
    refused(root, "snapshot_is_store")


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_a_journal_sibling_is_refused(published, suffix):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    (snapshot_dir / f"store.sqlite{suffix}").write_bytes(b"")
    reseal(snapshot_dir)
    refused(root, "snapshot_not_single_file")


def test_an_extra_file_is_refused(published):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    (snapshot_dir / "notes.txt").write_text("x", encoding="utf-8")
    reseal(snapshot_dir)
    refused(root, "snapshot_unexpected_file")


def test_a_wal_header_is_refused(seeded, snap_root):
    store, *_ = seeded
    make_snapshot(store.conn, snap_root, wal_header=True)
    refused(snap_root, "snapshot_not_single_file")


@pytest.mark.parametrize("target", ["store.sqlite", "manifest.json", "."])
def test_a_write_bit_is_refused(published, target):
    *_, root, snapshot_dir = published
    os.chmod(snapshot_dir / target, 0o750 if target == "." else 0o640)
    refused(root, "snapshot_writable")


def test_a_group_writable_root_is_refused(published):
    *_, root, _ = published
    os.chmod(root, 0o770)  # noqa: S103  test permissions, read-only seal or a deliberate fault
    refused(root, "snapshot_writable")


def test_files_owned_by_this_account_are_refused_without_the_development_flag(published):
    *_, root, _ = published
    refused(root, "snapshot_publisher_untrusted", allow_same_owner=False)
    refused(root, "snapshot_writable", allow_same_owner=False, publisher_uid=os.geteuid())


def test_the_development_flag_is_refused_for_a_production_snapshot(seeded, snap_root):
    store, *_ = seeded
    make_snapshot(store.conn, snap_root, mode="production")
    refused(snap_root, "snapshot_writable")


def test_another_owner_passes_the_owner_rule(published, monkeypatch):
    """Single-account tests cannot create another owner, so the uid branch is exercised
    by faking this account's uid."""
    *_, root, _ = published
    real = os.geteuid()
    monkeypatch.setattr(S.os, "geteuid", lambda: real + 4242)
    # The ancestors belong to this account, which is the snapshot's owner: allowed.
    with open_snapshot(str(root), publisher_uid=real) as snap:
        assert not snap.same_owner_allowed
    refused(root, "snapshot_publisher_untrusted", allow_same_owner=False, publisher_uid=real + 1)


def test_an_acl_is_refused(published, monkeypatch):
    *_, root, _ = published
    monkeypatch.setattr(S, "_has_acl", lambda fd: True)
    refused(root, "snapshot_writable")


# --- refusals: manifest, digest, header, schema, structure, integrity --------------------------


@pytest.mark.parametrize(
    "edit",
    [
        lambda m: m.update(extra=1),
        lambda m: m.update(format="bs-snapshot/2"),
        lambda m: m.update(snapshot_id="20990101T000000Z-00000000"),
        lambda m: m.update(mode="demo"),
        lambda m: m["db"].update(integrity_check="corrupt"),
        lambda m: m["source"].update(schema_version="5"),
        lambda m: m["exporter"].update(name="a b"),
    ],
)
def test_an_invalid_manifest_is_refused(published, edit):
    *_, root, snapshot_dir = published
    rewrite_manifest(snapshot_dir, edit)
    refused(root, "manifest_invalid")


def test_an_oversized_manifest_is_refused(published):
    *_, root, snapshot_dir = published
    rewrite_manifest(snapshot_dir, lambda m: m.update(pad="x" * 70_000))
    refused(root, "manifest_invalid")


def test_a_size_or_digest_mismatch_is_refused(published):
    *_, root, snapshot_dir = published
    rewrite_manifest(snapshot_dir, lambda m: m["db"].update(sha256="0" * 64))
    refused(root, "snapshot_digest_mismatch")
    rewrite_manifest(snapshot_dir, lambda m: m["db"].update(size=1))
    refused(root, "snapshot_digest_mismatch")


def test_a_truncated_database_is_refused(published):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    db = snapshot_dir / "store.sqlite"
    db.write_bytes(db.read_bytes()[:4096])
    reseal(snapshot_dir)
    refused(root, "snapshot_digest_mismatch")


def test_a_non_sqlite_file_with_a_matching_digest_is_refused(published):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    (snapshot_dir / "store.sqlite").write_bytes(b"not a database" * 100)
    reseal(snapshot_dir)
    refresh_digest(snapshot_dir)
    refused(root, "snapshot_not_single_file")


def _tamper_db(snapshot_dir: Path, sql: str, params: tuple = ()) -> None:
    writable(snapshot_dir)
    c = sqlite3.connect(snapshot_dir / "store.sqlite", isolation_level=None)
    c.execute(sql, params) if params else c.executescript(sql)
    c.close()
    reseal(snapshot_dir)
    refresh_digest(snapshot_dir)


@pytest.mark.parametrize("version", [4, 6])
def test_another_schema_version_is_refused(published, version):
    *_, root, snapshot_dir = published
    _tamper_db(snapshot_dir, "UPDATE dashboard_schema SET engine_schema_version = ?", (version,))
    rewrite_manifest(snapshot_dir, lambda m: m["source"].update(engine_schema_version=version))
    refused(root, "snapshot_schema_unsupported")


def test_a_manifest_schema_version_that_differs_from_the_database_is_refused(published):
    *_, root, snapshot_dir = published
    rewrite_manifest(snapshot_dir, lambda m: m["source"].update(dashboard_schema_version=1))
    refused(root, "snapshot_schema_unsupported")


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE TABLE extra (x)",
        "CREATE VIEW v AS SELECT 1",
        "CREATE TRIGGER t AFTER INSERT ON labels BEGIN SELECT 1; END",
        "ANALYZE",
        "CREATE INDEX extra_idx ON cases (status)",
    ],
)
def test_an_unexpected_structure_is_refused(published, sql):
    *_, root, snapshot_dir = published
    _tamper_db(snapshot_dir, sql)
    refused(root, "snapshot_structure_unexpected")


def test_a_corrupted_page_with_an_updated_digest_is_refused(published):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    db = snapshot_dir / "store.sqlite"
    data = bytearray(db.read_bytes())
    page = int.from_bytes(data[16:18], "big") or 65536
    # Overwrite the interior of the last page (a b-tree page), leaving page 1 intact.
    start = len(data) - page + 8
    data[start : start + 64] = b"\xff" * 64
    db.write_bytes(bytes(data))
    reseal(snapshot_dir)
    refresh_digest(snapshot_dir)
    e = refused_any(root)
    assert e.code in {
        "snapshot_integrity_failed",
        "snapshot_structure_unexpected",
        "snapshot_unreadable_row",
    }


def refused_any(root):
    with pytest.raises(SnapshotError) as e:
        open_snapshot(str(root), allow_same_owner=True)
    return e.value


def test_the_structure_constant_equals_the_ddl_and_is_a_subset_of_schema_v5(tmp_path):
    from brandsentinel.dashboard import schema_dashboard_v3 as D
    from brandsentinel.store.db import migrate

    c = sqlite3.connect(":memory:", isolation_level=None)
    c.executescript(D.DDL)
    assert D.structure_sha256(c) == D.STRUCTURE_SHA256
    c.close()
    # Every exported column exists in the engine schema, with the same name.
    full = sqlite3.connect(tmp_path / "fresh.db", isolation_level=None)
    migrate(full)
    for table, cols in D.COLUMNS.items():
        have = {r[1] for r in full.execute(f"PRAGMA table_info({table})")}
        assert set(cols) <= have, (table, set(cols) - have)
    full.close()


def test_a_file_changed_after_open_is_detected(published):
    *_, root, snapshot_dir = published
    snap = opened(root)
    writable(snapshot_dir)
    with open(snapshot_dir / "store.sqlite", "r+b") as f:
        f.seek(0, 2)
        f.write(b"\0")
    with pytest.raises(SnapshotError) as e:
        snap.close()
    assert e.value.code == "snapshot_changed"


# --- per-case isolation ---------------------------------------------------------------------


def test_an_unreadable_score_row_is_isolated_to_its_case(published):
    _store, ids, _unscored, root, snapshot_dir = published
    _tamper_db(
        snapshot_dir, "UPDATE scores SET result_json = '{not json' WHERE case_id = ?", (ids[1],)
    )
    with opened(root) as snap:
        assert set(snap.unreadable) == {ids[1]}


def test_a_score_id_that_is_not_the_latest_row_is_unreadable(published):
    _store, ids, _unscored, root, snapshot_dir = published
    _tamper_db(snapshot_dir, "UPDATE cases SET score_id = NULL WHERE id = ?", (ids[0],))
    with opened(root) as snap:
        assert ids[0] in snap.unreadable


# --- added after the implementation review (30a) ------------------------------------------


def test_sqlite_reads_the_hashed_bytes_even_if_the_file_is_swapped_after_open(published):
    """The database is deserialized from the hashed bytes, so replacing the published
    file afterwards cannot change what the dashboard reads."""
    _store, _ids, _unscored, root, snapshot_dir = published
    snap = opened(root)
    before = snap.conn.execute("SELECT id FROM cases ORDER BY id").fetchall()
    writable(snapshot_dir)
    other = sqlite3.connect(snapshot_dir / "swap.sqlite", isolation_level=None)
    other.execute("CREATE TABLE cases (id INTEGER)")
    other.close()
    os.replace(snapshot_dir / "swap.sqlite", snapshot_dir / "store.sqlite")
    assert snap.conn.execute("SELECT id FROM cases ORDER BY id").fetchall() == before
    # Unlinking the original changes its ctime, so the swap is also reported at close.
    with pytest.raises(SnapshotError) as e:
        snap.close()
    assert e.value.code == "snapshot_changed"


def test_the_phase1_authorizer_allows_only_the_checks():
    from brandsentinel.dashboard.snapshot import _phase1

    ok, deny = sqlite3.SQLITE_OK, sqlite3.SQLITE_DENY
    assert _phase1(sqlite3.SQLITE_SELECT, None, None, None, None) == ok
    assert _phase1(sqlite3.SQLITE_READ, "sqlite_master", "sql", "main", None) == ok
    assert _phase1(sqlite3.SQLITE_READ, "cases", "id", "main", None) == deny
    assert _phase1(sqlite3.SQLITE_READ, "sqlite_master", "sql", "other", None) == deny
    assert _phase1(sqlite3.SQLITE_PRAGMA, "quick_check", None, None, None) == ok
    assert _phase1(sqlite3.SQLITE_PRAGMA, "journal_mode", "wal", None, None) == deny
    assert _phase1(sqlite3.SQLITE_FUNCTION, None, "max", None, None) == ok
    assert _phase1(sqlite3.SQLITE_FUNCTION, None, "load_extension", None, None) == deny
    assert _phase1(sqlite3.SQLITE_ATTACH, ":memory:", None, None, None) == deny
    assert _phase1(sqlite3.SQLITE_INSERT, "labels", None, "main", None) == deny


def test_the_phase2_authorizer_alone_refuses_writes_attach_pragmas_and_other_tables():
    """Proves the authorizer itself refuses (no query_only, no read-only file)."""
    c = sqlite3.connect(":memory:", isolation_level=None)
    c.execute("CREATE TABLE labels (x)")
    c.execute("CREATE TABLE jobs (x)")
    c.set_authorizer(S.phase2_authorizer)
    for sql in (
        "INSERT INTO labels VALUES (1)",
        "UPDATE labels SET x = 2",
        "DELETE FROM labels",
        "ATTACH DATABASE ':memory:' AS other",
        "PRAGMA journal_mode = WAL",
        "SELECT x FROM jobs",
        "SELECT count(x) FROM labels",
        "SELECT load_extension('x')",
        "CREATE TABLE t (x)",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            c.execute(sql).fetchall()
    assert c.execute("SELECT x FROM labels").fetchall() == []
    c.close()


def test_a_padded_oversize_manifest_is_refused_for_its_size(published):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    m = snapshot_dir / "manifest.json"
    m.write_text(m.read_text(encoding="utf-8") + " " * 70_000, encoding="utf-8")
    reseal(snapshot_dir)
    e = refused(root, "manifest_invalid")
    assert "larger than" in str(e)


def test_a_linked_manifest_is_refused(published, tmp_path):
    *_, root, snapshot_dir = published
    writable(snapshot_dir)
    real = tmp_path / "manifest-real.json"
    (snapshot_dir / "manifest.json").rename(real)
    (snapshot_dir / "manifest.json").symlink_to(real)
    os.chmod(snapshot_dir, 0o550)  # noqa: S103  read-only seal
    refused(root, "snapshot_linked")


def test_a_hard_linked_database_is_refused(published, tmp_path):
    *_, root, snapshot_dir = published
    os.link(snapshot_dir / "store.sqlite", tmp_path / "second-name.sqlite")
    refused(root, "snapshot_linked")


def test_a_missing_column_is_refused(published):
    *_, root, snapshot_dir = published
    _tamper_db(snapshot_dir, "ALTER TABLE cases DROP COLUMN updated_at")
    refused(root, "snapshot_structure_unexpected")


def test_an_unreadable_bundle_is_isolated_to_its_case(published):
    _store, ids, _unscored, root, snapshot_dir = published
    _tamper_db(
        snapshot_dir, "UPDATE scores SET bundle_json = '{\"x\": 1}' WHERE case_id = ?", (ids[2],)
    )
    with opened(root) as snap:
        assert set(snap.unreadable) == {ids[2]}


def test_a_group_writable_current_is_refused(published):
    *_, root, _ = published
    os.chmod(root / "CURRENT", 0o664)
    refused(root, "snapshot_writable")


def test_the_root_slash_is_refused():
    refused("/", "snapshot_live_path")


def test_files_with_different_owners_are_refused(published, monkeypatch):
    """Single-account tests cannot create another owner, so fstat is faked for the
    snapshot directory only."""
    *_, root, snapshot_dir = published
    target = os.stat(snapshot_dir)
    real_fstat = os.fstat

    def fstat(fd):
        st = real_fstat(fd)
        if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
            fields = list(st)
            fields[4] = st.st_uid + 4242  # st_uid
            return os.stat_result(fields)
        return st

    monkeypatch.setattr(S.os, "fstat", fstat)
    e = refused(root, "snapshot_writable")
    assert "owner" in str(e)


def test_page_size_and_count_must_match_the_header(published):
    *_, root, snapshot_dir = published
    rewrite_manifest(snapshot_dir, lambda m: m["db"].update(page_count=m["db"]["page_count"] + 1))
    refused(root, "manifest_invalid")
