"""Reduced dashboard snapshot exporter (PV5-1a, development only).

    python -m brandsentinel.dashboard.export --data-dir ABS --root ABS \\
        --policy config/policy.yaml --registry registry/lab-overlay.yaml [--mode development]

It exports a **closed, idle development store**: one that no process has open, so it has
no `-wal` or `-shm` file. A development store that a running pipeline holds open is read
by `open_live_store` (used by the automatic feed, `dashboard.feed`): SQLite's read-only
online backup copies it into memory inside one read transaction (see that function).

The source is never opened by SQLite and never written:

1. The euid must not be 0. The data directory is explicit and absolute; no environment
   variable or configuration file is read.
2. The engine's own read-only checks run first: `store.identity.check_integrity` (no
   linked or multiply-linked database file, no linked walked directory) and `classify`
   with the root anchor. A production store or a marked copy is refused.
3. The database is opened once with `O_NOFOLLOW` from the data directory's descriptor and
   must be a single-link regular file no larger than `max_source_bytes`. Its bytes are
   read, then the file's identity is checked again, the integrity and classification
   checks are repeated, and no `-wal`, `-shm` or `-journal` may have appeared. The bytes
   are loaded into an in-memory SQLite database with `deserialize`.
4. The reduced tables (`schema_dashboard_v3`) are copied in batches into a new file under
   `<root>/.incoming/<id>/`, then published (see `publish`).

Publication (one exporter at a time, `flock` on `<root>/.lock`):

    <root>/            publisher-owned 0750: the control directory
      .lock            publisher-owned 0600: exporter mutual exclusion
      .incoming/       publisher-owned 0700: work area, removed on recovery
      CURRENT          publisher-owned 0640: one line, replaced by rename
      <id>/            sealed 0550 after the rename; store.sqlite and manifest.json 0440

Interruption leaves `CURRENT` naming the last valid snapshot. The next run (under the
lock) removes everything in `.incoming/`, a stale `.CURRENT.tmp`, and applies retention.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import hashlib
import importlib.metadata
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import sys
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from brandsentinel.dashboard import schema_dashboard_v3 as S
from brandsentinel.dashboard.snapshot import FORMAT, PRODUCTION_PATHS, SNAPSHOT_ID

MAX_SOURCE_BYTES = 512 * 1024 * 1024  # the closed store is read into memory (twice: bytes + db)
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
MAX_GAPS = 50  # newest coverage gaps exported
MAX_UNRESOLVED = 200  # names per sweep target
MAX_RECHECKS = 500  # soonest first
MAX_PER_CASE = 10  # matcher hits, addresses and name servers kept per case
_HOST = re.compile(r"[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_.])?")
_WORD = re.compile(r"[a-z0-9_.-]{1,40}")
KEEP_NEWEST = 3
KEEP_YOUNGER_THAN = 3600.0
BATCH_ROWS = 500
DB_NAME = "brandsentinel.db"

ERRORS = {
    "export_refused_root": 40,
    "export_bad_path": 41,
    "export_production_store": 42,
    "export_store_integrity": 43,
    "export_source_busy": 44,
    "export_source_changed": 45,
    "export_source_too_large": 46,
    "export_source_schema": 47,
    "export_snapshot_too_large": 48,
    "export_no_space": 49,
    "export_locked": 50,
    "export_failed": 51,
    "export_registry_invalid": 52,
}


class ExportError(Exception):
    def __init__(self, code: str, detail: str = ""):
        if code not in ERRORS:
            raise ValueError(code)
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code

    @property
    def exit_code(self) -> int:
        return ERRORS[self.code]


# --- the closed source store -------------------------------------------------------------


def _identity(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)


def _store_checks(data_dir: Path) -> None:
    from brandsentinel.store import identity
    from brandsentinel.store.identity import StoreRefused

    try:
        identity.check_integrity(data_dir)
        found = identity.classify(data_dir, identity.load_anchor())
    except StoreRefused as e:
        raise ExportError("export_store_integrity", ",".join(getattr(e, "checks", ()) or ())) from e
    if found.production:
        raise ExportError("export_production_store", f"classified production ({found.signal})")


def _siblings(dir_fd: int) -> set[str]:
    names = set(os.listdir(dir_fd))
    return {n for n in names if n.startswith(DB_NAME) and n != DB_NAME}


def open_closed_store(data_dir: str, *, max_source_bytes: int = MAX_SOURCE_BYTES):
    """Return an in-memory copy of a closed store's database, or raise ExportError."""
    if os.geteuid() == 0:
        raise ExportError("export_refused_root")
    if not os.path.isabs(data_dir) or any(p in (".", "..") for p in data_dir.split("/")):
        raise ExportError("export_bad_path", "the data directory must be absolute")
    path = Path(data_dir)
    _store_checks(path)
    try:
        dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise ExportError("export_bad_path", f"cannot open the data directory ({e.errno})") from e
    try:
        if _siblings(dir_fd):
            raise ExportError("export_source_busy", "the store has -wal/-shm/-journal files")
        try:
            fd = os.open(DB_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except OSError as e:
            raise ExportError("export_bad_path", f"cannot open the database ({e.errno})") from e
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ExportError("export_store_integrity", "not a single-link regular file")
            if st.st_size > max_source_bytes:
                raise ExportError("export_source_too_large", f"over {max_source_bytes} bytes")
            data = bytearray()
            while len(data) < st.st_size:
                chunk = os.pread(fd, min(1 << 20, st.st_size - len(data)), len(data))
                if not chunk:
                    break
                data += chunk
            after = os.fstat(fd)
            named = os.stat(DB_NAME, dir_fd=dir_fd, follow_symlinks=False)
        finally:
            os.close(fd)
        same = _identity(st) == _identity(after) and (named.st_dev, named.st_ino) == (
            st.st_dev,
            st.st_ino,
        )
        if not same or len(data) != st.st_size or _siblings(dir_fd):
            raise ExportError("export_source_changed", "the store changed while it was read")
    finally:
        os.close(dir_fd)
    _store_checks(path)  # repeated: a swap of the directory between the checks is refused
    if bytes(data[:16]) != b"SQLite format 3\x00":
        raise ExportError("export_source_schema", "not an SQLite database")
    # A cleanly closed WAL store keeps its WAL header (bytes 18-19 = 2) with no -wal file
    # (checked above, before and after the read): every committed page is in the main
    # file. An in-memory WAL database would look for a -wal file, so the *copy's* header
    # is set to rollback mode (1/1). The source file is never written.
    if bytes(data[18:20]) == b"\x02\x02":
        data[18:20] = b"\x01\x01"
    elif bytes(data[18:20]) != b"\x01\x01":
        raise ExportError("export_source_schema", "unknown journal mode in the header")
    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        _harden(conn)
        conn.deserialize(bytes(data))
        del data
        conn.execute("PRAGMA query_only = ON")
    except sqlite3.Error as e:
        conn.close()
        raise ExportError("export_source_schema", type(e).__name__) from e
    return conn


def _harden(conn: sqlite3.Connection) -> None:
    conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    conn.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
    conn.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)
    conn.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)


def _regular_single(dir_fd: int, name: str) -> os.stat_result | None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
        raise ExportError("export_store_integrity", f"{name} is not a single-link file of ours")
    return st


def open_live_store(data_dir: str, *, max_source_bytes: int = MAX_SOURCE_BYTES):
    """A consistent in-memory copy of a development store that a running pipeline holds
    open (WAL mode: `-wal` and `-shm` present). Never the production store.

    The same path, root and classification checks as `open_closed_store` run before and
    after. The database, `-wal` and `-shm` must be single-link regular files owned by this
    account. SQLite opens the database read-only (`mode=ro`, defensive, no triggers or
    views) and the online backup API copies every page in **one** step, so the copy is
    one committed state: a WAL reader sees a fixed snapshot while the writer goes on, and
    is never blocked. As every WAL reader does, it takes a read mark in `-shm`; it writes
    nothing else and never checkpoints. A rollback `-journal` (a write in progress outside
    WAL) is refused as busy. Afterwards the database must still be the same file."""
    if os.geteuid() == 0:
        raise ExportError("export_refused_root")
    if not os.path.isabs(data_dir) or any(p in (".", "..") for p in data_dir.split("/")):
        raise ExportError("export_bad_path", "the data directory must be absolute")
    path = Path(data_dir)
    _store_checks(path)
    try:
        dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise ExportError("export_bad_path", f"cannot open the data directory ({e.errno})") from e
    try:
        if f"{DB_NAME}-journal" in _siblings(dir_fd):
            raise ExportError("export_source_busy", "a rollback journal is present")
        before = _regular_single(dir_fd, DB_NAME)
        wal = _regular_single(dir_fd, f"{DB_NAME}-wal")
        shm = _regular_single(dir_fd, f"{DB_NAME}-shm")
        if before is None:
            raise ExportError("export_bad_path", "no database")
        if wal is None or shm is None:  # only an open WAL store is read live
            raise ExportError("export_source_busy", "not a store held open in WAL mode")
        if before.st_size + wal.st_size > max_source_bytes:
            raise ExportError("export_source_too_large", f"over {max_source_bytes} bytes")
    finally:
        os.close(dir_fd)
    uri = "file:" + urllib.parse.quote(str(path / DB_NAME)) + "?mode=ro"
    mem = sqlite3.connect(":memory:", isolation_level=None)
    try:
        src = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
        try:
            _harden(src)
            src.execute("PRAGMA query_only = ON")
            src.backup(mem, pages=-1)  # one step: one read transaction, one committed state
        finally:
            src.close()
        _harden(mem)
        mem.execute("PRAGMA query_only = ON")
    except sqlite3.Error as e:
        mem.close()
        busy = isinstance(e, sqlite3.OperationalError) and "locked" in str(e).lower()
        raise ExportError("export_source_busy" if busy else "export_source_schema",
                          type(e).__name__) from e  # fmt: skip
    try:
        after = os.stat(path / DB_NAME, follow_symlinks=False)
    except OSError as e:
        mem.close()
        raise ExportError("export_source_changed", "the database disappeared") from e
    if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) or after.st_nlink != 1:
        mem.close()
        raise ExportError("export_source_changed", "the database was replaced while read")
    _store_checks(path)  # repeated: a swap of the directory between the checks is refused
    return mem


def open_store_copy(data_dir: str, *, max_source_bytes: int = MAX_SOURCE_BYTES):
    """(connection, how): a closed store read as bytes, or a store held open by a running
    pipeline read through the live path. `how` is `closed` or `live`."""
    try:
        return open_closed_store(data_dir, max_source_bytes=max_source_bytes), "closed"
    except ExportError as e:
        if e.code not in ("export_source_busy", "export_source_changed"):
            raise
    return open_live_store(data_dir, max_source_bytes=max_source_bytes), "live"


# --- building the reduced snapshot -------------------------------------------------------


@dataclass(frozen=True)
class Provenance:
    policy_version: str
    policy_sha256: str
    rules_sha256: str
    registry_digest: str
    package_version: str
    code_commit: str | None
    registry_rows: tuple[tuple, ...] = ()  # the registry's entries (DERIVED order)
    policy_rows: tuple[tuple, ...] = ()  # the rules with their points in this policy
    threshold_rows: tuple[tuple, ...] = ()


def registry_rows(registry) -> tuple[tuple, ...]:
    """The registry's entries as `registry_entries` rows. The first provenance record is
    the one shown. Payees are left out: their identifiers are payment details."""
    rows = []

    def add(kind, brand, value, entry, detail=None, suppresses=False):
        first = entry.provenance[0]
        rows.append(
            (kind, brand, value, detail, entry.status, int(suppresses), first.source,
             first.recorded_at.isoformat())
        )  # fmt: skip

    for b in registry.brands:
        add("brand", b.id, b.name, b, ", ".join(b.aliases) or None)
        for k in b.keywords:
            add("keyword", b.id, k.term, k, f"{k.tier}{', fuzzy' if k.fuzzy else ''}")
    suppressing = {d.name for d in registry.suppressing_domains()}
    for d in registry.domains:
        kind = "domain" if d.kind == "official" else "third_party"
        add(kind, d.brand, d.name, d, suppresses=d.name in suppressing)
    for a in registry.accounts:
        add("account", a.brand, a.url, a, f"{a.platform}: {a.handle}")
    for r in registry.reference_pages:
        add("reference_page", r.brand, r.url, r)
    for r in registry.reference_assets:
        add("reference_asset", r.brand, r.url or f"registry/assets/{r.path}", r, r.kind)
    return tuple(rows)


def provenance(policy_path: Path, registry_path: Path, code_commit: str | None) -> Provenance:
    import yaml

    from brandsentinel.policy import rules
    from brandsentinel.registry.loader import RegistryError, load_registry

    try:
        registry, _ = load_registry(registry_path)
    except RegistryError as e:
        raise ExportError("export_registry_invalid") from e
    raw = policy_path.read_bytes()
    policy = yaml.safe_load(raw.decode("utf-8"))
    version, points = policy["version"], policy.get("points") or {}
    return Provenance(
        policy_version=str(version),
        policy_sha256=hashlib.sha256(raw).hexdigest(),
        rules_sha256=hashlib.sha256(Path(rules.__file__).read_bytes()).hexdigest(),
        registry_digest=hashlib.sha256(registry_path.read_bytes()).hexdigest()[:16],
        package_version=importlib.metadata.version("brandsentinel"),
        code_commit=code_commit,
        registry_rows=registry_rows(registry),
        policy_rows=tuple(
            (r.id, r.kind, int(points[r.id]), r.summary)
            for r in rules.RULES.values()
            if r.id in points
        ),
        threshold_rows=tuple((str(k), int(v)) for k, v in (policy.get("thresholds") or {}).items()),
    )


def _count(value) -> int | None:
    return value if type(value) is int and 0 <= value < 2**53 else None


def _json(text: str) -> dict:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _match(pattern: re.Pattern, value) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _hosts(values) -> list[str]:
    values = values if isinstance(values, list) else []
    return [v for v in (_match(_HOST, x) for x in values[:MAX_PER_CASE]) if v]


def _addresses(values) -> list[str]:
    out = []
    for value in (values if isinstance(values, list) else [])[:MAX_PER_CASE]:
        with contextlib.suppress(ValueError):
            out.append(str(ipaddress.ip_address(value)))
    return out


def _case_discovery(source: sqlite3.Connection) -> list[tuple]:
    """How each case's name was last found: the matcher's hits and, from a sweep, the DNS
    answers. Only codes, registry terms, host names and addresses are taken, each checked."""
    found: dict[int, tuple] = {}
    for case_id, name, at, match_json, context_json in source.execute(
        "SELECT c.id, e.source, e.observed_at, e.match_json, e.context_json"
        " FROM discovery_events e JOIN cases c ON c.candidate_id = e.candidate_id"
        " ORDER BY e.observed_at, e.event_id"
    ):
        context, hits = _json(context_json), _json(match_json).get("hits")
        dns = context.get("dns") if isinstance(context.get("dns"), dict) else {}
        keep = [
            {
                k: h[k][:80]
                for k in ("type", "keyword", "brand", "reason")
                if isinstance(h.get(k), str)
            }
            for h in (hits if isinstance(hits, list) else [])[:MAX_PER_CASE]
            if isinstance(h, dict)
        ]
        answers = {
            "ns": _hosts(dns.get("dns_ns")),
            "a": _addresses(dns.get("dns_a")) + _addresses(dns.get("dns_aaaa")),
        }
        found[case_id] = (
            case_id, name, at, _match(_HOST, context.get("target")),
            _match(_WORD, context.get("fuzzer")), json.dumps(keep), json.dumps(answers),
        )  # fmt: skip
    return list(found.values())


def _derived(source: sqlite3.Connection, prov: Provenance) -> dict[str, list[tuple]]:
    """Rows of the `DERIVED` tables. From stored JSON only counts and times are taken,
    never text: sweep details and gap details may quote error messages."""
    sources: dict[str, list] = {}
    for name, n, first, last in source.execute(
        "SELECT source, COUNT(*), MIN(first_seen), MAX(last_seen) FROM candidate_sources"
        " GROUP BY source"
    ):
        sources[name] = [n, first, last, None]
    for (name,) in source.execute("SELECT DISTINCT source FROM discovery_runs"):
        sources.setdefault(name, [0, None, None, None])
    for name, state in source.execute("SELECT source, state_json FROM source_state"):
        at = _json(state).get("last_message_at")
        if isinstance(at, int | float) and not isinstance(at, bool):
            sources.setdefault(name, [0, None, None, None])[3] = float(at)
    targets, unresolved = [], []
    for name, target, status, started, finished, detail in source.execute(
        "SELECT source, target, status, started_at, finished_at, detail_json FROM discovery_runs"
        " WHERE id IN (SELECT MAX(id) FROM discovery_runs WHERE target IS NOT NULL"
        " GROUP BY source, target) ORDER BY source, target"
    ):
        d = _json(detail)
        counts = tuple(
            _count(d.get(k))
            for k in ("registered", "new_count", "permutations", "absent", "not_checked")
        )
        failed = d.get("unresolved") if isinstance(d.get("unresolved"), dict) else {}
        unresolved += [
            (name, target, host, _match(_WORD, why) or "reason not shown")
            for host, why in sorted(failed.items())[:MAX_UNRESOLVED]
            if _match(_HOST, host)
        ]
        targets.append((name, target, status, started, finished, *counts))
    one = lambda sql: source.execute(sql).fetchone()[0]  # noqa: E731
    return {
        "registry_entries": list(prov.registry_rows),
        "discovery_sources": [(k, *v) for k, v in sorted(sources.items())],
        "discovery_targets": targets,
        "unresolved_names": unresolved,
        "case_discovery": _case_discovery(source),
        "work_counts": source.execute(
            "SELECT stage, status, COUNT(*), MIN(created_at) FROM jobs GROUP BY stage, status"
        ).fetchall(),
        "rechecks": source.execute(
            "SELECT case_id, not_before FROM deferred_jobs WHERE reason = 'recheck'"
            " AND case_id IN (SELECT id FROM cases)"
            " GROUP BY case_id, not_before ORDER BY not_before LIMIT ?",
            (MAX_RECHECKS,),
        ).fetchall(),
        "policy_rules": list(prov.policy_rows),
        "policy_thresholds": list(prov.threshold_rows),
        "coverage_gaps": source.execute(
            "SELECT source, started_at, ended_at FROM coverage_gaps"
            " ORDER BY started_at DESC, id DESC LIMIT ?",
            (MAX_GAPS,),
        ).fetchall(),
        "totals": [
            ("candidates", one("SELECT COUNT(*) FROM candidates")),
            (
                "names_suppressed",
                one(
                    "SELECT COUNT(DISTINCT name) FROM discovery_events WHERE outcome = 'suppressed'"
                ),
            ),
        ],
    }


def _reduce_fact(value_json: str) -> str:
    """Keep only `analysis_round`, with its stored JSON type unchanged."""
    try:
        value = json.loads(value_json)
    except ValueError:
        return "{}"
    if isinstance(value, dict) and "analysis_round" in value:
        return json.dumps({"analysis_round": value["analysis_round"]}, ensure_ascii=True)
    return "{}"


_SELECTS = {
    "cases": "SELECT {cols} FROM cases ORDER BY id",
    "candidates": (
        "SELECT {cols} FROM candidates WHERE id IN (SELECT candidate_id FROM cases) ORDER BY id"
    ),
    "candidate_sources": (
        "SELECT {cols} FROM candidate_sources WHERE candidate_id IN"
        " (SELECT candidate_id FROM cases) ORDER BY candidate_id, source"
    ),
    "scores": (
        "SELECT s.id, s.case_id, s.analysis_round, s.policy_version, s.bundle_schema,"
        " s.bundle_sha256,"
        " CASE WHEN s.id IN (c.score_id, (SELECT MAX(m.id) FROM scores m"
        "  WHERE m.case_id = s.case_id)) THEN s.bundle_json END,"
        " CASE WHEN s.id IN (c.score_id, (SELECT MAX(m.id) FROM scores m"
        "  WHERE m.case_id = s.case_id)) THEN s.result_json END,"
        " s.priority, s.category, s.score, s.created_at"
        " FROM scores s JOIN cases c ON c.id = s.case_id ORDER BY s.id"
    ),
    "labels": "SELECT {cols} FROM labels ORDER BY id",
    "facts": "SELECT {cols} FROM facts WHERE name IN (?, ?) ORDER BY id",
}


def build(
    source: sqlite3.Connection,
    workdir: Path,
    *,
    snapshot_id: str,
    created_at: float,
    mode: str,
    publisher_uid: int,
    prov: Provenance,
    max_snapshot_bytes: int = MAX_SNAPSHOT_BYTES,
    content=None,
) -> dict:
    """Write `workdir/store.sqlite` from `source` in one read transaction and return the
    manifest. `source` is only read. `content`, a hashlib object if given, is updated with
    every row written (not the creation time), so equal digests mean equal data."""
    db = workdir / "store.sqlite"
    dest = sqlite3.connect(db, isolation_level=None)
    counts: dict[str, int] = {}
    try:
        dest.execute("PRAGMA journal_mode = DELETE")
        S.create(dest, created_at)  # executescript: runs outside the copy transaction
        dest.execute("BEGIN")
        source.execute("BEGIN")  # one consistent read for every table
        try:
            version = source.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            if version != S.ENGINE_SCHEMA_VERSION:
                raise ExportError("export_source_schema", f"schema v{version}")
            for table in S.TABLES:
                cols = S.COLUMNS[table]
                sql = _SELECTS[table].format(cols=", ".join(cols))
                params = S.FACT_NAMES if table == "facts" else ()
                insert = _insert(table, cols)
                cur = source.execute(sql, params)
                n = 0
                while rows := cur.fetchmany(BATCH_ROWS):
                    if table == "facts":
                        rows = [(r[0], r[1], r[2], _reduce_fact(r[3])) for r in rows]
                    dest.executemany(insert, rows)
                    if content is not None:
                        content.update(repr((table, rows)).encode())
                    n += len(rows)
                    if n % (BATCH_ROWS * 20) == 0:
                        _check_size(dest, max_snapshot_bytes)
                counts[table] = n
            for table, rows in _derived(source, prov).items():
                dest.executemany(_insert(table, S.DERIVED[table]), rows)
                if content is not None:
                    content.update(repr((table, rows)).encode())
                counts[table] = len(rows)
        finally:
            source.execute("COMMIT")
        dest.execute("COMMIT")
        _check_size(dest, max_snapshot_bytes)
        if dest.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ExportError("export_failed", "integrity_check of the new snapshot failed")
        page_size = dest.execute("PRAGMA page_size").fetchone()[0]
        page_count = dest.execute("PRAGMA page_count").fetchone()[0]
    finally:
        dest.close()
    size = db.stat().st_size
    if size > max_snapshot_bytes:
        raise ExportError("export_snapshot_too_large", f"{size} bytes")
    data = db.read_bytes()
    if data[18:20] != b"\x01\x01":
        raise ExportError("export_failed", "the snapshot header is not rollback-journal")
    return {
        "format": FORMAT,
        "snapshot_id": snapshot_id,
        "created_at": created_at,
        "mode": mode,
        "publisher_uid": publisher_uid,
        "source": {
            "engine_schema_version": S.ENGINE_SCHEMA_VERSION,
            "dashboard_schema_version": S.VERSION,
            "package_version": prov.package_version,
            "code_commit": prov.code_commit,
        },
        "policy": {
            "version": prov.policy_version,
            "policy_sha256": prov.policy_sha256,
            "rules_sha256": prov.rules_sha256,
        },
        "registry": {"digest": prov.registry_digest},
        "counts": counts,
        "db": {
            "file": "store.sqlite",
            "size": size,
            "sha256": hashlib.sha256(data).hexdigest(),
            "page_size": page_size,
            "page_count": page_count,
            "integrity_check": "ok",
        },
        "exporter": {"name": "brandsentinel-dashboard-export", "version": "3"},
    }


def _insert(table: str, cols: tuple[str, ...]) -> str:
    return (
        f"INSERT INTO {table} ({', '.join(cols)})"  # noqa: S608 - fixed names
        f" VALUES ({', '.join('?' * len(cols))})"
    )


def _check_size(dest: sqlite3.Connection, limit: int) -> None:
    pages = dest.execute("PRAGMA page_count").fetchone()[0]
    size = dest.execute("PRAGMA page_size").fetchone()[0]
    if pages * size > limit:
        raise ExportError("export_snapshot_too_large", f"over {limit} bytes")


# --- publication -------------------------------------------------------------------------


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _new_id(now: float) -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now)) + "-" + secrets.token_hex(4)


def _chmod_dir_nofollow(path: str) -> None:
    """chmod a directory through an O_NOFOLLOW descriptor: a link swapped in is refused,
    never followed (Linux has no lchmod)."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _rmtree_owned(path: Path) -> None:
    """Remove a directory this account owns, after restoring write bits on its own
    directories (published snapshots are sealed 0550). Links are never followed."""
    for dirpath, dirnames, _files in os.walk(path, followlinks=False):
        _chmod_dir_nofollow(dirpath)
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                _chmod_dir_nofollow(p)
    shutil.rmtree(path)


def _check_root(root: Path) -> None:
    """The publication root is this account's own real directory, not a link, and the
    work area under it is a real directory: retention never follows a link."""
    st = os.lstat(root)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise ExportError("export_bad_path", "the root must be this account's own directory")
    with contextlib.suppress(FileNotFoundError):
        st = os.lstat(root / ".incoming")
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise ExportError("export_bad_path", ".incoming is not this account's directory")


def _current(root: Path) -> str | None:
    try:
        text = (root / "CURRENT").read_text(encoding="ascii").strip()
    except OSError:
        return None
    return text if SNAPSHOT_ID.fullmatch(text) else None


def recover_and_retain(root: Path, now: float, *, keep_newest: int = KEEP_NEWEST) -> list[str]:
    """Under the lock: remove abandoned work and old snapshots. Never the one CURRENT
    names, never one younger than KEEP_YOUNGER_THAN. Returns what was removed."""
    removed = []
    incoming = root / ".incoming"
    if incoming.is_dir():
        for entry in os.scandir(incoming):
            if not entry.is_symlink() and entry.stat(follow_symlinks=False).st_uid == os.geteuid():
                _rmtree_owned(Path(entry.path)) if entry.is_dir() else os.unlink(entry.path)
                removed.append(f".incoming/{entry.name}")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(root / ".CURRENT.tmp")
        removed.append(".CURRENT.tmp")
    current = _current(root)
    snaps = sorted(
        (
            e
            for e in os.scandir(root)
            if SNAPSHOT_ID.fullmatch(e.name) and e.is_dir(follow_symlinks=False)
        ),
        key=lambda e: e.name,
        reverse=True,
    )
    for i, e in enumerate(snaps):
        st = e.stat(follow_symlinks=False)
        if (
            i < keep_newest
            or e.name == current
            or now - st.st_mtime < KEEP_YOUNGER_THAN
            or st.st_uid != os.geteuid()
        ):
            continue
        _rmtree_owned(Path(e.path))
        removed.append(e.name)
    return removed


def publish(
    root: Path,
    source: sqlite3.Connection,
    *,
    mode: str,
    prov: Provenance,
    now: float | None = None,
    snapshot_id: str | None = None,
    max_snapshot_bytes: int = MAX_SNAPSHOT_BYTES,
    edit_manifest=None,
    publish_current: bool = True,
    skip_if_content: str | None = None,
    content_out: list | None = None,
    _fail_at: str | None = None,
) -> Path | None:
    """Build and publish one snapshot. `_fail_at` is a test hook that raises at a named
    step, to show that interruption leaves CURRENT valid. The content digest of the
    snapshot's rows is appended to `content_out`; when it equals `skip_if_content`, the
    snapshot is discarded unpublished and None is returned (no repeated exports)."""
    now = time.time() if now is None else now
    root.mkdir(mode=0o750, parents=True, exist_ok=True)
    _check_root(root)
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchmod(root_fd, 0o750)  # publisher control dir, group-readable by design
    finally:
        os.close(root_fd)
    lock_fd = os.open(root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EACCES):
                raise ExportError("export_locked", "another export is running") from e
            raise
        recover_and_retain(root, now)
        free = shutil.disk_usage(root).free
        if free < 2 * max_snapshot_bytes:
            raise ExportError("export_no_space", f"{free} bytes free")
        sid = snapshot_id or _new_id(now)
        incoming = root / ".incoming"
        incoming.mkdir(mode=0o700, exist_ok=True)
        work = incoming / sid
        work.mkdir(mode=0o700)
        digest = hashlib.sha256()
        digest.update(repr(prov).encode())  # a new policy, registry or commit is new data
        manifest = build(
            source,
            work,
            snapshot_id=sid,
            created_at=now,
            mode=mode,
            publisher_uid=os.geteuid(),
            prov=prov,
            max_snapshot_bytes=max_snapshot_bytes,
            content=digest,
        )
        if content_out is not None:
            content_out.append(digest.hexdigest())
        if skip_if_content is not None and digest.hexdigest() == skip_if_content:
            _rmtree_owned(work)
            return None
        if edit_manifest:
            edit_manifest(manifest)
        if _fail_at == "manifest":
            raise ExportError("export_failed", "test interruption before the manifest")
        (work / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        for name in ("store.sqlite", "manifest.json"):
            fd = os.open(work / name, os.O_RDONLY | os.O_CLOEXEC)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(work / name, 0o440)
        _fsync_dir(work)
        final = root / sid
        os.rename(work, final)
        os.chmod(final, 0o550)  # noqa: S103 - sealed snapshot, group-readable by design
        _fsync_dir(root)
        if _fail_at == "after_rename":
            raise ExportError("export_failed", "test interruption after the rename")
        if publish_current:
            tmp = root / ".CURRENT.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(sid + "\n")
                f.flush()
                os.fsync(f.fileno())
            if _fail_at == "before_current":
                raise ExportError("export_failed", "test interruption before CURRENT")
            os.replace(tmp, root / "CURRENT")
            _fsync_dir(root)
        return final
    finally:
        os.close(lock_fd)  # releases the lock


def root_placement_ok(root: Path, data_dir: Path) -> bool:
    """The publication root is neither the store, inside it, above it, nor under a
    production path (`/opt/brandsentinel*` included). By path, before anything is created."""
    root, data = Path(os.path.normpath(root)), Path(os.path.normpath(data_dir))
    if root == data or data in root.parents or root in data.parents:
        return False
    if any(root == Path(p) or Path(p) in root.parents for p in PRODUCTION_PATHS):
        return False
    return not (
        len(root.parts) > 2 and root.parts[1] == "opt" and root.parts[2].startswith("brandsentinel")
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m brandsentinel.dashboard.export")
    p.add_argument("--data-dir", required=True, help="absolute path of a closed development store")
    p.add_argument("--root", required=True, help="absolute publication root")
    p.add_argument("--policy", required=True, type=Path, help="the policy file in force")
    p.add_argument("--registry", required=True, type=Path, help="the registry file in force")
    p.add_argument("--code-commit", default=None)
    p.add_argument("--mode", choices=("development", "lab"), default="development")
    a = p.parse_args(argv)
    if not os.path.isabs(a.root) or not os.path.isabs(a.data_dir):
        print("refused: --root and --data-dir must be absolute", file=sys.stderr)
        return ERRORS["export_bad_path"]
    if not root_placement_ok(Path(a.root), Path(a.data_dir)):
        print("refused: --root must be outside the store and production paths", file=sys.stderr)
        return ERRORS["export_bad_path"]
    try:
        source = open_closed_store(a.data_dir)
        try:
            final = publish(
                Path(a.root),
                source,
                mode=a.mode,
                prov=provenance(a.policy, a.registry, a.code_commit),
            )
        finally:
            source.close()
    except ExportError as e:
        print(f"export refused: {e.code}", file=sys.stderr)
        return e.exit_code
    print(f"published {final.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
