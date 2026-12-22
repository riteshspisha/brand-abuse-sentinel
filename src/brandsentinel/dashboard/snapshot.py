"""The snapshot boundary: open a published store snapshot read-only, or refuse.

Opening a file read-only says nothing about who made it, whether it is complete or
whether it still changes. This module supplies those guarantees and refuses, with a
named error, on any failure. It never opens the live store, never loads a `Config`
and never falls back to another snapshot.

Layout written by the exporter (`dashboard/export.py`):

    <root>/CURRENT                  one line: the snapshot id (replaced atomically)
    <root>/<id>/manifest.json       0440, `bs-dashboard-snapshot/1`
    <root>/<id>/store.sqlite        0440, single-file, rollback-journal header

Every path step is opened with `O_NOFOLLOW` from `/` and every later access goes through
directory file descriptors. The database bytes are read once from one descriptor,
hashed, and handed to SQLite with `deserialize`: SQLite queries exactly the bytes that
matched the manifest, and nothing on disk can change them afterwards. The final `fstat`
comparison reports whether the published file changed while it was in use.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import re
import sqlite3
import stat
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from brandsentinel.dashboard import schema_dashboard_v3 as schema
from brandsentinel.evidence.bundle import EvidenceBundle
from brandsentinel.policy.scorer import PolicyResult
from brandsentinel.store.identity import MARKER_NAME

FORMAT = "bs-dashboard-snapshot/1"
DB_FILE = "store.sqlite"
MANIFEST_FILE = "manifest.json"
CURRENT_FILE = "CURRENT"
SNAPSHOT_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
MAX_CURRENT_BYTES = 64
MAX_MANIFEST_BYTES = 64 * 1024
SQLITE_MAGIC = b"SQLite format 3\x00"
# Paths that hold production state. A snapshot root under any of them is refused.
PRODUCTION_PATHS = (
    "/var/lib/brandsentinel",
    "/var/backups/brandsentinel",
    "/etc/brandsentinel",
)
PRODUCTION_PREFIX_UNDER_OPT = "brandsentinel"  # /opt/brandsentinel*
# Largest value and statement the readers may handle (bundles are bounded by the engine).
MAX_VALUE_BYTES = 64 * 1024 * 1024
# The snapshot is held in memory (deserialized). Larger snapshots are refused, by name.
MAX_DB_BYTES = 128 * 1024 * 1024  # provisional PV5-1 cap (plan §3)
MAX_CASES = 50_000  # every case summary is materialized once per snapshot
MAX_SQL_BYTES = 1024 * 1024

# Stable exit codes for each refusal (the preview exits with them; docs list them).
ERRORS: dict[str, int] = {
    "snapshot_live_path": 10,
    "snapshot_linked": 11,
    "snapshot_missing": 12,
    "snapshot_vanished": 13,
    "snapshot_is_store": 14,
    "snapshot_writable": 15,
    "snapshot_not_single_file": 16,
    "manifest_invalid": 17,
    "snapshot_digest_mismatch": 18,
    "snapshot_open_failed": 19,
    "snapshot_schema_unsupported": 20,
    "snapshot_structure_unexpected": 21,
    "snapshot_integrity_failed": 22,
    "snapshot_unreadable_row": 23,
    "snapshot_changed": 24,
    "snapshot_unexpected_file": 25,
    "snapshot_too_large": 26,
    "snapshot_publisher_untrusted": 27,
}


class SnapshotError(Exception):
    """A refusal. `code` is stable; the message never quotes snapshot content."""

    def __init__(self, code: str, detail: str = ""):
        if code not in ERRORS:
            raise ValueError(f"unknown snapshot error code {code!r}")
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail

    @property
    def exit_code(self) -> int:
        return ERRORS[self.code]


# --- manifest -------------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class SourceInfo(_Strict):
    engine_schema_version: int
    dashboard_schema_version: int
    package_version: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+-]+$")
    code_commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{7,64}$")


class PolicyInfo(_Strict):
    version: str = Field(min_length=1, max_length=64)
    policy_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rules_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class RegistryInfo(_Strict):
    digest: str = Field(pattern=r"^[0-9a-f]{16,64}$")


class DbInfo(_Strict):
    file: Literal["store.sqlite"]
    size: int = Field(gt=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    page_size: int = Field(gt=0)
    page_count: int = Field(gt=0)
    integrity_check: Literal["ok"]


class ExporterInfo(_Strict):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    version: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+-]+$")


class Manifest(_Strict):
    format: Literal["bs-dashboard-snapshot/1"]
    snapshot_id: str = Field(pattern=SNAPSHOT_ID.pattern)
    created_at: float = Field(gt=0)
    mode: Literal["production", "lab", "development"]
    publisher_uid: int = Field(ge=0)
    source: SourceInfo
    policy: PolicyInfo
    registry: RegistryInfo
    counts: dict[str, int]
    db: DbInfo
    exporter: ExporterInfo


# --- authorizers ----------------------------------------------------------------------------

_OK, _DENY = sqlite3.SQLITE_OK, sqlite3.SQLITE_DENY

# Phase 1: the structure, schema-version and integrity checks.
_PHASE1_READ = frozenset({"sqlite_master", "sqlite_schema", "dashboard_schema"})
_PHASE1_PRAGMA = frozenset({"quick_check"})
# Phase 2: what the triage readers and the pre-pass use, and nothing else. A test records
# every callback the readers make and compares it with these sets.
PHASE2_READ = frozenset(schema.COLUMNS) | frozenset(schema.DERIVED)
PHASE2_FUNCTIONS = frozenset({"group_concat", "json_extract", "max"})


# SQLite also reports a table-level READ with an empty column and no database name (seen
# with 3.53 for `SELECT MAX(version) FROM schema_migrations`). The table must still be in
# the allowlist; attached databases cannot exist (ATTACH is denied, the limit is 0).
_MAIN = frozenset({"main", None})


def _phase1(action, arg1, arg2, db, _trigger):
    if action == sqlite3.SQLITE_SELECT:
        return _OK
    if action == sqlite3.SQLITE_READ and db in _MAIN and arg1 in _PHASE1_READ:
        return _OK
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() == "max":
        return _OK
    if action == sqlite3.SQLITE_PRAGMA and (arg1 or "").lower() in _PHASE1_PRAGMA:
        return _OK
    return _DENY


def phase2_authorizer(action, arg1, arg2, db, _trigger):
    if action == sqlite3.SQLITE_SELECT:
        return _OK
    if action == sqlite3.SQLITE_READ and db in _MAIN and arg1 in PHASE2_READ:
        return _OK
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in PHASE2_FUNCTIONS:
        return _OK
    return _DENY


# --- the open snapshot ----------------------------------------------------------------------


def _identity(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


@dataclass
class Snapshot:
    conn: sqlite3.Connection
    manifest: Manifest
    # Case ids whose stored decision cannot be read by this version, with the reason.
    unreadable: dict[int, str] = field(default_factory=dict)
    same_owner_allowed: bool = False
    _db_fd: int = -1
    _db_identity: tuple = ()
    _dir_fds: list[int] = field(default_factory=list)

    def verify_unchanged(self) -> None:
        """Refuse if the database file changed since it was hashed (check 16)."""
        if _identity(os.fstat(self._db_fd)) != self._db_identity:
            raise SnapshotError("snapshot_changed", "the database file changed after it was hashed")

    def close(self) -> None:
        """Verify the file is unchanged, then release everything. Raises on a change."""
        try:
            if self._db_fd >= 0:
                self.verify_unchanged()
        finally:
            self.conn.close()
            for fd in [self._db_fd, *self._dir_fds]:
                if fd >= 0:
                    os.close(fd)
            self._db_fd = -1
            self._dir_fds = []

    def __enter__(self) -> Snapshot:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# --- path checks ----------------------------------------------------------------------------

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _production_identities() -> set[tuple[int, int]]:
    out = set()
    candidates = list(PRODUCTION_PATHS)
    with contextlib.suppress(OSError):
        candidates += [
            os.path.join("/opt", n)
            for n in os.listdir("/opt")
            if n.startswith(PRODUCTION_PREFIX_UNDER_OPT)
        ]
    for p in candidates:
        try:
            st = os.stat(p)
        except OSError:
            continue
        out.add((st.st_dev, st.st_ino))
    return out


def _has_entry(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as e:
        raise SnapshotError(
            "snapshot_live_path", f"cannot check for a store marker ({e.errno})"
        ) from e
    return True


def _has_acl(fd: int) -> bool:
    for name in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.getxattr(fd, name)
        except OSError as e:
            if e.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                continue
            raise
        return True
    return False


def _walk_to_root(root: str, *, create: bool = False) -> tuple[int, list[int], set[int]]:
    """Open `root` one component at a time from `/`, refusing links, production paths,
    marker-holding ancestors and ancestors that other accounts could replace. Returns
    the root's fd, every fd opened (pinned until close) and the ancestors' owners."""
    if not os.path.isabs(root):
        raise SnapshotError("snapshot_live_path", "the snapshot root must be an absolute path")
    parts = [p for p in root.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise SnapshotError("snapshot_live_path", "the snapshot root must not contain . or ..")
    if not parts:
        raise SnapshotError("snapshot_live_path", "the snapshot root must not be /")
    production = _production_identities()
    owners: set[int] = set()
    fds: list[int] = []
    fd = os.open("/", _DIR_FLAGS)
    fds.append(fd)
    try:
        for i, name in enumerate(parts):
            parent = fd
            try:
                if create:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(name, 0o750, dir_fd=parent)
                fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
            except FileNotFoundError as e:
                raise SnapshotError("snapshot_missing", "the snapshot root does not exist") from e
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SnapshotError(
                        "snapshot_linked", f"path component {i + 1} is a link or not a directory"
                    ) from e
                raise SnapshotError("snapshot_missing", f"cannot open the root ({e.errno})") from e
            fds.append(fd)
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) in production:
                raise SnapshotError("snapshot_live_path", "the root is inside a production path")
            if _has_entry(fd, MARKER_NAME):
                raise SnapshotError("snapshot_live_path", "an ancestor holds a store marker")
            if i < len(parts) - 1:
                _check_ancestor(st)
            # Even an error heartbeat must stay outside an unmarked development
            # store, including when its input path was an alias we just refused.
            if create and _has_entry(fd, "brandsentinel.db"):
                raise SnapshotError("snapshot_live_path", "publication inside a store")
            if create and st.st_uid not in (0, os.geteuid()):
                raise SnapshotError("snapshot_linked", "untrusted publisher ancestor")
            owners.add(st.st_uid)  # the root included
        return fd, fds, owners
    except BaseException:
        for f in fds:
            os.close(f)
        raise


@contextlib.contextmanager
def control_root(root: str, owners: set[int], *, create: bool = False):
    """Pin the validated control directory for pointer and heartbeat operations."""
    fd, fds, ancestors = _walk_to_root(root, create=create)
    try:
        st = os.fstat(fd)
        if st.st_uid not in owners or not ancestors <= owners | {0} or st.st_mode & 0o022:
            raise SnapshotError("snapshot_linked", "unsafe control directory")
        yield fd
    finally:
        for opened in fds:
            os.close(opened)


def published_id(root: str, owners: set[int]) -> str | None:
    try:
        with control_root(root, owners) as fd:
            sid, owner = _read_current(fd)
            return sid if owner in owners else None
    except (OSError, SnapshotError):
        return None


def _check_ancestor(st: os.stat_result) -> None:
    """An ancestor that another account can write into could swap the path below it,
    unless it is a root-owned sticky directory such as /tmp."""
    writable_by_others = st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    if not writable_by_others:
        return
    if st.st_uid == 0 and st.st_mode & stat.S_ISVTX:
        return
    raise SnapshotError("snapshot_linked", "an ancestor directory is writable by other accounts")


def _open_regular(dir_fd: int, name: str, missing_code: str) -> int:
    """Open one regular, single-link file in `dir_fd` without following links."""
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError as e:
        raise SnapshotError(missing_code, f"{name} is missing") from e
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise SnapshotError("snapshot_linked", f"{name} is a link") from e
        raise SnapshotError(missing_code, f"cannot open {name} ({e.errno})") from e
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise SnapshotError("snapshot_linked", f"{name} is not a single-link regular file")
    return fd


def _read_fd(fd: int, name: str, limit: int, code: str) -> bytes:
    if os.fstat(fd).st_size > limit:
        raise SnapshotError(code, f"{name} is larger than {limit} bytes")
    data = os.pread(fd, limit + 1, 0)
    if len(data) > limit:
        raise SnapshotError(code, f"{name} is larger than {limit} bytes")
    return data


def _read_current(root_fd: int) -> tuple[str, int]:
    """Return the id CURRENT names and CURRENT's owner. CURRENT may not be writable by
    the group or others (the exporter replaces it by rename)."""
    fd = _open_regular(root_fd, CURRENT_FILE, "snapshot_missing")
    try:
        st = os.fstat(fd)
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SnapshotError("snapshot_writable", "CURRENT is writable by other accounts")
        data = _read_fd(fd, CURRENT_FILE, MAX_CURRENT_BYTES, "snapshot_missing")
        owner = st.st_uid
    finally:
        os.close(fd)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as e:
        raise SnapshotError("snapshot_missing", "CURRENT is not ASCII") from e
    if text.endswith("\n"):
        text = text[:-1]
    if not SNAPSHOT_ID.fullmatch(text):
        raise SnapshotError("snapshot_missing", "CURRENT does not hold one valid snapshot id")
    return text, owner


def _check_not_writable(fd: int, what: str, *, allow_owner_write: bool, same_owner: bool) -> None:
    st = os.fstat(fd)
    if not same_owner and st.st_uid == os.geteuid():
        raise SnapshotError(
            "snapshot_writable", f"{what} is owned by this account; it must belong to the exporter"
        )
    forbidden = stat.S_IWGRP | stat.S_IWOTH
    if not allow_owner_write:
        forbidden |= stat.S_IWUSR
    if st.st_mode & forbidden:
        raise SnapshotError("snapshot_writable", f"{what} has a write permission bit")
    try:
        acl = _has_acl(fd)
    except OSError as e:
        raise SnapshotError("snapshot_writable", f"cannot read the ACL of {what}") from e
    if acl:
        raise SnapshotError("snapshot_writable", f"{what} has a POSIX ACL")


def _read_all(fd: int, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = os.pread(fd, min(1 << 20, size - len(buf)), len(buf))
        if not chunk:
            break
        buf += chunk
    if os.pread(fd, 1, len(buf)):
        buf += b"\0"  # the file grew while it was read: the size check below fails
    return bytes(buf)


# --- open -----------------------------------------------------------------------------------


def open_snapshot(
    root: str,
    *,
    publisher_uid: int | None = None,
    allow_same_owner: bool = False,
    max_db_bytes: int = MAX_DB_BYTES,
    max_cases: int = MAX_CASES,
) -> Snapshot:
    """Validate and open the snapshot that `<root>/CURRENT` names, or raise SnapshotError.

    `publisher_uid` is the trusted publisher account (from the root-owned dashboard
    configuration): every published file must belong to it and the manifest must name it.
    `allow_same_owner` is for development only: it relaxes the rule that the snapshot
    belongs to another account, and only for a manifest in `development` mode; the
    publisher is then this account."""
    try:
        root_fd, fds, ancestor_owners = _walk_to_root(str(root))
    except OSError as e:
        raise SnapshotError("snapshot_open_failed", f"system error {e.errno}") from e
    db_fd = -1
    conn = None
    try:
        # Check 3: CURRENT and the directory it names.
        snapshot_id, current_owner = _read_current(root_fd)
        try:
            dir_fd = os.open(snapshot_id, _DIR_FLAGS, dir_fd=root_fd)
        except FileNotFoundError as e:
            raise SnapshotError("snapshot_vanished", "the directory CURRENT names is gone") from e
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SnapshotError("snapshot_linked", "the snapshot directory is a link") from e
            raise SnapshotError("snapshot_vanished", f"cannot open the snapshot ({e.errno})") from e
        fds.append(dir_fd)

        # Check 4 and 6: no store marker; exactly the two expected files.
        entries = set(os.listdir(dir_fd))
        if MARKER_NAME in entries:
            raise SnapshotError("snapshot_is_store", "the snapshot directory holds a store marker")
        if any(e.endswith(("-wal", "-shm", "-journal")) for e in entries):
            raise SnapshotError("snapshot_not_single_file", "a -wal, -shm or -journal file exists")
        if entries != {DB_FILE, MANIFEST_FILE}:
            raise SnapshotError(
                "snapshot_unexpected_file", "the snapshot directory must hold exactly two files"
            )

        # Check 7: the manifest, read from the descriptor whose permissions are checked.
        mfd = _open_regular(dir_fd, MANIFEST_FILE, "manifest_invalid")
        fds.append(mfd)
        raw = _read_fd(mfd, MANIFEST_FILE, MAX_MANIFEST_BYTES, "manifest_invalid")
        try:
            manifest = Manifest.model_validate_json(raw)
        except (ValueError, ValidationError) as e:
            raise SnapshotError("manifest_invalid", f"the manifest does not match {FORMAT}") from e
        if manifest.snapshot_id != snapshot_id:
            raise SnapshotError("manifest_invalid", "the manifest's id differs from CURRENT")
        same_owner = allow_same_owner and manifest.mode == "development"
        if allow_same_owner and not same_owner:
            raise SnapshotError(
                "snapshot_writable", "--allow-same-owner applies only to development snapshots"
            )
        trusted = os.geteuid() if same_owner and publisher_uid is None else publisher_uid
        if trusted is None:
            raise SnapshotError("snapshot_publisher_untrusted", "no trusted publisher configured")
        if manifest.publisher_uid != trusted:
            raise SnapshotError(
                "snapshot_publisher_untrusted", "the manifest names another publisher"
            )
        if manifest.counts.get("cases", 0) > max_cases:
            raise SnapshotError("snapshot_too_large", f"more than {max_cases} cases")

        # Check 8: open the database once; everything below uses this descriptor.
        db_fd = _open_regular(dir_fd, DB_FILE, "snapshot_vanished")
        st = os.fstat(db_fd)

        # Check 5: ownership and write permissions (root, directory, both files).
        _check_not_writable(
            root_fd, "the snapshot root", allow_owner_write=True, same_owner=same_owner
        )
        _check_not_writable(
            dir_fd, "the snapshot directory", allow_owner_write=False, same_owner=same_owner
        )
        _check_not_writable(
            db_fd, "the database file", allow_owner_write=False, same_owner=same_owner
        )
        _check_not_writable(mfd, "the manifest", allow_owner_write=False, same_owner=same_owner)
        # Defence in depth (by name, after the O_NOFOLLOW opens above).
        for path_fd, name in ((dir_fd, DB_FILE), (dir_fd, MANIFEST_FILE)):
            if os.access(name, os.W_OK, dir_fd=path_fd, follow_symlinks=False):
                raise SnapshotError("snapshot_writable", f"{name} is writable by this account")

        # One owner for the root, the snapshot directory and both files; every ancestor
        # belongs to root or to that owner, so no third account can rename a directory on
        # the path or rewrite CURRENT.
        owner = st.st_uid
        if {os.fstat(f).st_uid for f in (root_fd, dir_fd, mfd)} | {current_owner} != {owner}:
            raise SnapshotError("snapshot_writable", "the snapshot files have different owners")
        if owner != trusted:
            raise SnapshotError(
                "snapshot_publisher_untrusted", "the files belong to another account"
            )
        if not ancestor_owners <= {0, owner}:
            raise SnapshotError(
                "snapshot_linked", "a directory on the path belongs to another account"
            )

        if st.st_size > max_db_bytes:
            raise SnapshotError("snapshot_too_large", f"larger than {max_db_bytes} bytes")
        identity = _identity(st)
        data = _read_all(db_fd, st.st_size)
        if len(data) != manifest.db.size or len(data) != st.st_size:
            raise SnapshotError(
                "snapshot_digest_mismatch", "the database size differs from the manifest"
            )
        if hashlib.sha256(data).hexdigest() != manifest.db.sha256:
            raise SnapshotError(
                "snapshot_digest_mismatch", "the database sha256 differs from the manifest"
            )

        # Check 9: a single-file database (rollback journal, not WAL), as the manifest says.
        if data[:16] != SQLITE_MAGIC:
            raise SnapshotError("snapshot_not_single_file", "not an SQLite database")
        if data[18:20] != b"\x01\x01":
            raise SnapshotError("snapshot_not_single_file", "the database header is in WAL mode")
        page_size = int.from_bytes(data[16:18], "big")
        page_size = 65536 if page_size == 1 else page_size
        if (page_size, int.from_bytes(data[28:32], "big")) != (
            manifest.db.page_size,
            manifest.db.page_count,
        ):
            raise SnapshotError("manifest_invalid", "page size or count differs from the header")

        # Check 10: SQLite gets exactly the hashed bytes (an in-memory copy), hardened,
        # under the phase-1 authorizer. Nothing on disk is opened by SQLite.
        try:
            conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
            conn.deserialize(data)
            del data
            conn.execute("PRAGMA query_only = ON")
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES)
            conn.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, MAX_SQL_BYTES)
            conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            conn.set_authorizer(_phase1)
        except sqlite3.Error as e:
            raise SnapshotError("snapshot_open_failed", type(e).__name__) from e

        # Check 11: schema version.
        try:
            rows = conn.execute(
                "SELECT version, engine_schema_version FROM dashboard_schema"
            ).fetchall()
        except sqlite3.DatabaseError as e:
            raise SnapshotError("snapshot_schema_unsupported", type(e).__name__) from e
        expected = (schema.VERSION, schema.ENGINE_SCHEMA_VERSION)
        declared = (
            manifest.source.dashboard_schema_version,
            manifest.source.engine_schema_version,
        )
        if rows != [expected] or declared != expected:
            raise SnapshotError("snapshot_schema_unsupported", "dashboard schema version")
        # Check 12: the exact reduced structure.
        try:
            structure = schema.structure_sha256(conn)
        except sqlite3.DatabaseError as e:
            raise SnapshotError("snapshot_structure_unexpected", type(e).__name__) from e
        if structure != schema.STRUCTURE_SHA256:
            raise SnapshotError("snapshot_structure_unexpected", "differs from the reduced schema")
        # Check 13: integrity.
        try:
            rows = conn.execute("PRAGMA quick_check").fetchall()
        except sqlite3.DatabaseError as e:
            raise SnapshotError("snapshot_integrity_failed", type(e).__name__) from e
        if rows != [("ok",)]:
            raise SnapshotError("snapshot_integrity_failed", "quick_check did not return ok")

        # Check 15 (before the pre-pass, which reads under the same rules as the readers).
        conn.set_authorizer(phase2_authorizer)
        unreadable = _prepass(conn, manifest.counts)

        return Snapshot(
            conn=conn,
            manifest=manifest,
            unreadable=unreadable,
            same_owner_allowed=same_owner,
            _db_fd=db_fd,
            _db_identity=identity,
            _dir_fds=fds,
        )
    except BaseException as exc:
        if conn is not None:
            conn.close()
        if db_fd >= 0:
            os.close(db_fd)
        for f in fds:
            with contextlib.suppress(OSError):
                os.close(f)
        if isinstance(exc, OSError):
            raise SnapshotError("snapshot_open_failed", f"system error {exc.errno}") from exc
        raise


def _prepass(conn: sqlite3.Connection, counts: dict[str, int]) -> dict[int, str]:
    """Check 14, streamed one row at a time. Each case's `score_id` must name its latest
    score row (the Queue reads one, the case page the other), and that row must carry a
    readable bundle and result. Every other score row must carry neither (the reduced
    export keeps evidence only for the current row). Failures are recorded per case and
    never hide the other cases. The `cases` and `scores` row counts must equal the
    manifest's; the other tables' counts are recorded only (the sha256 binds the whole file)."""
    unreadable: dict[int, str] = {}
    try:
        current: dict[int, int | None] = {}
        for case_id, score_id in conn.execute("SELECT id, score_id FROM cases ORDER BY id"):
            current[case_id] = score_id
        if len(current) != counts.get("cases"):
            raise SnapshotError("manifest_invalid", "the case count differs from the manifest")
        latest: dict[int, int] = {}
        n = 0
        for score_id, case_id, result_json, bundle_json in conn.execute(
            "SELECT id, case_id, result_json, bundle_json FROM scores ORDER BY id"
        ):
            n += 1
            latest[case_id] = score_id
            carries = result_json is not None or bundle_json is not None
            if not carries:
                continue
            try:
                PolicyResult.model_validate_json(result_json)
                EvidenceBundle.model_validate_json(bundle_json)
            except (ValidationError, ValueError, TypeError):
                unreadable.setdefault(
                    case_id, f"score row {score_id} cannot be read by this version"
                )
            if score_id != current.get(case_id):
                # Allowed only on the latest row (checked below, once it is known).
                unreadable.setdefault(case_id, "_carries_" + str(score_id))
        if n != counts.get("scores"):
            raise SnapshotError("manifest_invalid", "the score count differs from the manifest")
        for case_id, reason in list(unreadable.items()):
            if reason.startswith("_carries_"):
                if int(reason[9:]) == latest.get(case_id):
                    unreadable[case_id] = "the case's current score is not its latest score row"
                else:
                    unreadable[case_id] = "a historical score row carries evidence"
        for case_id, score_id in current.items():
            if score_id != latest.get(case_id):
                unreadable.setdefault(
                    case_id, "the case's current score is not its latest score row"
                )
    except sqlite3.DatabaseError as e:
        raise SnapshotError("snapshot_unreadable_row", type(e).__name__) from e
    return unreadable
