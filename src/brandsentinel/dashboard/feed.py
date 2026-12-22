"""Automatic development dashboard feed (PV5-ISHA, development only).

    python -m brandsentinel.dashboard.feed --data-dir ABS --root ABS \\
        --policy POLICY --registry REGISTRY [--interval 10] [--once]

It watches a development store and publishes a new dashboard snapshot when the store's
data changes, through the same exporter and atomic publication as
`dashboard.export` (`publish`: build under `.incoming/`, seal, rename, replace `CURRENT`).
The served dashboard already swaps in a newly published snapshot (`holder.py`); this
module only decides *when* to publish, and says how it is doing in `<root>/FEED`.

- **Change detection, cheap:** each tick compares the identity (inode, size, mtime) of
  the database and sidecars. Store guards still run when unchanged.
- **Safe reads:** a closed store is read as bytes (`open_closed_store`); a store a
  running pipeline holds open is read by recovering a private DB/WAL copy (`open_live_store`).
  The production store is refused by both paths.
- **No repeated exports:** the digest of the snapshot's rows is compared with the last
  published one; equal data is discarded unpublished.
- **Failures stay visible:** an export error is recorded in `FEED` by its code, the last
  valid snapshot keeps serving, and the next tick tries again.

It discovers nothing and fetches nothing: a snapshot shows what the development store
holds. `FEED` (0640, replaced by rename) holds times and codes only, never store data.
"""

from __future__ import annotations

import argparse
import os
import secrets
import signal
import sys
import threading
import time
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from brandsentinel.dashboard import snapshot as controls
from brandsentinel.dashboard.export import (
    DB_NAME,
    ERRORS,
    ExportError,
    open_store_copy,
    provenance,
    publication_root,
    publish,
    root_placement_ok,
    source_directory,
)
from brandsentinel.dashboard.snapshot import SNAPSHOT_ID

FEED_FILE = "FEED"
FEED_FORMAT = "bs-dashboard-feed/1"
MAX_FEED_BYTES = 4096
DEFAULT_INTERVAL = 10.0


class FeedStatus(BaseModel):
    """What `<root>/FEED` may hold: times, counts and codes, nothing from the store."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    format: str = Field(pattern=r"^bs-dashboard-feed/1$")
    interval: float = Field(ge=1.0, le=3600.0)
    started_at: float
    checked_at: float | None = None
    changed_at: float | None = None  # when the store was last seen to change
    published_at: float | None = None
    snapshot_id: str | None = Field(default=None, pattern=f"^{SNAPSHOT_ID.pattern}$")
    read: str | None = Field(default=None, pattern=r"^(live|closed)$")
    error: str | None = Field(default=None, pattern=r"^[a-z_]{1,40}$")
    error_at: float | None = None
    unchanged: int = Field(default=0, ge=0)  # exports discarded because the data was equal
    stopped_at: float | None = None


def source_token(data_dir: Path) -> tuple:
    """Check classification every tick, even when data bytes are unchanged."""
    with source_directory(data_dir) as directory:
        out = []
        for name in (".", DB_NAME, DB_NAME + "-wal", DB_NAME + "-shm", DB_NAME + "-journal"):
            try:
                st = os.stat(name, dir_fd=directory, follow_symlinks=False)
                out.append((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
            except FileNotFoundError:
                out.append(None)
        return tuple(out)


def write_status(root: Path, status: FeedStatus) -> None:
    with publication_root(root) as directory:
        tmp = ".FEED." + secrets.token_hex(16)
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=directory
        )
        with os.fdopen(fd, "wb") as f:
            f.write(status.model_dump_json().encode())
            f.flush()
            os.fsync(fd)
        os.replace(tmp, FEED_FILE, src_dir_fd=directory, dst_dir_fd=directory)


def read_status(root: str, *, publisher_uid: int, allow_same_owner: bool) -> FeedStatus | None:
    owners = {publisher_uid} | ({os.geteuid()} if allow_same_owner else set())
    try:
        with controls.control_root(root, owners) as directory:
            fd = controls._open_regular(directory, FEED_FILE, "snapshot_missing")
            try:
                st = os.fstat(fd)
                if st.st_uid not in owners or st.st_mode & 0o022:
                    return None
                raw = controls._read_fd(fd, FEED_FILE, MAX_FEED_BYTES, "snapshot_missing")
            finally:
                os.close(fd)
        return FeedStatus.model_validate_json(raw)
    except (OSError, controls.SnapshotError, ValidationError, ValueError):
        return None


class Feed:
    def __init__(
        self,
        data_dir: Path,
        root: Path,
        *,
        policy: Path,
        registry: Path,
        code_commit: str | None = None,
        mode: str = "development",
        interval: float = DEFAULT_INTERVAL,
        clock=time.time,
    ):
        if (
            not data_dir.is_absolute()
            or not root.is_absolute()
            or not root_placement_ok(root, data_dir)
        ):
            raise ExportError("export_bad_path")
        self.data_dir, self.root = data_dir, root
        self.policy, self.registry, self.code_commit = policy, registry, code_commit
        self.mode, self.clock = mode, clock
        self.token: tuple | None = None  # source identity at the last good export
        self.content: str | None = None  # row digest of the last published snapshot
        self.status = FeedStatus(format=FEED_FORMAT, interval=interval, started_at=clock())

    def _set(self, **changes) -> None:
        self.status = self.status.model_copy(update=changes)
        write_status(self.root, self.status)

    def tick(self) -> str:
        """One check: `unchanged`, `published`, `same_data` or an error code."""
        now = self.clock()
        try:
            token = source_token(self.data_dir)
            current = controls.published_id(str(self.root), {os.geteuid()})
            if not current or current != self.status.snapshot_id:
                self.content = self.token = None
            if token == self.token and not self.status.error:
                self._set(checked_at=now)
                return "unchanged"
            source, how = open_store_copy(str(self.data_dir))
            try:
                digests: list[str] = []
                final = publish(
                    self.root,
                    source,
                    mode=self.mode,
                    prov=provenance(self.policy, self.registry, self.code_commit),
                    now=now,
                    skip_if_content=self.content,
                    content_out=digests,
                )
            finally:
                source.close()
        except ExportError as e:
            self._set(checked_at=now, error=e.code, error_at=now)
            return e.code
        except Exception:  # never a traceback or path in FEED: a named code only
            self._set(checked_at=now, error="export_failed", error_at=now)
            return "export_failed"
        self.token, self.content = token, digests[-1] if digests else self.content
        if final is None:
            self._set(checked_at=now, changed_at=now, read=how, error=None,
                      unchanged=self.status.unchanged + 1)  # fmt: skip
            return "same_data"
        self._set(checked_at=now, changed_at=now, published_at=now, snapshot_id=final.name,
                  read=how, error=None)  # fmt: skip
        return "published"

    def stopped(self) -> None:
        self._set(stopped_at=self.clock())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m brandsentinel.dashboard.feed")
    p.add_argument("--data-dir", required=True, help="absolute path of a development store")
    p.add_argument("--root", required=True, help="absolute publication root")
    p.add_argument("--policy", required=True, type=Path, help="the policy file in force")
    p.add_argument("--registry", required=True, type=Path, help="the registry file in force")
    p.add_argument("--code-commit", default=None)
    p.add_argument("--mode", choices=("development", "lab"), default="development")
    p.add_argument("--interval", type=float, default=DEFAULT_INTERVAL, help="seconds, 1-3600")
    p.add_argument("--once", action="store_true", help="one check, then exit")
    a = p.parse_args(argv)
    if os.geteuid() == 0:
        print("refused: the feed does not run as root", file=sys.stderr)
        return ERRORS["export_refused_root"]
    if not os.path.isabs(a.root) or not os.path.isabs(a.data_dir):
        print("refused: --root and --data-dir must be absolute", file=sys.stderr)
        return ERRORS["export_bad_path"]
    if not root_placement_ok(Path(a.root), Path(a.data_dir)):
        print("refused: --root must be outside the store and production paths", file=sys.stderr)
        return ERRORS["export_bad_path"]
    if not 1.0 <= a.interval <= 3600.0:
        print("refused: --interval must be between 1 and 3600 seconds", file=sys.stderr)
        return 2
    root = Path(a.root)
    feed = Feed(Path(a.data_dir), root, policy=a.policy, registry=a.registry,
                code_commit=a.code_commit, mode=a.mode, interval=a.interval)  # fmt: skip
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    print(f"feed: watching the store every {a.interval:g} s; status in {root / FEED_FILE}",
          flush=True)  # fmt: skip
    try:
        while True:
            outcome = feed.tick()
            if outcome not in ("unchanged",):
                print(f"feed: {outcome}", flush=True)
            if a.once or stop.wait(a.interval):
                break
        feed.stopped()
    except (ExportError, OSError):
        print("feed: export_bad_path", file=sys.stderr)
        return ERRORS["export_bad_path"]
    return 0 if not feed.status.error else ERRORS.get(feed.status.error, 1)


if __name__ == "__main__":
    raise SystemExit(main())


# --- what the served dashboard says about the feed -------------------------------------------

STATES = {
    "live": "Updates automatically when the development store changes.",
    "stale": "The dashboard may be behind the latest development data.",
    "error": "The automatic feed could not export the latest data; the last valid snapshot"
    " is shown.",
    "refused": "The newest snapshot was refused; the last valid snapshot is shown.",
    "stopped": "The automatic feed is stopped: data changes only when a snapshot is exported.",
    "manual": "No automatic feed is running: data changes only when a snapshot is exported.",
    "no_snapshot": "No valid snapshot.",
}
NOTE = "No discovery runs from here: this shows what the development store holds."


def describe(
    status: FeedStatus | None,
    *,
    served_id: str | None,
    created_at: float | None,
    refused: str | None,
    now: float,
) -> dict:
    """The `/feed` answer: ids, times, codes and fixed words only, never store data."""
    if served_id is None:
        state = "no_snapshot"
    elif refused:
        state = "refused"
    elif status is None:
        state = "manual"
    elif status.stopped_at is not None and status.stopped_at >= (status.checked_at or 0):
        state = "stopped"
    elif status.checked_at is None or not 0 <= now - status.checked_at <= max(
        3 * status.interval, 30.0
    ):
        state = "stale"
    elif status.error:
        state = "error"
    elif status.snapshot_id and status.snapshot_id != served_id:
        state = "stale"
    else:
        state = "live"
    return {
        "state": state,
        "message": STATES[state],
        "note": NOTE,
        "snapshot_id": served_id,
        "data_as_of": created_at,
        "server_time": now,
        "checked_at": status.checked_at if status else None,
        "published_at": status.published_at if status else None,
        "published_id": status.snapshot_id if status else None,
        "error": (status.error if status else None) or refused,
        "interval": status.interval if status else None,
    }
