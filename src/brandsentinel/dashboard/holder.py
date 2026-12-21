"""The served dashboard's snapshot holder (PV5-1).

One validated snapshot is held at a time, as an in-memory SQLite database (PV5-0's
reader). The rule: **`current` is read only while holding the lock.** A request builds
its view model under the lock and renders outside it. A refresh opens and fully validates
the new snapshot *outside* the lock, then swaps it in under the lock and closes the old
one at once: nothing else can still be using it.

If the newest published snapshot is refused, the last valid one keeps serving, and
`attention` names the refusal and the age of what is shown. Snapshots are never mixed.
With no valid snapshot, `current` is None and every page shows the named error.

Peak memory is two snapshots during a refresh (about 2.5x each, measured in PV5-0), plus
the Queue and Overview models built once per snapshot (bounded by `max_cases`).
"""

from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import dataclass

from brandsentinel.dashboard import insight, overview, pages
from brandsentinel.dashboard.config import DashboardConfig
from brandsentinel.dashboard.snapshot import SNAPSHOT_ID, Snapshot, SnapshotError, open_snapshot
from brandsentinel.dashboard.views import QueueView, queue_view


@dataclass
class Loaded:
    snapshot: Snapshot
    queue: QueueView  # built once: the snapshot never changes
    overview: overview.Overview
    pages: pages.Pages | None = None

    @property
    def facets(self) -> dict:
        """case id -> (what was seen, brand ids), for the Queue filters."""
        brands = {f.case_id: f.brands for f in self.overview.facts}
        seen = self.pages.items if self.pages else {}
        return {cid: (i.x.seen.code, brands.get(cid, ())) for cid, i in seen.items()}

    @property
    def snapshot_id(self) -> str:
        return self.snapshot.manifest.snapshot_id


class SnapshotHolder:
    def __init__(self, config: DashboardConfig, *, opener=open_snapshot):
        self.config = config
        self._opener = opener
        self.lock = threading.Lock()
        self.current: Loaded | None = None
        self.error: str | None = None  # code of the latest refusal, if any
        self._refreshing = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- loading ---------------------------------------------------------------------------

    def _published_id(self) -> str | None:
        from pathlib import Path

        try:
            text = (Path(self.config.snapshot_root) / "CURRENT").read_text(encoding="ascii")
        except OSError:
            return None
        text = text.strip()
        return text if SNAPSHOT_ID.fullmatch(text) else None

    def refresh(self) -> bool:
        """Load the published snapshot if it differs from the current one. Returns True
        when a new snapshot was swapped in. Only one refresh runs at a time."""
        if not self._refreshing.acquire(blocking=False):
            return False
        try:
            with self.lock:
                have = self.current.snapshot_id if self.current else None
            if have is not None and self._published_id() == have:
                with self.lock:
                    self.error = None  # CURRENT names what is shown: no refusal to report
                return False
            try:
                snap = self._opener(
                    self.config.snapshot_root,
                    publisher_uid=self.config.publisher_uid,
                    allow_same_owner=self.config.development,
                    max_db_bytes=self.config.max_snapshot_bytes,
                    max_cases=self.config.max_cases,
                )
            except SnapshotError as e:
                with self.lock:
                    self.error = e.code
                return False
            try:
                queue = queue_view(snap)
                found = insight.build(snap)
                over = overview.build(snap, queue, found)
                loaded = Loaded(snap, queue, over, pages.build(snap, queue, over, found))
            except Exception:  # a view that cannot be built: refuse the snapshot
                with contextlib.suppress(Exception):
                    snap.close()
                with self.lock:
                    self.error = "snapshot_unreadable_row"
                return False
            with self.lock:
                old, self.current, self.error = self.current, loaded, None
            if old is not None:
                with contextlib.suppress(SnapshotError):
                    old.snapshot.close()
            return True
        finally:
            self._refreshing.release()

    def attention(self) -> str:
        """Call with the lock held."""
        if self.error and self.current:
            return (
                f"The newest published snapshot was refused ({self.error}). Showing the last"
                f" valid snapshot, {self.current.snapshot_id}."
            )
        return ""

    # -- background refresh ------------------------------------------------------------------

    def start(self) -> None:
        self.refresh()
        self._thread = threading.Thread(target=self._run, name="snapshot-refresh", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.config.refresh_seconds):
            with contextlib.suppress(Exception):
                self.refresh()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        with self.lock:
            old, self.current = self.current, None
        if old is not None:
            with contextlib.suppress(SnapshotError):
                old.snapshot.close()

    def age_seconds(self) -> float | None:
        with self.lock:
            return time.time() - self.current.snapshot.manifest.created_at if self.current else None
