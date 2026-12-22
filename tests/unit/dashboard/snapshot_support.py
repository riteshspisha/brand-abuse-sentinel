"""Dashboard test helpers: publish snapshots with the real exporter, and tamper with them.

`make_snapshot` runs `dashboard.export.publish` on a test store's open connection, so the
reader is tested against what the exporter actually writes. Only the dashboard tests load
this module; it is not shared test infrastructure.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def provenance():
    from brandsentinel.dashboard.export import provenance as prov

    return prov(REPO / "config" / "policy.yaml", REPO / "registry" / "lab-overlay.yaml", "00f9823")


def make_snapshot(
    conn: sqlite3.Connection,
    root: Path,
    *,
    mode: str = "development",
    wal_header: bool = False,
    created_at: float | None = None,
    snapshot_id: str | None = None,
    edit_manifest=None,
    publish_current: bool = True,
) -> Path:
    """Publish a snapshot of `conn`'s database under `root`. Returns the snapshot dir."""
    from brandsentinel.dashboard.export import publish

    final = publish(
        root,
        conn,
        mode=mode,
        prov=provenance(),
        now=created_at,
        snapshot_id=snapshot_id,
        edit_manifest=edit_manifest,
        publish_current=publish_current,
    )
    if wal_header:
        writable(final)
        c = sqlite3.connect(final / "store.sqlite", isolation_level=None)
        c.execute("PRAGMA journal_mode = WAL")
        c.close()
        for extra in ("-wal", "-shm"):
            (final / f"store.sqlite{extra}").unlink(missing_ok=True)
        reseal(final)
        refresh_digest(final)
    return final


def writable(path: Path) -> None:
    """Make a published snapshot editable again (tests that tamper, and cleanup)."""
    for p in [path, *path.iterdir()] if path.is_dir() else [path]:
        os.chmod(p, 0o750 if p.is_dir() else 0o640)


def reseal(snapshot_dir: Path) -> None:
    os.chmod(snapshot_dir / "store.sqlite", 0o440)
    os.chmod(snapshot_dir / "manifest.json", 0o440)
    os.chmod(snapshot_dir, 0o550)  # noqa: S103  test permissions, read-only seal or a deliberate fault


def rewrite_manifest(snapshot_dir: Path, edit) -> None:
    writable(snapshot_dir)
    m = json.loads((snapshot_dir / "manifest.json").read_text(encoding="utf-8"))
    edit(m)
    (snapshot_dir / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    reseal(snapshot_dir)


def refresh_digest(snapshot_dir: Path) -> None:
    def edit(m):
        db = snapshot_dir / "store.sqlite"
        m["db"]["size"] = db.stat().st_size
        m["db"]["sha256"] = _sha256(db)
        header = db.read_bytes()[:100]
        if header[:16] == b"SQLite format 3\x00":
            m["db"]["page_size"] = int.from_bytes(header[16:18], "big")
            m["db"]["page_count"] = int.from_bytes(header[28:32], "big")

    rewrite_manifest(snapshot_dir, edit)
