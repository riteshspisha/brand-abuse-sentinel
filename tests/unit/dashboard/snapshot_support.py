"""Test-only stand-in for the snapshot exporter (PV5-0 has no exporter).

It follows the publication contract in `brandsentinel/dashboard/snapshot.py`: copy with
the SQLite online backup API, switch the copy to rollback-journal mode, integrity-check,
hash, write the manifest, remove write bits, rename into place, then replace CURRENT.
Only the dashboard tests load this module; it is not shared test infrastructure.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def policy_info() -> dict:
    import yaml

    policy = REPO / "config" / "policy.yaml"
    return {
        "version": str(yaml.safe_load(policy.read_text(encoding="utf-8"))["version"]),
        "policy_sha256": _sha256(policy),
        "rules_sha256": _sha256(REPO / "src" / "brandsentinel" / "policy" / "rules.py"),
    }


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
    root.mkdir(mode=0o750, parents=True, exist_ok=True)
    created = time.time() if created_at is None else created_at
    sid = snapshot_id or (
        time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(created)) + "-" + secrets.token_hex(4)
    )
    incoming = root / ".incoming" / sid
    incoming.mkdir(parents=True)
    db = incoming / "store.sqlite"
    dest = sqlite3.connect(db, isolation_level=None)
    conn.backup(dest)
    if not wal_header:
        mode_now = dest.execute("PRAGMA journal_mode = DELETE").fetchone()[0]
        assert mode_now == "delete"
    integrity = dest.execute("PRAGMA integrity_check").fetchone()[0]
    page_size = dest.execute("PRAGMA page_size").fetchone()[0]
    page_count = dest.execute("PRAGMA page_count").fetchone()[0]
    dest.close()
    for extra in ("-wal", "-shm", "-journal"):
        assert not (incoming / f"store.sqlite{extra}").exists()
    header = db.read_bytes()[18:20]
    assert header == (b"\x02\x02" if wal_header else b"\x01\x01"), header
    manifest = {
        "format": "bs-snapshot/1",
        "snapshot_id": sid,
        "created_at": created,
        "mode": mode,
        "source": {
            "schema_version": conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[
                0
            ],
            "package_version": "0.2.1",
            "code_commit": "00f9823",
        },
        "policy": policy_info(),
        "registry": {"digest": _sha256(REPO / "registry" / "lab-overlay.yaml")[:16]},
        "db": {
            "file": "store.sqlite",
            "size": db.stat().st_size,
            "sha256": _sha256(db),
            "page_size": page_size,
            "page_count": page_count,
            "integrity_check": integrity,
        },
        "exporter": {"name": "test-make-snapshot", "version": "1"},
    }
    if edit_manifest:
        edit_manifest(manifest)
    (incoming / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for f in ("store.sqlite", "manifest.json"):
        os.chmod(incoming / f, 0o440)
    final = root / sid
    # A directory needs its own write bit to be renamed (its ".." entry changes), so the
    # directory is sealed after the rename and before CURRENT names it.
    os.rename(incoming, final)
    os.chmod(final, 0o550)  # noqa: S103  test permissions, read-only seal or a deliberate fault
    if publish_current:
        tmp = root / ".CURRENT.tmp"
        tmp.write_text(sid + "\n", encoding="ascii")
        os.replace(tmp, root / "CURRENT")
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
