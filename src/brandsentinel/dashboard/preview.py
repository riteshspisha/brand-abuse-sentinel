"""Development preview: render every analyst page and case page of a snapshot to static files.

    python -m brandsentinel.dashboard.preview --snapshot-root ROOT --out DIR [--allow-same-owner]

It opens no store and loads no configuration: it reads only the published snapshot under
ROOT (see `snapshot.py`) and writes only the new directory DIR (it refuses one that
exists). Output is flat: `index.html` (the Queue), the other analyst pages, `case-N.html`
and `static/fonts/`, files 0600.
Open `DIR/index.html` in a browser; the pages make no network requests. If the snapshot
is refused, DIR holds only `index.html` with the named error, and the exit code is the
error's code (`snapshot.ERRORS`).
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from importlib import resources
from pathlib import Path

from brandsentinel.dashboard import insight, overview
from brandsentinel.dashboard import pages as P
from brandsentinel.dashboard import render as R
from brandsentinel.dashboard.render import (
    FONT_FILES,
    StaticLinks,
    render_case,
    render_error,
    render_overview,
    render_queue,
)
from brandsentinel.dashboard.snapshot import ERRORS, SnapshotError, open_snapshot
from brandsentinel.dashboard.views import case_ids, case_view, queue_view

EXIT_USAGE = 2


def _write(out: Path, name: str, data: bytes) -> None:
    path = out / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def build(root: str, out: Path, *, allow_same_owner: bool = False, now: float | None = None) -> int:
    """Write the preview into `out` (which must not exist). Returns the exit code."""
    out.mkdir(mode=0o700)
    links = StaticLinks()
    try:
        snap = open_snapshot(root, allow_same_owner=allow_same_owner)
    except SnapshotError as e:
        _write(out, "index.html", render_error(e.code, links).encode("utf-8"))
        return e.exit_code
    try:
        q = queue_view(snap, now)
        found = insight.build(snap)
        base = overview.build(snap, q, found)
        over = overview.select(base, "", created_at=snap.manifest.created_at)
        p = P.build(snap, q, base, found)
        x = {cid: i.x for cid, i in p.items.items()}
        pages = {
            "index.html": render_queue(q, links, x=x),
            links.overview(): render_overview(over, links),
            links.today(): R.render_today(p.today, q.info, links),
            links.home(): R.render_home(links),
            links.health(): R.render_health(p.health, q.info, links),
            links.watchlist(): R.render_watchlist(p.watch, q.info, links),
            links.lookup(): R.render_lookup(None, p.pivots, q.info, links),
            links.knowledge(): R.render_knowledge(p.knowledge, q.info, links),
        }
        for case_id in case_ids(q):
            view = case_view(snap, case_id, now)
            if view is not None:
                item = p.items.get(case_id)
                pages[links.case(case_id)] = render_case(
                    view, links, x=item.x if item else None, nav=P.case_nav(p, case_id)
                )
        snap.verify_unchanged()
    except Exception as e:  # any failure while reading becomes a named error page
        code = e.code if isinstance(e, SnapshotError) else "snapshot_unreadable_row"
        with contextlib.suppress(SnapshotError):
            snap.close()  # releases everything even when the final check fails
        _write(out, "index.html", render_error(code, links).encode("utf-8"))
        return ERRORS[code]
    try:
        snap.close()
    except SnapshotError as e:
        _write(out, "index.html", render_error(e.code, links).encode("utf-8"))
        return e.exit_code
    for name, html in pages.items():
        _write(out, name, html.encode("utf-8"))
    fonts = out / "static" / "fonts"
    fonts.mkdir(parents=True, mode=0o700)
    source = resources.files("brandsentinel.dashboard").joinpath("static/fonts")
    for name in (*FONT_FILES, "LICENSE.txt"):
        _write(fonts, name, source.joinpath(name).read_bytes())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m brandsentinel.dashboard.preview", description=__doc__.split("\n")[0]
    )
    p.add_argument(
        "--snapshot-root", required=True, help="absolute path of the published snapshot root"
    )
    p.add_argument("--out", required=True, help="new directory for the static pages")
    p.add_argument(
        "--allow-same-owner",
        action="store_true",
        help="development only: accept a development snapshot owned by this account",
    )
    a = p.parse_args(argv)
    if os.geteuid() == 0:
        print("refused: the preview does not run as root", file=sys.stderr)
        return EXIT_USAGE
    out = Path(a.out)
    if out.exists() or out.is_symlink():
        print("refused: --out must not exist", file=sys.stderr)
        return EXIT_USAGE
    code = build(a.snapshot_root, out, allow_same_owner=a.allow_same_owner)
    print("preview written" if code == 0 else f"snapshot refused (exit {code}); see index.html")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
