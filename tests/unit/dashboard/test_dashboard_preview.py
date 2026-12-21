"""PV5-0 development preview: flat static output, exit codes, no write outside --out."""

from __future__ import annotations

import os

from brandsentinel.dashboard import preview
from brandsentinel.dashboard.snapshot import ERRORS


def test_the_preview_writes_the_queue_every_case_and_the_fonts(published, tmp_path):
    _store, ids, unscored, root, _ = published
    out = tmp_path / "out"
    code = preview.main(["--snapshot-root", str(root), "--out", str(out), "--allow-same-owner"])
    assert code == 0
    names = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    expected_cases = sorted(f"case-{i}.html" for i in [*ids, unscored])
    assert names == sorted(
        [
            "index.html",
            "overview.html",
            "home.html",
            "today.html",
            "health.html",
            "watchlist.html",
            "lookup.html",
            "knowledge.html",
            *expected_cases,
            "static/fonts/Geist-Variable.woff2",
            "static/fonts/GeistMono-Variable.woff2",
            "static/fonts/LICENSE.txt",
        ]
    )
    for p in out.rglob("*"):
        if p.is_file():
            assert p.stat().st_mode & 0o777 == 0o600
            if p.suffix == ".html":
                assert "../" not in p.read_text(encoding="utf-8")
    assert (out.stat().st_mode & 0o777) == 0o700


def test_a_refused_snapshot_writes_only_the_error_page_and_exits_with_its_code(tmp_path):
    out = tmp_path / "out"
    (tmp_path / "empty").mkdir()
    code = preview.main(["--snapshot-root", str(tmp_path / "empty"), "--out", str(out)])
    assert code == ERRORS["snapshot_missing"]
    assert [p.name for p in out.iterdir()] == ["index.html"]
    assert "snapshot_missing" in (out / "index.html").read_text(encoding="utf-8")


def test_an_existing_out_directory_is_refused(published, tmp_path):
    *_, root, _ = published
    out = tmp_path / "exists"
    out.mkdir()
    assert preview.main(["--snapshot-root", str(root), "--out", str(out)]) == preview.EXIT_USAGE
    assert list(out.iterdir()) == []


def test_without_the_development_flag_a_same_owner_snapshot_is_refused(published, tmp_path):
    *_, root, _ = published
    code = preview.main(["--snapshot-root", str(root), "--out", str(tmp_path / "o")])
    assert code == ERRORS["snapshot_publisher_untrusted"]


def test_the_preview_refuses_root(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert (
        preview.main(["--snapshot-root", "/x", "--out", str(tmp_path / "o")]) == preview.EXIT_USAGE
    )
