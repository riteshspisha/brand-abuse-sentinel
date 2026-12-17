"""PV5-0 views: parity with the engine's own readers and `cases show --json`, the
unscored and unreadable groups, and product semantics."""

from __future__ import annotations

import dataclasses
import json

import pytest
from tests.detection_support import REPO
from tests.unit.dashboard.snapshot_support import make_snapshot, refresh_digest, reseal, writable
from typer.testing import CliRunner

from brandsentinel.dashboard.snapshot import open_snapshot
from brandsentinel.dashboard.views import case_ids, case_view, queue_view
from brandsentinel.triage import list_cases, load_case


def opened(root):
    return open_snapshot(str(root), allow_same_owner=True)


def test_the_snapshot_reader_returns_exactly_what_the_live_store_returns(published):
    store, ids, unscored, root, _ = published
    with opened(root) as snap:
        assert list_cases(snap.conn) == list_cases(store.conn)
        for case_id in [*ids, unscored]:
            a, b = load_case(snap.conn, case_id), load_case(store.conn, case_id)
            assert dataclasses.asdict(a) == dataclasses.asdict(b)


def test_case_data_equals_the_real_cases_show_json(published, tmp_path, monkeypatch):
    """The oracle is the real CLI command on the live scratch store, not a rebuilt dict."""
    from brandsentinel.cli import app

    _store, ids, unscored, root, _ = published
    cfg = tmp_path / "show.yaml"
    cfg.write_text(
        (REPO / "config/lab.yaml").read_text().replace("data_dir: data-lab", ""), encoding="utf-8"
    )
    # The `store` fixture's data directory (tests/conftest.py: tmp_path / "data").
    monkeypatch.setenv("BRANDSENTINEL_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.chdir(REPO)
    runner = CliRunner()
    with opened(root) as snap:
        for case_id in [*ids, unscored]:
            r = runner.invoke(app, ["-c", str(cfg), "cases", "show", str(case_id), "--json"])
            assert r.exit_code == 0, r.output
            cli = json.loads(r.output)
            report = load_case(snap.conn, case_id)
            mine = {
                "case_id": case_id,
                "bundle": report.bundle.model_dump(mode="json") if report.bundle else None,
                "policy_result": report.result.model_dump(mode="json") if report.result else None,
                "analyst_labels": report.analyst_labels,
                "render_requests": report.render_requests,
            }
            assert json.loads(json.dumps(mine, sort_keys=True, ensure_ascii=True)) == cli


def test_views_are_identical_on_the_snapshot_and_on_a_second_open(published):
    *_, root, _ = published
    with opened(root) as a:
        qa = queue_view(a, now=1_800_000_000.0)
        ca = [case_view(a, i, now=1_800_000_000.0) for i in case_ids(qa)]
    with opened(root) as b:
        qb = queue_view(b, now=1_800_000_000.0)
        cb = [case_view(b, i, now=1_800_000_000.0) for i in case_ids(qb)]
    assert qa == qb and ca == cb


def test_unscored_cases_are_a_separate_group_and_never_low_priority(published):
    _store, _ids, unscored, root, _ = published
    with opened(root) as snap:
        q = queue_view(snap)
        assert [r.case_id for r in q.unscored] == [unscored]
        assert unscored not in [r.case_id for r in q.scored]
        assert q.unscored[0].priority == "" and q.unscored[0].score == ""
        c = case_view(snap, unscored)
        assert not c.scored and c.decision.word == "Not scored yet"
        assert "not low risk" in c.decision.means


def test_the_queue_keeps_the_engine_order(published):
    store, *_, root, _ = published
    with opened(root) as snap:
        engine = [c.case_id for c in list_cases(store.conn) if c.priority is not None]
        assert [r.case_id for r in queue_view(snap).scored] == engine


def test_a_scored_case_shows_reasons_gaps_history_labels_and_provenance(published):
    store, ids, _unscored, root, _ = published
    with opened(root) as snap:
        c = case_view(snap, ids[0])
        report = load_case(store.conn, ids[0])
    assert c.scored and c.decision.word == "Scored" and c.decision.mark_class == "mk-half"
    assert "provisional or final is not shown" in c.decision.means
    assert c.score == str(report.result.score)
    rules = {r.rule for g in c.reasons for r in g.rows}
    assert rules == {r.rule for r in report.result.reasons}
    assert len(c.history) == len(report.history)
    assert {row.question for row in c.labels} == {"overall", "brand_related"}
    assert any(
        f.label == "Bundle sha256" and f.value == report.result.bundle_sha256 for f in c.provenance
    )
    if report.result.unknowns:
        assert c.gaps.word == "Known gaps" and len(c.gap_items) == len(report.result.unknowns)
    else:
        assert c.gaps.word == "No known gaps in the applicable checks"


def test_names_and_urls_in_views_are_defanged(published):
    _store, ids, _unscored, root, _ = published
    with opened(root) as snap:
        q = queue_view(snap)
        for r in (*q.scored, *q.unscored):
            assert "[.]" in r.name.ascii
        c = case_view(snap, ids[0])
    fields = [f.value for s in c.sections for f in s.fields]
    assert not any("http://" in v or "https://" in v for v in fields)


def test_a_policy_that_differs_from_the_manifest_is_named_without_calling_it_older(
    seeded, snap_root
):
    store, ids, *_ = seeded
    make_snapshot(
        store.conn, snap_root, edit_manifest=lambda m: m["policy"].update(version="policy/99")
    )
    with opened(snap_root) as snap:
        c = case_view(snap, ids[0])
    assert "the snapshot's current policy is policy/99" in c.policy_note
    assert "older" not in c.policy_note


def test_an_unreadable_case_is_isolated_in_queue_and_case(published):
    import sqlite3

    _store, ids, unscored, root, snapshot_dir = published
    writable(snapshot_dir)
    c = sqlite3.connect(snapshot_dir / "store.sqlite", isolation_level=None)
    c.execute("UPDATE scores SET result_json = '{broken' WHERE case_id = ?", (ids[1],))
    c.close()
    reseal(snapshot_dir)
    refresh_digest(snapshot_dir)
    with opened(root) as snap:
        q = queue_view(snap)
        assert [u.case_id for u in q.unreadable] == [ids[1]]
        listed = {r.case_id for r in (*q.scored, *q.unscored)}
        assert listed == {*ids, unscored} - {ids[1]}
        view = case_view(snap, ids[1])
        assert not view.readable and view.reasons == () and view.sections == ()


def test_a_missing_case_gives_none(published):
    *_, root, _ = published
    with opened(root) as snap:
        assert case_view(snap, 999_999) is None


def test_no_view_value_is_markup(published):
    """Nothing in a view may carry __html__: autoescaping must apply to every value."""
    *_, root, _ = published
    allowed = (str, int, float, bool, type(None))

    def walk(x):
        assert not hasattr(x, "__html__"), type(x)
        if dataclasses.is_dataclass(x):
            assert x.__dataclass_params__.frozen, type(x)
            for f in dataclasses.fields(x):
                walk(getattr(x, f.name))
        elif isinstance(x, tuple):
            for y in x:
                walk(y)
        else:
            assert isinstance(x, allowed), type(x)

    with opened(root) as snap:
        q = queue_view(snap)
        walk(q)
        for i in case_ids(q):
            walk(case_view(snap, i))


@pytest.mark.parametrize("mode", ["development", "lab", "production"])
def test_the_mode_banner_follows_the_manifest(seeded, snap_root, mode, monkeypatch):
    import os

    from brandsentinel.dashboard import snapshot as S

    store, *_ = seeded
    make_snapshot(store.conn, snap_root, mode=mode)
    if mode == "development":
        snap = opened(snap_root)
    else:
        real = os.geteuid()
        monkeypatch.setattr(S.os, "geteuid", lambda: real + 4242)
        snap = open_snapshot(str(snap_root), publisher_uid=real)
    with snap:
        info = queue_view(snap).info
    assert info.mode == mode
    assert ("Not a demonstration" in info.banner) == (mode == "development")
