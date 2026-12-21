"""PV5-ISHA analyst pages: what was seen, warnings, Today, Health, Watchlist, Look up.

Every count must come from the stored evidence; an error answer is never read as a
page; a look-up says "not in our local index", never "clean".
"""

from __future__ import annotations

import pytest
from tests.detection_support import lab_registry, scorer, seed_case
from tests.unit.dashboard.test_dashboard_overview import publish
from tests.unit.dashboard.test_dashboard_render import check, opened, visible

from brandsentinel.dashboard import insight, overview, pages
from brandsentinel.dashboard import render as R
from brandsentinel.dashboard.views import queue_view

BLOCKED = b"<html><head><title>Web Page Blocked</title></head><body>Access denied</body></html>"


def built(root):
    with opened(root) as snap:
        q = queue_view(snap)
        found = insight.build(snap)
        over = overview.build(snap, q, found)
        return q, found, pages.build(snap, q, over, found)


@pytest.fixture
def blocked(published):
    """The published lab cases plus one scored case whose page was an HTTP 503."""
    store_, ids, unscored, root, _ = published
    case_id = seed_case(store_, BLOCKED, "https://luminafoundation-blocked.test/", status=503,
                        registry=lab_registry())  # fmt: skip
    scorer(store_).score(case_id)
    publish(store_.conn, root)
    return store_, ids, unscored, case_id, root


def test_an_error_answer_is_never_read_as_a_page(blocked):
    _store, ids, unscored, case_id, root = blocked
    _, found, p = built(root)
    x = found[case_id]
    assert x.http == "503" or "503" in x.http
    assert x.seen.code == "error"
    assert "error_answer" in {c.code for c in x.cautions}
    # Every lab page answered 200 and is read; the unscored submission is unscored.
    assert {found[i].seen.code for i in ids} <= {"read", "script", "empty"}
    assert found[unscored].seen.code == "unscored" and not found[unscored].scored
    # Today lists it under evidence still to get, never under a read page.
    unseen = {i.row.case_id for g in p.today.unseen for i in g.items}
    assert case_id in unseen
    with opened(root) as snap:
        info = queue_view(snap).info
    assert "Evidence still to get" in visible(R.render_today(p.today, info))


def test_counts_on_health_match_the_store(blocked):
    store, _ids, _unscored, _case_id, root = blocked
    _q, _found, p = built(root)
    total = store.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    assert p.health.total == total
    assert sum(n for *_, n in p.health.seen) == total
    scored = store.conn.execute(
        "SELECT COUNT(DISTINCT case_id) FROM scores"
    ).fetchone()[0]  # fmt: skip
    assert p.health.scored == scored
    jobs = store.conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
    assert sum(n for _, _, n, _ in p.health.work) == jobs


def test_a_provisional_priority_says_so_and_a_verdict_removes_the_tag(published):
    _store, ids, _unscored, root, _ = published
    q, found, _ = built(root)
    html = R.render_queue(q, x=found)
    check(html)
    assert "Provisional" in visible(html) and "pri-prov" in html
    labelled = next(r for r in q.scored if r.case_id == ids[0])
    assert labelled.verdict  # ids[0] carries an analyst verdict in the fixture
    # Exactly the unlabelled scored rows are provisional.
    assert html.count("Provisional</span>") == sum(1 for r in q.scored if not r.verdict)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("luminafoundation[.]test", "luminafoundation.test"),
        ("hxxps://Luminafoundation.test/donate?x=1", "luminafoundation.test"),
        ("  LUMINA  ", "lumina"),
        ("203.0.113.7", "203.0.113.7"),
    ],
)
def test_look_up_refangs_and_reduces_a_url_to_its_host(raw, expected):
    assert pages.normalize_query(raw) == expected


@pytest.mark.parametrize("raw", ["a\x00b", "x" * 254, "lumina\u202etest"])
def test_look_up_refuses_control_characters_and_long_input(raw):
    with pytest.raises(pages.QueryError):
        pages.normalize_query(raw)


def test_look_up_finds_cases_and_registry_entries_and_says_not_in_index(published):
    store, ids, _unscored, root, _ = published
    _, _, p = built(root)
    name = store.conn.execute(
        "SELECT c.name FROM cases k JOIN candidates c ON c.id = k.candidate_id WHERE k.id = ?",
        (ids[1],),
    ).fetchone()[0]
    found = pages.search(p, name.upper())
    assert [h.item.row.case_id for h in found.exact] == [ids[1]]
    assert pages.search(p, "luminafoundation").registry
    none = pages.search(p, "nothing-like-this.example")
    assert none.total == 0
    with opened(root) as snap:
        info = queue_view(snap).info
    text = visible(R.render_lookup(none, p.pivots, info, R.ServedLinks()))
    assert "Not in our local index" in text and "not about the name" in text


def test_hostile_values_stay_escaped_on_every_new_page(published):
    _store, _ids, _unscored, root, _ = published
    q, _, p = built(root)
    for html in (
        R.render_today(p.today, q.info),
        R.render_health(p.health, q.info),
        R.render_watchlist(p.watch, q.info),
        R.render_knowledge(p.knowledge, q.info),
        R.render_lookup(pages.search(p, "<script>x"), p.pivots, q.info),
    ):
        check(html)
        assert "<script>x" not in html


def test_knowledge_rules_come_from_the_snapshot(published):
    _store, _ids, _unscored, root, _ = published
    _, _, p = built(root)
    with opened(root) as snap:
        stored = dict(snap.conn.execute("SELECT rule, points FROM policy_rules"))
    assert stored and {r.rule: r.points for r in p.knowledge.rules} == stored
    assert {w for w, _ in p.knowledge.thresholds}


@pytest.mark.parametrize(
    ("chain", "expected"),
    [
        ([{"url": "https://x.example/"}], "failed"),  # the first request is always a hop
        ([], "failed"),
        ([{"url": "https://x.example/", "location": "https://y.example/"}], "redirect"),
        ([{"url": "https://x.example/"}, {"url": "https://y.example/"}], "redirect"),
    ],
)
def test_a_failed_request_is_not_called_a_redirect(chain, expected):
    bundle = {"http": {"fetched": True, "outcome": "connect_error", "redirect_chain": chain}}
    assert insight._seen(bundle).code == expected
