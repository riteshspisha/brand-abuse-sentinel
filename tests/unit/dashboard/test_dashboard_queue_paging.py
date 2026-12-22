"""PV5-1 served Queue paging: scored, unscored and unreadable cases stay separate groups but
are paged together, under one row limit, with counts and navigation that cover all three.
(Found in independent review: unreadable cases were added in full to page 1, outside the
limit and the counts, so `show=unreadable` listed cases while saying none matched.)"""

from __future__ import annotations

import dataclasses
import re

import pytest

from brandsentinel.dashboard import render as R
from brandsentinel.dashboard import vocabulary as V
from brandsentinel.dashboard.snapshot import open_snapshot
from brandsentinel.dashboard.views import (
    PER_PAGE,
    QueueFilter,
    UnreadableRow,
    _mark,
    filter_queue,
    queue_view,
)


@pytest.fixture
def base(published):
    *_, root, _ = published
    with open_snapshot(str(root), allow_same_owner=True) as snap:
        return queue_view(snap)


def _grow(base, scored: int, unscored: int, unreadable: int):
    """The real base view, with that many rows per group and distinct case ids."""
    s0, u0 = base.scored[0], base.unscored[0]
    ids = iter(range(1, scored + unscored + unreadable + 1))
    return dataclasses.replace(
        base,
        scored=tuple(dataclasses.replace(s0, case_id=next(ids)) for _ in range(scored)),
        unscored=tuple(dataclasses.replace(u0, case_id=next(ids)) for _ in range(unscored)),
        unreadable=tuple(
            UnreadableRow(next(ids), s0.name, "stored decision unreadable", _mark(V.UNREADABLE))
            for _ in range(unreadable)
        ),
    )


def _ids(view) -> list[int]:
    return [r.case_id for r in (*view.scored, *view.unscored, *view.unreadable)]


def _walk(base, show="all"):
    """Every page, following the filter's own next links. Returns (pages, filters)."""
    pages, filts, page = [], [], 1
    while True:
        view, filt = filter_queue(base, QueueFilter(show=show, page=page))
        pages.append(view)
        filts.append(filt)
        if not filt.next:
            return pages, filts
        page = dict(filt.next)["page"]


def test_unreadable_only_pages_are_bounded_and_counted(base):
    grown = _grow(base, 0, 0, 250)
    pages, filts = _walk(grown, "unreadable")
    assert [len(p.unreadable) for p in pages] == [PER_PAGE, PER_PAGE, 50]
    assert all(f.total == 250 and f.group_totals == (0, 0, 250) for f in filts)
    assert [(f.start, f.end) for f in filts] == [(1, 100), (101, 200), (201, 250)]
    assert sorted(i for p in pages for i in _ids(p)) == list(range(1, 251))
    assert not filts[0].prev and dict(filts[1].prev)["page"] == 1
    assert dict(filts[1].prev)["show"] == "unreadable"  # navigation keeps the filter


def test_mixed_groups_share_one_limit_in_group_order(base):
    grown = _grow(base, 150, 30, 40)
    pages, filts = _walk(grown)
    assert [len(_ids(p)) for p in pages] == [100, 100, 20]
    assert [(len(p.scored), len(p.unscored), len(p.unreadable)) for p in pages] == [
        (100, 0, 0),
        (50, 30, 20),
        (0, 0, 20),
    ]
    flat = [i for p in pages for i in _ids(p)]
    assert flat == list(range(1, 221))  # scored, then unscored, then unreadable, no repeats
    assert all(f.total == 220 and f.group_totals == (150, 30, 40) for f in filts)


@pytest.mark.parametrize(
    ("show", "totals"),
    [("all", (3, 2, 4)), ("scored", (3, 0, 0)), ("unscored", (0, 2, 0)), ("unreadable", (0, 0, 4))],
)
def test_counts_match_what_each_filter_shows(base, show, totals):
    view, filt = filter_queue(_grow(base, 3, 2, 4), QueueFilter(show=show))
    assert (len(view.scored), len(view.unscored), len(view.unreadable)) == totals
    assert filt.group_totals == totals and filt.total == sum(totals)


def test_a_priority_filter_matches_no_unscored_or_unreadable_case(base):
    word = base.scored[0].priority
    code = {w: k for k, w in V.PRIORITY_WORDS.items()}[word]
    view, filt = filter_queue(_grow(base, 3, 2, 4), QueueFilter(priority=code))
    assert not view.unscored and not view.unreadable and filt.group_totals[1:] == (0, 0)


def test_the_page_text_reports_unreadable_cases_it_shows(base):
    view, filt = filter_queue(_grow(base, 0, 0, 3), QueueFilter(show="unreadable"))
    html = R.render_queue_partial(view, filt, R.ServedLinks())
    assert "Showing 1\u20133 of 3 matching cases" in html  # en dash, as on the page
    assert "No case matches" not in html
    assert "Cannot be read by this version · 3" in html
    assert len(re.findall(r'<li><a href="/cases/\d+">', html)) == 3


def test_group_headers_give_totals_and_say_when_a_group_is_on_another_page(base):
    grown = _grow(base, 150, 30, 40)
    first = R.render_queue_partial(*filter_queue(grown, QueueFilter(page=1)), R.ServedLinks())
    last = R.render_queue_partial(*filter_queue(grown, QueueFilter(page=3)), R.ServedLinks())
    for html in (first, last):
        assert "Scored · 150" in html and "Not scored yet · 30" in html
        assert "Cannot be read by this version · 40" in html
    assert "None on this page." in first and "No scored cases in this snapshot" not in last
    assert "Next page" in first and "Previous page" in last and "Next page" not in last


def test_a_page_beyond_the_end_shows_the_last_page(base):
    view, filt = filter_queue(_grow(base, 0, 0, 250), QueueFilter(show="unreadable", page=99))
    assert filt.page == 3 and len(view.unreadable) == 50 and not filt.next


@pytest.mark.parametrize(
    "sizes", [(0, 0, 0), (100, 0, 0), (0, 100, 1), (99, 1, 100), (101, 57, 243)]
)
def test_paging_invariants_hold_for_every_filter_and_page(base, sizes):
    """Each page holds at most PER_PAGE rows; the pages together show exactly the matching
    cases once, in group order; counts, ranges and links agree; a page past the end shows
    the last page."""
    grown = _grow(base, *sizes)
    n_s, n_u, n_r = sizes
    word = base.scored[0].priority
    code = {w: k for k, w in V.PRIORITY_WORDS.items()}[word]
    category = base.scored[0].category
    scored_ids = list(range(1, n_s + 1))
    unscored_ids = list(range(n_s + 1, n_s + n_u + 1))
    unreadable_ids = list(range(n_s + n_u + 1, n_s + n_u + n_r + 1))
    expected = {
        ("all", "", ""): scored_ids + unscored_ids + unreadable_ids,
        ("scored", "", ""): scored_ids,
        ("unscored", "", ""): unscored_ids,
        ("unreadable", "", ""): unreadable_ids,
        ("all", code, ""): scored_ids,  # every grown scored row has this priority
        ("all", "", category): scored_ids,
        ("unreadable", code, ""): [],
        ("unscored", "", category): [],
    }
    for (show, priority, cat), want in expected.items():
        last = max(1, -(-len(want) // PER_PAGE))
        seen = []
        for page in range(1, last + 3):
            view, filt = filter_queue(
                grown, QueueFilter(show=show, priority=priority, category=cat, page=page)
            )
            ids = _ids(view)
            assert len(ids) <= PER_PAGE
            assert filt.page == min(page, last) and filt.total == len(want)
            assert sum(filt.group_totals) == len(want)
            assert (filt.start, filt.end) == (
                ((filt.page - 1) * PER_PAGE + 1, (filt.page - 1) * PER_PAGE + len(ids))
                if want
                else (0, 0)
            )
            assert bool(filt.prev) == (filt.page > 1) and bool(filt.next) == (filt.page < last)
            if page <= last:
                seen += ids
            else:  # past the end: the last page again
                assert ids == _ids(
                    filter_queue(
                        grown,
                        dataclasses.replace(
                            QueueFilter(show=show, priority=priority, category=cat), page=last
                        ),
                    )[0]
                )
        assert seen == want, (show, priority, cat)
