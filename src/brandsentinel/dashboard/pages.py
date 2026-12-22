"""View models for Today, Coverage & Health, Watchlist, Look up and the Knowledge Center.

Built once per snapshot (`build`), from the Queue view, the Overview, the per-case
insights and the snapshot's derived tables. Every count is counted here from those
rows; nothing is estimated, and time windows are measured back from the snapshot's
creation time, never from the clock. Look up runs `search` per request on the index
built here, in memory: it never queries the snapshot again and never contacts anything.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from brandsentinel.dashboard import vocabulary as V
from brandsentinel.dashboard.insight import GAP_WORDS, SEEN, Insight, gap_meaning
from brandsentinel.dashboard.names import defang_host
from brandsentinel.dashboard.overview import Identity, Overview
from brandsentinel.dashboard.views import QueueRow, QueueView, TimeValue, _age, _time, _v

LIST_LIMIT = 12
RECENT_DAYS = 7
EXPIRY_DAYS = 180
NEW_REGISTRATION_DAYS = 365
MAX_RESULTS = 50
MAX_QUERY_CHARS = 253
REVIEW_PRIORITIES = ("P1", "P2", "P3")


@dataclass(frozen=True)
class Item:
    """A case on a list, with the one fact that put it there."""

    row: QueueRow
    x: Insight
    note: str = ""


@dataclass(frozen=True)
class Group:
    key: str
    title: str
    means: str
    items: tuple[Item, ...]
    total: int
    next_step: str = ""


@dataclass(frozen=True)
class Attention:
    title: str
    detail: str
    consequence: str
    link: str  # a fixed route name: queue, health, watchlist, knowledge, ""
    params: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Event:
    at: TimeValue
    what: str


@dataclass(frozen=True)
class Today:
    review: tuple[Item, ...]
    review_total: int
    unseen: tuple[Group, ...]
    unseen_total: int
    waiting: tuple[Item, ...]
    waiting_total: int
    waiting_by_brand: tuple[tuple[str, int], ...]
    confirmed: int
    no_action: int
    events: tuple[Event, ...]
    attention: tuple[Attention, ...]


@dataclass(frozen=True)
class TargetRow:
    target: str
    source: str
    status: str
    started: TimeValue
    finished: TimeValue | None
    checked: str
    registered: str
    absent: str
    unresolved: int
    not_checked: str


@dataclass(frozen=True)
class Health:
    discovery_word: str
    discovery_detail: str
    analysis_word: str
    analysis_detail: str
    limits_word: str
    limits_detail: str
    targets: tuple[TargetRow, ...]
    unresolved: tuple[tuple[str, str, str], ...]  # name, target, reason
    unswept: tuple[str, ...]  # registry domains no sweep has targeted
    feeds: tuple[tuple[str, int, TimeValue, TimeValue | None], ...]
    gaps: tuple[tuple[str, TimeValue, TimeValue | None, str], ...]
    work: tuple[tuple[str, str, int, TimeValue], ...]
    rechecks: int
    seen: tuple[tuple[str, str, int], ...]  # word, means, cases
    unknowns: tuple[tuple[str, str, int], ...]  # code, meaning, cases
    attention: tuple[Attention, ...]
    total: int
    scored: int


@dataclass(frozen=True)
class Watch:
    scheduled: tuple[Item, ...]
    groups: tuple[Group, ...]
    registrations: tuple[Item, ...]
    identities: tuple[Identity, ...]
    identity_kinds: tuple[str, ...]
    identities_total: int


@dataclass(frozen=True)
class Rule:
    rule: str
    kind: str
    points: int
    summary: str


@dataclass(frozen=True)
class Knowledge:
    rules: tuple[Rule, ...]
    thresholds: tuple[tuple[str, int], ...]
    seen: tuple[tuple[str, str], ...]
    cautions: tuple[tuple[str, str], ...]
    stages: tuple[tuple[str, str], ...]
    gaps: tuple[tuple[str, str], ...]
    capabilities: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class Hit:
    kind: str  # what matched: Case name, Name server, ...
    value: str  # the matched value, shown
    item: Item | None = None
    identity: Identity | None = None
    unresolved: tuple[str, str] | None = None  # (target, reason)


@dataclass(frozen=True)
class Found:
    query: str  # as shown
    normalized: str
    exact: tuple[Hit, ...]
    cases: tuple[Hit, ...]
    infrastructure: tuple[Hit, ...]
    registry: tuple[Hit, ...]
    unresolved: tuple[Hit, ...]
    total: int
    more: int


@dataclass(frozen=True)
class Pivot:
    kind: str
    value: str  # shown
    query: str  # raw value for a Look up link (URL-encoded by the link builder)
    cases: int


@dataclass(frozen=True)
class CaseNav:
    position: int
    total: int
    prev: int | None
    next: int | None
    related: tuple[tuple[str, str, tuple[Item, ...]], ...]  # kind, value shown, cases


@dataclass
class Pages:
    today: Today
    health: Health
    watch: Watch
    knowledge: Knowledge
    pivots: tuple[Pivot, ...]
    items: dict[int, Item] = field(default_factory=dict)
    order: tuple[int, ...] = ()
    index: dict[tuple[str, str], tuple[int, ...]] = field(default_factory=dict)
    identities_raw: tuple[tuple[str, str, Identity], ...] = ()  # (raw lower value, brand, shown)
    unresolved_raw: tuple[tuple[str, str, str], ...] = ()


# --- helpers ----------------------------------------------------------------------------------

_KIND_WORDS = {
    "name": "Case name",
    "nameserver": "Name server",
    "address": "Address",
    "registrar": "Registrar",
    "final_host": "Final host",
    "title": "Page title",
}
_PIVOT_KINDS = ("nameserver", "address", "registrar", "final_host")


def _iso_day(ts: float) -> date:
    return datetime.fromtimestamp(ts, UTC).date()


def _days_between(day: str, ref: date) -> int | None:
    try:
        return (date.fromisoformat(day) - ref).days
    except ValueError:
        return None


def _code(priority_word: str) -> str:
    return {w: k for k, w in V.PRIORITY_WORDS.items()}.get(priority_word, "")


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


# --- attention --------------------------------------------------------------------------------


def _attention(over: Overview, items: dict[int, Item], snap_conn, created: float) -> list:
    out: list[Attention] = []
    external = {f.case_id for f in over.facts if f.relation == "external"}
    unseen = [
        i for cid, i in items.items()
        if cid in external and i.x.scored and i.x.seen.code != "read"
    ]  # fmt: skip
    errors = [i for i in unseen if i.x.seen.code == "error"]
    if errors:
        out.append(
            Attention(
                f"{_plural(len(errors), 'site')} answered with an error page",
                "Their stored category was reached on that error page.",
                "Their content is unknown. A filter on the local network can cause this: read"
                " them again from an unfiltered network.",
                "queue",
                (("evidence", "error"),),
            )
        )
    unresolved = len(snap_conn.execute("SELECT name FROM unresolved_names").fetchall())
    if unresolved:
        out.append(
            Attention(
                f"{_plural(unresolved, 'name')} could not be resolved by the sweep",
                "The DNS answer was a failure, not an answer.",
                "Whether these names are registered is unknown.",
                "health",
            )
        )
    waiting = sum(1 for cid, i in items.items() if cid in external and not i.x.scored)
    if waiting:
        out.append(
            Attention(
                f"{_plural(waiting, 'registered name')} not looked at yet",
                "Only the name and its DNS answer are recorded.",
                "No priority exists for them, and that is not low risk.",
                "queue",
                (("show", "unscored"),),
            )
        )
    if not over.confirmed_domains:
        out.append(
            Attention(
                "No official domain is confirmed",
                "Every registry entry is a candidate or unverified.",
                "Nothing is suppressed as official; only the organization confirms an entry.",
                "watchlist",
            )
        )
    live = [s for s in over.sources if s.last_message is not None]
    if not live:
        out.append(
            Attention(
                "No live feed is recorded",
                "Names come only from bounded sweeps.",
                "A name registered after the last sweep is not in our local index.",
                "health",
            )
        )
    unscored_gaps = Counter(
        code for i in items.values() if i.x.scored for code in _unknown_codes(i)
    )
    for code in ("media_disabled", "render_disabled"):
        if unscored_gaps.get(code):
            out.append(
                Attention(
                    f"{GAP_WORDS[code].split(' (')[0]} for {_plural(unscored_gaps[code], 'case')}",
                    GAP_WORDS[code],
                    "Evidence that only images or a rendered page would show is unknown.",
                    "knowledge",
                )
            )
    return out


def _unknown_codes(item: Item) -> tuple[str, ...]:
    return item.x.unknowns


# --- build ------------------------------------------------------------------------------------


def build(snap, queue: QueueView, over: Overview, insights: dict[int, Insight]) -> Pages:
    conn = snap.conn
    created = snap.manifest.created_at
    rows = {r.case_id: r for r in (*queue.scored, *queue.unscored)}
    order = tuple(r.case_id for r in (*queue.scored, *queue.unscored))
    items = {cid: Item(rows[cid], insights[cid]) for cid in order if cid in insights}
    relation = {f.case_id: f.relation for f in over.facts}
    brands_of = {f.case_id: f.brands for f in over.facts}
    attention = tuple(_attention(over, items, conn, created))
    today = _today(items, order, relation, brands_of, over, conn, created, attention)
    health = _health(items, over, conn, created, attention)
    watch = _watch(items, order, over, conn, created)
    index: dict[tuple[str, str], list[int]] = {}
    for cid in order:
        if cid in items:
            for key in items[cid].x.keys:
                index.setdefault(key, []).append(cid)
    pivots = tuple(
        sorted(
            (
                Pivot(_KIND_WORDS[k], _v(defang_host(v), 253) if k != "registrar" else _v(v, 120),
                      v, len(ids))
                for (k, v), ids in index.items()
                if k in _PIVOT_KINDS and len(ids) > 1
            ),
            key=lambda p: (-p.cases, p.kind, p.value),
        )[:20]
    )  # fmt: skip
    identities_raw = _identities_raw(conn)
    unresolved_raw = tuple(
        conn.execute("SELECT name, target, reason FROM unresolved_names ORDER BY name").fetchall()
    )
    return Pages(
        today=today,
        health=health,
        watch=watch,
        knowledge=_knowledge(conn),
        pivots=pivots,
        items=items,
        order=order,
        index={k: tuple(v) for k, v in index.items()},
        identities_raw=identities_raw,
        unresolved_raw=unresolved_raw,
    )


def _identities_raw(conn) -> tuple[tuple[str, str, Identity], ...]:
    """Registry entries for Look up: the raw lowercase value to match on, the brand, and
    the entry formatted as the Overview shows it."""
    from brandsentinel.dashboard.overview import _IDENTITY_KINDS
    from brandsentinel.dashboard.views import _u

    out = []
    for kind, brand, value, detail, status, source, recorded_at in conn.execute(
        "SELECT kind, brand, value, detail, status, source, recorded_at FROM registry_entries"
        " WHERE kind NOT IN ('brand') ORDER BY id"
    ):
        out.append((value.lower(), brand,
            Identity(
                _IDENTITY_KINDS.get(kind, _v(kind, 40)), brand,
                _u(value) if "://" in value else _v(value, 253), _v(detail or "", 200),
                _v(status, 40), _u(source, 300) if "://" in source else _v(source, 300),
                _v(recorded_at, 20),
            ))
        )  # fmt: skip
    return tuple(out)


def _today(items, order, relation, brands_of, over, conn, created, attention) -> Today:
    external = [cid for cid in order if cid in items and relation.get(cid) == "external"]
    words = {V.PRIORITY_WORDS[p] for p in REVIEW_PRIORITIES}
    review = [
        items[c] for c in external
        if items[c].x.scored and items[c].row.priority in words and not items[c].row.verdict
    ]  # fmt: skip
    unseen_groups = []
    unseen_total = 0
    steps = {
        "error": "Read the page again from an unfiltered network.",
        "redirect": "Decide whether the destination host should be looked at.",
        "script": "A rendered look (browser sandbox) would show the content.",
        "empty": "Check the case's DNS and registration; the site may be unused.",
        "failed": "The site may be down; registration data still stands.",
        "not_fetched": "Registration data only: approve a page request if it matters.",
    }
    for code in ("error", "redirect", "script", "empty", "failed", "not_fetched"):
        members = [items[c] for c in external if items[c].x.scored and items[c].x.seen.code == code]
        if members:
            unseen_total += len(members)
            seen = SEEN[code]
            unseen_groups.append(
                Group(code, seen.word, seen.means, tuple(members[:LIST_LIMIT]), len(members),
                      steps[code])
            )  # fmt: skip
    waiting = [items[c] for c in external if not items[c].x.scored]
    by_brand = Counter(b for i in waiting for b in brands_of.get(i.row.case_id, ()))
    names = {b.id: b.name for b in over.brands}
    events = []
    for target, status, started, finished, registered in conn.execute(
        "SELECT target, status, started_at, finished_at, registered FROM discovery_targets"
        " ORDER BY started_at"
    ):
        reg = "" if registered is None else f", {_plural(registered, 'registered name')}"
        events.append(
            (finished or started,
             f"Sweep of {_v(defang_host(target), 253)} ended {_v(status, 20)}{reg}")
        )  # fmt: skip
    opened = Counter(_iso_day(i.row.first_seen_ts) for i in items.values() if i.row.first_seen_ts)
    for day, n in sorted(opened.items()):
        events.append(
            (datetime.combine(day, datetime.min.time(), UTC).timestamp(),
             f"{_plural(n, 'case')} opened on {day.isoformat()}")
        )  # fmt: skip
    scored_at = sorted(i.row.scored_ts for i in items.values() if i.row.scored_ts)
    if scored_at:
        events.append(
            (scored_at[-1],
             f"{_plural(len(scored_at), 'case')} scored between {_time(scored_at[0]).text}"
             f" and {_time(scored_at[-1]).text}")
        )  # fmt: skip
    window = created - RECENT_DAYS * 86400
    events = [Event(_time(t), w) for t, w in sorted(events, reverse=True) if t >= window]
    return Today(
        review=tuple(review[:LIST_LIMIT]),
        review_total=len(review),
        unseen=tuple(unseen_groups),
        unseen_total=unseen_total,
        waiting=tuple(waiting[:LIST_LIMIT]),
        waiting_total=len(waiting),
        waiting_by_brand=tuple(
            (_v(names.get(b, b), 100), n) for b, n in sorted(by_brand.items(), key=lambda t: -t[1])
        ),
        confirmed=sum(1 for i in items.values() if i.row.verdict),
        no_action=sum(1 for i in items.values() if i.row.priority == V.PRIORITY_WORDS["no_action"]),
        events=tuple(events[:LIST_LIMIT]),
        attention=attention,
    )


def _health(items, over, conn, created, attention) -> Health:
    unresolved_by = Counter(t for (t,) in conn.execute("SELECT target FROM unresolved_names"))
    targets = tuple(
        TargetRow(
            _v(defang_host(t), 253), _v(s, 40), _v(st, 40), _time(a),
            _time(b) if b is not None else None,
            "not recorded" if c is None else str(c), "not recorded" if r is None else str(r),
            "not recorded" if ab is None else str(ab), unresolved_by.get(t, 0),
            "not recorded" if nc is None else str(nc),
        )
        for s, t, st, a, b, r, c, ab, nc in conn.execute(
            "SELECT source, target, status, started_at, finished_at, registered, checked,"
            " absent, not_checked FROM discovery_targets ORDER BY target"
        )
    )  # fmt: skip
    swept = {t for (t,) in conn.execute("SELECT target FROM discovery_targets")}
    domains = [
        v for (v,) in conn.execute(
            "SELECT value FROM registry_entries WHERE kind = 'domain' AND status != 'rejected'"
            " ORDER BY value"
        )
    ]  # fmt: skip
    scored = [i for i in items.values() if i.x.scored]
    seen_counts = Counter(i.x.seen.code for i in items.values())
    unknowns = Counter(code for i in scored for code in _unknown_codes(i))
    work = tuple(
        (_v(stage, 40), _v(status, 20), int(n), _time(oldest))
        for stage, status, n, oldest in conn.execute(
            "SELECT stage, status, jobs, oldest FROM work_counts ORDER BY stage, status"
        )
    )
    pending = sum(n for _, status, n, _ in work if status in ("pending", "running"))
    statuses = Counter(t.status for t in targets)
    live = [s for s in over.sources if s.last_message is not None]
    if not targets and not over.sources:
        d_word, d_detail = "No discovery recorded", "No source has recorded a name in this store."
    else:
        d_word = "Sweeps only, no live feed" if not live else "Live feed recorded"
        d_detail = (
            f"{_plural(len(targets), 'sweep target')}: "
            + ", ".join(f"{n} {_v(k, 20)}" for k, n in sorted(statuses.items()))
            + f". {over.names_total} candidate names stored."
        )
    a_word = f"{len(scored)} of {len(items)} looked at"
    a_detail = (
        f"{seen_counts.get('read', 0)} pages read; "
        f"{len(scored) - seen_counts.get('read', 0)} answered without readable content;"
        f" {len(items) - len(scored)} not looked at yet. {_plural(pending, 'job')} queued."
    )
    off = [c for c in ("media_disabled", "render_disabled") if unknowns.get(c)]
    l_word = (
        "Images and rendering off"
        if len(off) == 2
        else ("Some checks off" if off else "No check switched off")
    )
    l_detail = (
        "Images, QR codes, logos and script-built pages are unknown for the scored cases."
        if off
        else "No scored case lists media or rendering as switched off."
    )
    return Health(
        discovery_word=d_word,
        discovery_detail=d_detail,
        analysis_word=a_word,
        analysis_detail=a_detail,
        limits_word=l_word,
        limits_detail=l_detail,
        targets=targets,
        unresolved=tuple(
            (_v(defang_host(n), 253), _v(defang_host(t), 253), _v(r, 40))
            for n, t, r in conn.execute(
                "SELECT name, target, reason FROM unresolved_names ORDER BY target, name"
            )
        ),
        unswept=tuple(_v(defang_host(d), 253) for d in domains if d not in swept),
        feeds=tuple((s.source, s.candidates, s.last_seen, s.last_message) for s in over.sources),
        gaps=tuple((g.source, g.started, g.ended, g.length) for g in over.gaps),
        work=work,
        rechecks=len(conn.execute("SELECT case_id FROM rechecks").fetchall()),
        seen=tuple(
            (SEEN[c].word, SEEN[c].means, seen_counts.get(c, 0)) for c in SEEN if seen_counts.get(c)
        ),
        unknowns=tuple(
            (_v(code, 60), gap_meaning(code) or "As recorded by the engine.", n)
            for code, n in unknowns.most_common()
        ),
        attention=attention,
        total=len(items),
        scored=len(scored),
    )


def _watch(items, order, over, conn, created) -> Watch:
    ref = _iso_day(created)
    scheduled = []
    for case_id, not_before in conn.execute("SELECT case_id, not_before FROM rechecks"):
        if case_id in items:
            scheduled.append(Item(items[case_id].row, items[case_id].x,
                                  f"recheck from {_time(not_before).text}"))  # fmt: skip
    groups = []

    def group(key, title, means, members):
        if members:
            groups.append(Group(key, title, means, tuple(members[:LIST_LIMIT]), len(members)))

    ordered = [items[c] for c in order if c in items]
    group(
        "for_sale",
        "For sale or parked",
        "A name on the market can change hands and start serving anything.",
        [Item(i.row, i.x) for i in ordered
         if any(c.code == "for_sale" for c in i.x.cautions)],
    )  # fmt: skip
    group(
        "redirect",
        "Sends visitors elsewhere",
        "The destination was not read and can change without the name changing.",
        [Item(i.row, i.x, f"to {i.x.destination}" if i.x.destination else "")
         for i in ordered if i.x.seen.code == "redirect"],
    )  # fmt: skip
    group(
        "dormant",
        "Registered, no site seen",
        "Registered names without readable content can be put to use later.",
        [Item(i.row, i.x) for i in ordered
         if i.x.scored and i.x.seen.code in ("not_fetched", "empty", "failed", "error")],
    )  # fmt: skip
    expiring = []
    recent = []
    for i in ordered:
        left = _days_between(i.x.expires, ref) if i.x.expires else None
        if left is not None and 0 <= left <= EXPIRY_DAYS:
            expiring.append((left, Item(i.row, i.x, f"expires {i.x.expires}, in {left} days")))
        age = _days_between(i.x.registered, ref) if i.x.registered else None
        if age is not None and -age <= NEW_REGISTRATION_DAYS:
            recent.append((age, Item(i.row, i.x, f"registered {i.x.registered}")))
    group(
        "expiring",
        f"Registration ends within {EXPIRY_DAYS} days",
        "An expiring name can be dropped and registered again by someone else.",
        [it for _, it in sorted(expiring, key=lambda t: t[0])],
    )
    group(
        "recent",
        f"Registered in the last {NEW_REGISTRATION_DAYS} days",
        "Recent registration is a supporting signal, not a finding.",
        [it for _, it in sorted(recent, key=lambda t: -t[0])],
    )
    registrations = sorted(
        (i for i in ordered if i.x.registered),
        key=lambda i: i.x.registered,
        reverse=True,
    )
    return Watch(
        scheduled=tuple(scheduled),
        groups=tuple(groups),
        registrations=tuple(registrations),
        identities=over.identities,
        identity_kinds=tuple(dict.fromkeys(i.kind for i in over.identities)),
        identities_total=len(over.identities) + over.identities_more,
    )


def _knowledge(conn) -> Knowledge:
    from brandsentinel.dashboard.insight import CAUTIONS
    from brandsentinel.dashboard.overview import STAGES

    kinds = {"abuse": 0, "supporting": 1, "relief": 2}
    rules = sorted(
        (
            Rule(_v(r, 80), _v(k, 20), int(p), _v(s, 300))
            for r, k, p, s in conn.execute("SELECT rule, kind, points, summary FROM policy_rules")
        ),
        key=lambda r: (kinds.get(r.kind, 3), -r.points, r.rule),
    )
    return Knowledge(
        rules=tuple(rules),
        thresholds=tuple(
            (_v(p, 20), int(m))
            for p, m in conn.execute(
                "SELECT priority, minimum FROM policy_thresholds ORDER BY minimum DESC"
            )
        ),
        seen=tuple((s.word, s.means) for s in SEEN.values()),
        cautions=tuple((c.word, c.means) for c in CAUTIONS.values()),
        stages=tuple((word, means) for _, word, means in STAGES),
        gaps=tuple(sorted(GAP_WORDS.items())),
        capabilities=V.CAPABILITIES,
    )


# --- case navigation ------------------------------------------------------------------------


def case_nav(pages: Pages, case_id: int) -> CaseNav | None:
    if case_id not in pages.items:
        return None
    pos = pages.order.index(case_id)
    x = pages.items[case_id].x
    related = []
    for kind, value in x.keys:
        if kind not in _PIVOT_KINDS:
            continue
        others = tuple(pages.items[c] for c in pages.index.get((kind, value), ()) if c != case_id)
        if others:
            shown = _v(value, 120) if kind == "registrar" else _v(defang_host(value), 253)
            related.append((_KIND_WORDS[kind], shown, others[:LIST_LIMIT]))
    return CaseNav(
        position=pos + 1,
        total=len(pages.order),
        prev=pages.order[pos - 1] if pos > 0 else None,
        next=pages.order[pos + 1] if pos + 1 < len(pages.order) else None,
        related=tuple(related),
    )


# --- look up ------------------------------------------------------------------------------------

_DEFANGED_DOT = re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.I)


class QueryError(ValueError):
    pass


def normalize_query(raw: str) -> str:
    """A name, a URL (defanged or not), an address or any recorded text, lowercased.
    Control and format characters (bidi overrides, zero-width) are refused, not stripped."""
    text = raw.strip()
    if len(text) > MAX_QUERY_CHARS:
        raise QueryError("too long")
    if any(unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn") for ch in text):
        raise QueryError("control or format character")  # bidi overrides included
    text = _DEFANGED_DOT.sub(".", text).lower()
    text = re.sub(r"^hxxp", "http", text)
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]+)", text)
    if m:
        text = m.group(1).rsplit("@", 1)[-1].split(":")[0]
    return text.strip().rstrip(".")


def search(pages: Pages, raw: str) -> Found:
    q = normalize_query(raw)
    shown = _v(raw.strip(), MAX_QUERY_CHARS)
    if len(q) < 2:
        return Found(shown, q, (), (), (), (), (), 0, 0)
    exact, cases, infra = [], [], []
    done_exact: set[int] = set()
    for (kind, value), ids in pages.index.items():
        if q not in value:
            continue
        label = _KIND_WORDS.get(kind, kind)
        value_shown = (
            _v(value, 120) if kind in ("registrar", "title") else _v(defang_host(value), 253)
        )
        for cid in ids:
            item = pages.items[cid]
            if kind == "name" and value in (q, "www." + q):
                exact.append(Hit(label, value_shown, item))
                done_exact.add(cid)
            elif kind == "name":
                cases.append(Hit(label, value_shown, item))
            else:
                infra.append(Hit(label, value_shown, item))
    cases = [h for h in cases if h.item.row.case_id not in done_exact]
    rank = {cid: i for i, cid in enumerate(pages.order)}
    cases.sort(key=lambda h: rank.get(h.item.row.case_id, 0))
    infra.sort(key=lambda h: (h.kind, rank.get(h.item.row.case_id, 0)))
    registry = [
        Hit(ident.kind, ident.value, identity=ident)
        for raw_value, _brand, ident in pages.identities_raw
        if q in raw_value or q in ident.detail.lower()
    ]
    unresolved = [
        Hit("Unresolved in a sweep", _v(defang_host(n), 253),
            unresolved=(_v(defang_host(t), 253), _v(r, 40)))
        for n, t, r in pages.unresolved_raw
        if q in n
    ]  # fmt: skip
    total = len(exact) + len(cases) + len(infra) + len(registry) + len(unresolved)
    cut = lambda xs: tuple(xs[:MAX_RESULTS])  # noqa: E731
    more = sum(max(0, len(x) - MAX_RESULTS) for x in (cases, infra, registry, unresolved))
    return Found(shown, _v(q, MAX_QUERY_CHARS), tuple(exact), cut(cases), cut(infra),
                 cut(registry), cut(unresolved), total, more)  # fmt: skip


def snapshot_age(created: float, now: float) -> str:
    return _age(now - created)
