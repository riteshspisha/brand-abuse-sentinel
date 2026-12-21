"""The Overview: what is monitored, what was found, and how current that is.

Every number is counted from the snapshot. Nothing is estimated, and nothing stands in for
missing data: a source that never ran has no row, and zero findings is shown as zero.

Four groups stay distinct (docs/project/roadmap.md, PV5-ISHA): a case on a confirmed
official domain, on a confirmed partner domain, on a registry domain nobody has confirmed,
and an external discovery. Only the last is ranked here as possible impersonation, and a
rank is not a finding of fraud. `STAGES` says how far the evidence for each external
discovery goes, so that a lookalike that merely exists is never read as impersonation.

The model is built once per snapshot; `select` then narrows it to one brand.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from brandsentinel.dashboard import vocabulary as V
from brandsentinel.dashboard.snapshot import Snapshot
from brandsentinel.dashboard.views import (
    QueueRow,
    QueueView,
    SnapshotInfo,
    TimeValue,
    _age,
    _time,
    _u,
    _v,
)

_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")  # brand ids are used in links and filters
TREND_DAYS = 14
TOP_CASES = 10
MAX_IDENTITIES = 500
BAR_CELLS = 24

RELATIONS = (
    ("external", "External discoveries", "Not on any registry domain. Evaluated and ranked."),
    (
        "unverified",
        "On an unverified registry domain",
        "Listed as the brand's own, but nobody has confirmed it. Not suppressed.",
    ),
    ("partner", "On a confirmed partner domain", "A confirmed authorized relationship."),
    ("official", "On a confirmed official domain", "Verified by the organization."),
)


# How far the evidence goes. Each external case is counted once, at its furthest step.
STAGES = (
    ("name", "Name exists, no page read", "A similar name. What it serves is unknown."),
    (
        "unseen",
        "Page answered, content not seen",
        "An error answer, a page built by script or an empty page. Unknown, not benign.",
    ),
    ("page", "Page read, no abuse evidence seen", "Not proof of benign use: see its known gaps."),
    ("abuse", "Abuse evidence recorded", "A rule found evidence. Suspected, not confirmed."),
    ("confirmed", "Labelled abusive by an analyst", "A person's verdict."),
)


@dataclass(frozen=True)
class CaseFact:
    """One case, reduced to what the Overview counts."""

    case_id: int
    relation: str
    brands: tuple[str, ...]  # whose terms or domains the *name* matched
    day: str  # UTC date the name was first seen
    state: str  # scored | unscored | unreadable
    row: QueueRow | None
    stage: str = "name"  # a key of STAGES


@dataclass(frozen=True)
class Identity:
    kind: str
    brand: str
    value: str
    detail: str
    status: str
    source: str
    recorded_at: str


@dataclass(frozen=True)
class BrandRow:
    id: str
    name: str
    status: str
    keywords: int
    domains: int
    domains_confirmed: int
    accounts: int
    accounts_confirmed: int
    references: int
    cases: int
    urgent: int  # external cases at P1 or P2


@dataclass(frozen=True)
class SourceRow:
    source: str
    candidates: int
    last_seen: TimeValue
    last_message: TimeValue | None  # live feeds only


@dataclass(frozen=True)
class TargetRow:
    source: str
    target: str
    status: str
    started: TimeValue
    registered: str
    new: str


@dataclass(frozen=True)
class GapRow:
    source: str
    started: TimeValue
    ended: TimeValue | None
    length: str


@dataclass(frozen=True)
class Day:
    date: str
    count: int
    bar: str  # block characters beside the number, empty for zero


@dataclass(frozen=True)
class Overview:
    info: SnapshotInfo
    disclaimer: str
    selected: str  # a brand id, or ""
    brands: tuple[BrandRow, ...]
    identities: tuple[Identity, ...]
    identities_more: int
    confirmed_domains: int
    sources: tuple[SourceRow, ...]
    targets: tuple[TargetRow, ...]
    gaps: tuple[GapRow, ...]
    names_total: int
    names_suppressed: int
    facts: tuple[CaseFact, ...]
    # Filled by `select`.
    total: int = 0
    priorities: tuple[tuple[str, str, str, int], ...] = ()  # code, word, class, count
    unscored: int = 0
    unreadable: int = 0
    no_verdict: int = 0
    relations: tuple[tuple[str, str, int], ...] = ()
    stages: tuple[tuple[str, str, int], ...] = ()
    top: tuple[QueueRow, ...] = ()
    trend: tuple[Day, ...] = ()

    @property
    def brand_ids(self) -> frozenset[str]:
        return frozenset(b.id for b in self.brands)


_IDENTITY_KINDS = {
    "domain": "Official domain",
    "third_party": "Third-party domain",
    "account": "Social account",
    "reference_page": "Reference page",
    "reference_asset": "Image reference",
    "keyword": "Keyword",
}


def _relation(host: str, domains: list[tuple[str, str, str]]) -> tuple[str, str]:
    """(relation, brand) of a host, by the most specific registry domain it is under. A
    third-party entry covers only its exact host, as in the matcher: hosts beside it on a
    shared platform belong to other people."""
    best = ("", "external", "")
    for name, kind, status, brand in domains:
        under = host == name or (kind == "domain" and host.endswith("." + name))
        if not under or len(name) <= len(best[0]):
            continue
        if status != "confirmed":
            relation = "unverified"
        else:
            relation = "official" if kind == "domain" else "partner"
        best = (name, relation, brand)
    return best[1], best[2]


def _hit_brands(text: str | None) -> set[str]:
    try:
        hits = json.loads(text or "[]")
    except ValueError:
        return set()
    if not isinstance(hits, list):
        return set()
    return {h["brand"] for h in hits if isinstance(h, dict) and isinstance(h.get("brand"), str)}


def _stage(body: object, abuse: object, verdict: str | None, seen: str = "read") -> str:
    if verdict == "abusive":
        return "confirmed"
    if abuse:
        return "abuse"
    if not body:
        return "name"
    return "page" if seen == "read" else "unseen"


def _day(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, UTC).date().isoformat()
    except (ValueError, OverflowError, OSError):
        return ""


def build(snap: Snapshot, queue: QueueView, insights: dict | None = None) -> Overview:
    """Read the snapshot once. `queue` is the Queue view already built from it, and
    `insights` the per-case reading of its evidence (built here when not given)."""
    from brandsentinel.dashboard import insight as I

    conn = snap.conn
    insights = I.build(snap) if insights is None else insights
    entries = conn.execute(
        "SELECT kind, brand, value, detail, status, suppresses, source, recorded_at"
        " FROM registry_entries ORDER BY id"
    ).fetchall()
    domains = [
        (value, kind, status, brand)
        for kind, brand, value, _, status, *_ in entries
        if kind in ("domain", "third_party") and status != "rejected"
    ]
    known = {brand for kind, brand, *_ in entries if kind == "brand" and _ID.fullmatch(brand)}

    scored = {r.case_id: r for r in queue.scored}
    unscored = {r.case_id: r for r in queue.unscored}
    facts = []
    for case_id, host, first_seen, score_id in conn.execute(
        "SELECT c.id, k.name, k.first_seen, c.score_id FROM cases c"
        " JOIN candidates k ON k.id = c.candidate_id ORDER BY c.id"
    ).fetchall():
        hits = body = abuse = None
        if case_id in scored:  # a readable row: its bundle parsed when the snapshot opened
            hits, body, abuse = conn.execute(
                "SELECT json_extract(bundle_json, '$.discovery.hits'),"
                " json_extract(bundle_json, '$.http.body_sha256'),"
                " json_extract(result_json, '$.abuse_points') FROM scores WHERE id = ?",
                (score_id,),
            ).fetchone()
        relation, owner = _relation(host, domains)
        x = insights.get(case_id)
        found = set(x.brands) if x else set()
        brands = (_hit_brands(hits) | found | {owner}) & known
        row = scored.get(case_id) or unscored.get(case_id)
        state = "scored" if case_id in scored else "unscored" if row else "unreadable"
        stage = _stage(body, abuse, row.verdict if row else None, x.seen.code if x else "read")
        facts.append(
            CaseFact(case_id, relation, tuple(sorted(brands)), _day(first_seen), state, row, stage)
        )

    urgent = {V.PRIORITY_WORDS["P1"], V.PRIORITY_WORDS["P2"]}

    def count(brand: str, kinds: tuple[str, ...], status: str | None = None) -> int:
        return sum(
            1 for k, b, _, _, s, *_ in entries
            if b == brand and k in kinds and s != "rejected" and status in (None, s)
        )  # fmt: skip

    brand_rows = tuple(
        BrandRow(
            id=brand,
            name=_v(value, 100),
            status=_v(status, 40),
            keywords=count(brand, ("keyword",)),
            domains=count(brand, ("domain",)),
            domains_confirmed=count(brand, ("domain",), "confirmed"),
            accounts=count(brand, ("account",)),
            accounts_confirmed=count(brand, ("account",), "confirmed"),
            references=count(brand, ("reference_page", "reference_asset")),
            cases=sum(brand in f.brands for f in facts),
            urgent=sum(
                brand in f.brands
                and f.relation == "external"
                and f.state == "scored"
                and f.row.priority in urgent
                for f in facts
            ),
        )
        for kind, brand, value, _, status, *_ in entries
        if kind == "brand" and brand in known and status != "rejected"
    )
    order = {k: i for i, k in enumerate(_IDENTITY_KINDS)}
    identities = [
        Identity(
            _IDENTITY_KINDS[kind], brand, _u(value) if "://" in value else _v(value, 253),
            _v(detail or "", 200), _v(status, 40), _u(source, 300) if "://" in source
            else _v(source, 300), _v(recorded_at, 20),
        )
        for kind, brand, value, detail, status, _, source, recorded_at in sorted(
            (e for e in entries if e[0] in order), key=lambda e: (order[e[0]], e[1], e[2])
        )
    ]  # fmt: skip
    gaps = []
    for source, started, ended in conn.execute(
        "SELECT source, started_at, ended_at FROM coverage_gaps ORDER BY started_at DESC, id"
    ):
        end = snap.manifest.created_at if ended is None else ended
        gaps.append(
            GapRow(
                _v(source, 40),
                _time(started),
                _time(ended) if ended is not None else None,
                _age(max(0.0, end - started)),
            )
        )
    totals = dict(conn.execute("SELECT name, value FROM totals"))
    return Overview(
        info=queue.info,
        disclaimer=queue.disclaimer,
        selected="",
        brands=brand_rows,
        identities=tuple(identities),
        identities_more=0,
        confirmed_domains=sum(b.domains_confirmed for b in brand_rows),
        sources=tuple(
            SourceRow(_v(s, 40), int(n), _time(last), _time(msg) if msg is not None else None)
            for s, n, last, msg in conn.execute(
                "SELECT source, candidates, last_seen, last_message_at FROM discovery_sources"
                " ORDER BY source"
            )
        ),
        targets=tuple(
            TargetRow(
                _v(source, 40),
                _v(target, 253),
                _v(status, 40),
                _time(started),
                "not recorded" if registered is None else str(registered),
                "not recorded" if new is None else str(new),
            )
            for source, target, status, started, registered, new in conn.execute(
                "SELECT source, target, status, started_at, registered, new_count"
                " FROM discovery_targets ORDER BY source, target"
            )
        ),
        gaps=tuple(gaps),
        names_total=int(totals.get("candidates", 0)),
        names_suppressed=int(totals.get("names_suppressed", 0)),
        facts=tuple(facts),
    )


def select(base: Overview, brand: str, *, created_at: float) -> Overview:
    """The Overview for one brand (or all, for ""). `brand` must be one of `brand_ids`."""
    facts = [f for f in base.facts if not brand or brand in f.brands]
    external = [f for f in facts if f.relation == "external"]
    ranked = {f.case_id for f in external if f.state == "scored"}
    order = [f.row for f in external if f.row is not None and f.case_id in ranked]
    words = {w: i for i, w in enumerate(V.PRIORITY_WORDS.values())}
    idle = V.PRIORITY_WORDS["no_action"]
    order.sort(key=lambda r: (words.get(r.priority, 99), -int(r.score or 0), r.case_id))

    by_day: dict[str, int] = {}
    for f in facts:
        by_day[f.day] = by_day.get(f.day, 0) + 1
    last = datetime.fromtimestamp(created_at, UTC).date()
    days = [(last - timedelta(days=i)).isoformat() for i in range(TREND_DAYS - 1, -1, -1)]
    most = max((by_day.get(d, 0) for d in days), default=0)

    def bar(n: int) -> str:
        return chr(0x2588) * max(1, round(BAR_CELLS * n / most)) if n else ""

    shown = [i for i in base.identities if not brand or i.brand == brand]
    scored = [f.row.priority for f in external if f.state == "scored"]
    return replace(
        base,
        selected=brand,
        identities=tuple(shown[:MAX_IDENTITIES]),
        identities_more=max(0, len(shown) - MAX_IDENTITIES),
        total=len(facts),
        priorities=tuple(
            (code, word, V.PRIORITY_CLASS[code], scored.count(word))
            for code, word in V.PRIORITY_WORDS.items()
        ),
        unscored=sum(f.state == "unscored" for f in external),
        unreadable=sum(f.state == "unreadable" for f in external),
        no_verdict=sum(f.state == "scored" and f.row.verdict is None for f in external),
        relations=tuple(
            (word, means, sum(f.relation == key for f in facts)) for key, word, means in RELATIONS
        ),
        stages=tuple(
            (word, means, sum(f.stage == key and f.state == "scored" for f in external))
            for key, word, means in STAGES
        ),
        top=tuple([r for r in order if r.priority != idle][:TOP_CASES]),
        trend=tuple(Day(d, by_day.get(d, 0), bar(by_day.get(d, 0))) for d in days),
    )
