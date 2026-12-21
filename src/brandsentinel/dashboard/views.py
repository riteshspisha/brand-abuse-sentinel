"""View models for the Queue and the case page, built only from the engine's readers.

Every value here is a plain str, int, bool, None, tuple or frozen dataclass: nothing is
HTML. Untrusted strings have already passed through `names.visible_text` (and names and
URLs through the defang functions); the templates still autoescape everything.

The readers are `triage.list_cases` and `triage.load_case`, unchanged, on the snapshot
connection. No new column is queried. Where the engine records nothing, the view says
so instead of inferring (see `vocabulary.PV5_ADDITIONS`).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

from brandsentinel.dashboard import vocabulary as V
from brandsentinel.dashboard.names import (
    NameForms,
    defang_host,
    defang_names,
    defang_url,
    display_forms,
    visible_text,
)
from brandsentinel.dashboard.snapshot import Snapshot
from brandsentinel.policy.scorer import PRIORITIES
from brandsentinel.triage import CaseSummary, iso, list_cases, load_case
from brandsentinel.triage.report import DISCLAIMER

MAX_DEPTH = 4
MAX_ITEMS = 200
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")


# --- small value types ----------------------------------------------------------------------


@dataclass(frozen=True)
class TimeValue:
    datetime: str  # strict ISO-8601, or "" when unknown
    text: str


def _time(ts: float | None) -> TimeValue:
    value = iso(ts) if ts else ""
    if value and not _ISO.match(value):
        value = ""
    return TimeValue(value, f"{value.replace('+00:00', '')} UTC" if value else "unknown")


@dataclass(frozen=True)
class Mark:
    word: str
    mark_class: str
    means: str


def _mark(state: V.State) -> Mark:
    return Mark(state.word, state.mark_class, state.means)


def _v(value: Any, limit: int = 2000) -> str:
    """Any stored string, as shown: capped to `limit` source characters first (F7: no
    transformation sees more), then DNS names, IP literals and URLs defanged and invisible
    characters made visible. Names never become links; templates still escape."""
    return _shown(value, limit, defang_names)


def _u(value: Any, limit: int = 500) -> str:
    """A stored URL, capped first, then defanged as a URL."""
    return _shown(value, limit, defang_url)


def _shown(value: Any, limit: int, transform) -> str:
    text = value if isinstance(value, str) else str(value)
    extra = len(text) - limit
    out = visible_text(transform(text[:limit]), limit=10 * limit + 64)
    return out + (f" … {extra} more characters not shown" if extra > 0 else "")


def _codes(values) -> tuple[str, ...]:
    values = list(values or ())
    out = [_v(x, 200) for x in values[:MAX_ITEMS]]
    if len(values) > MAX_ITEMS:
        out.append(f"{len(values) - MAX_ITEMS} more not shown")
    return tuple(out)


def _or_not_recorded(value: Any, limit: int = 300) -> str:
    return _v(value, limit) if value not in (None, "") else "not recorded"


@dataclass(frozen=True)
class SnapshotInfo:
    snapshot_id: str
    created: TimeValue
    age: str
    mode: str
    banner: str
    same_owner_allowed: bool
    schema_version: int
    dashboard_schema_version: int
    package_version: str
    code_commit: str
    policy_version: str
    policy_sha256: str
    rules_sha256: str
    registry_digest: str
    exporter: str


def _age(seconds: float) -> str:
    if seconds < 0:
        return "a time after this computer's clock"
    seconds = int(seconds)
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    return f"{seconds // 86400} d {seconds % 86400 // 3600} h"


def snapshot_info(snap: Snapshot, now: float | None = None) -> SnapshotInfo:
    m = snap.manifest
    now = time.time() if now is None else now
    return SnapshotInfo(
        snapshot_id=_v(m.snapshot_id, 40),
        created=_time(m.created_at),
        age=_age(now - m.created_at),
        mode=m.mode,
        banner=V.MODE_BANNERS[m.mode],
        same_owner_allowed=snap.same_owner_allowed,
        schema_version=m.source.engine_schema_version,
        dashboard_schema_version=m.source.dashboard_schema_version,
        package_version=_v(m.source.package_version, 64),
        code_commit=_v(m.source.code_commit or "unknown commit", 64),
        policy_version=_v(m.policy.version, 64),
        policy_sha256=_v(m.policy.policy_sha256, 64),
        rules_sha256=_v(m.policy.rules_sha256, 64),
        registry_digest=_v(m.registry.digest, 64),
        exporter=_v(f"{m.exporter.name} {m.exporter.version}", 130),
    )


# --- Queue ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class QueueRow:
    case_id: int
    name: NameForms
    priority: str  # word
    priority_class: str
    score: str
    category: str
    match_strength: str
    sources: tuple[str, ...]
    first_seen: TimeValue
    last_seen: TimeValue
    scored_at: TimeValue
    policy_labels: tuple[str, ...]
    flags: tuple[str, ...]
    verdict: str | None
    status: str
    first_seen_ts: float = 0.0  # for counting by day; shown only through `first_seen`
    scored_ts: float | None = None


@dataclass(frozen=True)
class UnreadableRow:
    case_id: int
    name: NameForms
    reason: str
    state: Mark


@dataclass(frozen=True)
class QueueView:
    info: SnapshotInfo
    disclaimer: str
    scored: tuple[QueueRow, ...]
    unscored: tuple[QueueRow, ...]
    unreadable: tuple[UnreadableRow, ...]
    not_scored: Mark


_ORDER = {p: i for i, p in enumerate(PRIORITIES)} | {"no_action": len(PRIORITIES)}


def _engine_order(c: CaseSummary) -> tuple:
    # The same order as triage.list_cases: priority, then score (high first), then id.
    return (_ORDER.get(c.priority or "", len(PRIORITIES) + 1), -(c.score or 0), c.case_id)


def _summaries(snap: Snapshot) -> list[CaseSummary]:
    """`list_cases` parses the current score of every case. If any case is unreadable,
    read the others one by one, so one bad row never hides the Queue."""
    if not snap.unreadable:
        return list_cases(snap.conn)
    from brandsentinel.triage import CaseFilter

    ids = [r[0] for r in snap.conn.execute("SELECT id FROM cases ORDER BY id")]
    out = []
    for case_id in ids:
        if case_id in snap.unreadable:
            continue
        out.extend(list_cases(snap.conn, CaseFilter(case_id=case_id)))
    return sorted(out, key=_engine_order)


def _row(c: CaseSummary) -> QueueRow:
    priority = c.priority or ""
    return QueueRow(
        case_id=int(c.case_id),
        name=display_forms(c.host),
        priority=V.PRIORITY_WORDS.get(priority, _v(priority, 40)),
        priority_class=V.PRIORITY_CLASS.get(priority, "pr-none"),
        score="" if c.score is None else str(int(c.score)),
        category=_v(c.category or "", 100),
        match_strength=_v(c.match_strength, 20),
        sources=_codes(c.sources),
        first_seen=_time(c.first_seen),
        last_seen=_time(c.last_seen),
        scored_at=_time(c.scored_at),
        policy_labels=_codes(c.labels),
        flags=_codes(c.flags),
        verdict=_v(c.verdict, 40) if c.verdict else None,
        status=_v(c.status, 40),
        first_seen_ts=float(c.first_seen or 0.0),
        scored_ts=float(c.scored_at) if c.scored_at else None,
    )


def _unreadable_rows(snap: Snapshot) -> tuple[UnreadableRow, ...]:
    rows = []
    for case_id, reason in sorted(snap.unreadable.items()):
        name = snap.conn.execute(
            "SELECT k.name FROM cases c JOIN candidates k ON k.id = c.candidate_id WHERE c.id = ?",
            (case_id,),
        ).fetchone()
        rows.append(
            UnreadableRow(
                int(case_id), display_forms(name[0] if name else ""), reason, _mark(V.UNREADABLE)
            )
        )
    return tuple(rows)


def queue_view(snap: Snapshot, now: float | None = None) -> QueueView:
    summaries = _summaries(snap)
    scored = tuple(
        _row(c) for c in summaries if c.priority is not None and c.case_id not in snap.unreadable
    )
    unscored = tuple(
        _row(c) for c in summaries if c.priority is None and c.case_id not in snap.unreadable
    )
    return QueueView(
        info=snapshot_info(snap, now),
        disclaimer=DISCLAIMER,
        scored=scored,
        unscored=unscored,
        unreadable=_unreadable_rows(snap),
        not_scored=_mark(V.DECISION["not_scored"]),
    )


# --- generic recorded evidence --------------------------------------------------------------


@dataclass(frozen=True)
class Node:
    key: str
    text: str | None  # a leaf value, or None when it has children
    children: tuple[Node, ...] = ()
    note: str = ""  # "N more not shown", depth limit


def _leaf(value: Any) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return _v(value, 500)


# Keys whose values may quote exception messages, URLs or addresses from a failure. Only
# the error class (`kind`) is shown for them, anywhere in the tree.
_ERROR_KEYS = frozenset({"error", "errors", "message", "exception", "traceback", "detail"})
_CODE = re.compile(r"^[a-z0-9_.:-]{1,64}$")


def tree(key: str, value: Any, depth: int = 0) -> Node:
    """A bounded, escaped key/value tree of any recorded value (`dict[str, Any]` included)."""
    k = _v(key, 100)
    if str(key).lower() == "reason" and isinstance(value, str) and value:
        # A reason is shown when it is a code; free text may quote an error message.
        return Node(k, _v(value, 64) if _CODE.match(value) else "detail not shown (free text)")
    if str(key).lower() in _ERROR_KEYS and value not in (None, "", [], {}):
        if isinstance(value, list):
            kinds = ", ".join(_error_kind(x) for x in value[:MAX_ITEMS])
            return Node(k, kinds or "error recorded (class not shown)")
        return Node(k, _error_kind(value))
    if isinstance(value, dict):
        if depth >= MAX_DEPTH:
            return Node(k, None, (), "nested value not shown (depth limit)")
        items = list(value.items())
        kids = tuple(tree(str(ck), cv, depth + 1) for ck, cv in items[:MAX_ITEMS])
        extra = len(items) - MAX_ITEMS
        return Node(k, None, kids, f"{extra} more not shown" if extra > 0 else "")
    if isinstance(value, (list, tuple)):
        if depth >= MAX_DEPTH:
            return Node(k, None, (), "nested value not shown (depth limit)")
        kids = tuple(tree(str(i + 1), cv, depth + 1) for i, cv in enumerate(value[:MAX_ITEMS]))
        extra = len(value) - MAX_ITEMS
        if not kids and extra <= 0:
            return Node(k, "none")
        return Node(k, None, kids, f"{extra} more not shown" if extra > 0 else "")
    return Node(k, _leaf(value))


# --- Case -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class ReasonRow:
    rule: str
    points: int
    summary: str
    explanation: str
    evidence: tuple[str, ...]
    category: str


@dataclass(frozen=True)
class ReasonGroup:
    kind: str
    title: str
    rows: tuple[ReasonRow, ...]


@dataclass(frozen=True)
class HistoryRow:
    at: TimeValue
    priority: str
    category: str
    score: int
    policy_version: str


@dataclass(frozen=True)
class LabelRow:
    question: str
    value: str
    by: str
    at: TimeValue


@dataclass(frozen=True)
class Field_:
    label: str
    value: str
    mono: bool = False


@dataclass(frozen=True)
class EvidenceSection:
    title: str
    fields: tuple[Field_, ...]
    note: str = ""


@dataclass(frozen=True)
class Captured:
    title: str | None
    headings: tuple[str, ...]
    headings_note: str
    meta_description: str | None
    excerpt: str | None
    available: bool


@dataclass(frozen=True)
class CaseView:
    info: SnapshotInfo
    disclaimer: str
    case_id: int
    name: NameForms
    status: str
    sources: tuple[str, ...]
    readable: bool
    unreadable: Mark | None
    unreadable_reason: str
    scored: bool
    decision: Mark
    priority: str
    priority_class: str
    score: str
    category: str
    summary: str
    capped: Mark | None
    policy_note: str  # "" or the policy-differs line
    reasons: tuple[ReasonGroup, ...]
    context: tuple[tuple[str, str, tuple[str, ...]], ...]
    gaps: Mark | None
    gap_items: tuple[str, ...]
    manual_review: tuple[str, ...]
    flags: tuple[str, ...]
    provenance: tuple[Field_, ...]
    history: tuple[HistoryRow, ...]
    labels: tuple[LabelRow, ...]
    render_requests: tuple[int, ...]
    sections: tuple[EvidenceSection, ...]
    captured: Captured | None
    other: tuple[Node, ...]


def _error_kind(err: Any) -> str:
    """Only the error class is shown (`kind`, confirmed from fetcher.py and enrich);
    messages, URLs and addresses are never shown."""
    if isinstance(err, dict) and isinstance(err.get("kind"), str):
        return _v(err["kind"], 80)
    return "error recorded (class not shown)" if err else ""


_PAGE_CAPTURED = {"title", "headings", "meta_description", "text_excerpt"}


def _sections(b) -> tuple[EvidenceSection, ...]:
    s, d, inf, h = b.subject, b.discovery, b.infrastructure, b.http
    subject = EvidenceSection(
        "Subject",
        tuple(
            f
            for f in (
                Field_("Name", _v(defang_host(s.host), 300), True),
                Field_(
                    "Displayed form. May contain look-alike characters",
                    _v(defang_host(s.unicode_host), 300),
                    True,
                )
                if s.unicode_host and s.unicode_host != s.host
                else None,
                Field_("Registrable domain", _or_not_recorded(s.registrable_domain), True),
                Field_("Subject URL", _u(s.subject_url, 500), True) if s.subject_url else None,
                Field_("Case status", _v(s.status, 40), True),
            )
            if f is not None
        ),
    )
    hits = tuple(
        Field_(
            f"Hit {i + 1}",
            _v(", ".join(f"{k}={hv}" for k, hv in sorted(hit.items())), 300),
            True,
        )
        for i, hit in enumerate(d.hits[:MAX_ITEMS])
        if isinstance(hit, dict)
    )
    discovery = EvidenceSection(
        "Discovery",
        (
            Field_(
                "Sources",
                ", ".join(f"{_v(x.source, 40)} ({x.observations})" for x in d.sources)
                or "none recorded",
                True,
            ),
            Field_("Name match", _v(d.domain_match, 20), True),
            Field_("Matcher version", _v(d.matcher_version or "not recorded", 40), True),
            Field_("Suppressed by", _v(defang_host(d.suppressed_by), 200), True)
            if d.suppressed_by
            else Field_("Suppressed by", "not suppressed", True),
            *hits,
        ),
        "Names the engine did not keep are not in our local index."
        " That says nothing about the name.",
    )
    infra = EvidenceSection(
        "Infrastructure",
        (
            Field_("Enrichment", _v(inf.enrichment, 20), True),
            Field_(
                "Domain age (days)",
                "not recorded" if inf.domain_age_days is None else str(int(inf.domain_age_days)),
                True,
            ),
            *(
                Field_("Error", f"{_v(e.get('source', ''), 40)}: {_error_kind(e)}", True)
                for e in inf.errors[:MAX_ITEMS]
                if isinstance(e, dict)
            ),
        ),
    )
    http = EvidenceSection(
        "HTTP fetch",
        tuple(
            f
            for f in (
                Field_("Fetched", "yes" if h.fetched else "no", True),
                Field_("Outcome", _v(h.outcome or "not recorded", 60), True),
                Field_("Status", "not recorded" if h.status is None else str(int(h.status)), True),
                Field_("Final host", _or_not_recorded(h.final_host), True),
                Field_("Final URL", _u(h.final_url, 500), True) if h.final_url else None,
                Field_("Error", _error_kind(h.error), True) if h.error else None,
                *(
                    Field_(
                        f"Redirect {i + 1}",
                        _v(
                            " ".join(
                                x
                                for x in (
                                    defang_url(hop.url) if hop.url else "",
                                    str(hop.status) if hop.status is not None else "",
                                    f"address {hop.address}" if hop.address else "",
                                    f"location {defang_url(hop.location)}" if hop.location else "",
                                    f"via {hop.via}" if hop.via else "",
                                    f"error {hop.error}" if hop.error else "",
                                )
                                if x
                            ),
                            500,
                        ),
                        True,
                    )
                    for i, hop in enumerate(h.redirect_chain[:MAX_ITEMS])
                ),
            )
            if f is not None
        ),
    )
    return (subject, discovery, infra, http)


def _captured(b) -> Captured:
    p = b.page
    headings = tuple(_v(x, 300) for x in p.headings[:MAX_ITEMS])
    extra = len(p.headings) - MAX_ITEMS
    return Captured(
        title=_v(p.title, 500) if p.title else None,
        headings=headings,
        headings_note=f"{extra} more headings not shown" if extra > 0 else "",
        meta_description=_v(p.meta_description, 500) if p.meta_description else None,
        excerpt=_v(p.text_excerpt, 2000) if p.text_excerpt else None,
        available=bool(p.available),
    )


_SUBJECT_SHOWN = {"host", "unicode_host", "registrable_domain", "subject_url", "status"}
_DISCOVERY_SHOWN = {"domain_match", "hits", "matcher_version", "suppressed_by"}

# Fields that may carry exception messages, URLs or addresses from a failure. They are
# shown only by error class (`_error_kind`), never as recorded text.
_HTTP_HIDDEN = {"error", "attempts"}
_INFRA_HIDDEN = {"errors"}


def _other(b) -> tuple[Node, ...]:
    """Every recorded block not shown above, bounded and escaped, so nothing is dropped
    silently. Fields shown in their own section are left out; failure details that may
    quote messages are left out with a note."""
    data = b.model_dump(mode="json")
    nodes = []
    for key, value in data.items():
        if key == "schema_version":
            continue
        if key == "subject":
            value = {k: v for k, v in value.items() if k not in _SUBJECT_SHOWN}
        elif key == "discovery":
            value = {k: v for k, v in value.items() if k not in _DISCOVERY_SHOWN}
        elif key == "page":
            value = {k: v for k, v in value.items() if k not in _PAGE_CAPTURED}
        elif key == "infrastructure":
            value = {
                k: v
                for k, v in value.items()
                if k not in _INFRA_HIDDEN | {"enrichment", "domain_age_days"}
            }
        elif key == "http":
            shown = {"fetched", "outcome", "status", "final_host", "final_url", "redirect_chain"}
            value = {k: v for k, v in value.items() if k not in _HTTP_HIDDEN | shown}
            node = tree(key, value)
            nodes.append(
                Node(
                    node.key,
                    node.text,
                    node.children,
                    "fetch attempt details not shown: they may quote error messages",
                )
            )
            continue
        nodes.append(tree(key, value))
    return tuple(nodes)


def case_view(snap: Snapshot, case_id: int, now: float | None = None) -> CaseView | None:
    """The case page, or None when the snapshot has no such case."""
    info = snapshot_info(snap, now)
    case_id = int(case_id)
    if case_id in snap.unreadable:
        row = _unreadable_rows(snap)
        name = next(r.name for r in row if r.case_id == case_id)
        return _empty_case(info, case_id, name, unreadable=snap.unreadable[case_id])
    report = load_case(snap.conn, case_id)
    if report is None:
        return None
    s, b, p = report.summary, report.bundle, report.result
    labels = tuple(
        LabelRow(
            _v(q, 60),
            _v(v.get("value"), 60),
            _v(v.get("by") or "not recorded", 100),
            _time(v.get("at")),
        )
        for q, v in sorted(report.analyst_labels.items())
    )
    history = tuple(
        HistoryRow(
            _time(h["at"]),
            V.PRIORITY_WORDS.get(h["priority"], _v(h["priority"], 40)),
            _v(h["category"], 100),
            int(h["score"]),
            _v(h["policy_version"], 60),
        )
        for h in report.history
    )
    base = dict(
        info=info,
        disclaimer=DISCLAIMER,
        case_id=case_id,
        name=display_forms(s.host, b.subject.unicode_host if b else None),
        status=_v(s.status, 40),
        sources=_codes(s.sources),
        readable=True,
        unreadable=None,
        unreadable_reason="",
        history=history,
        labels=labels,
        render_requests=tuple(int(r) for r in report.render_requests),
    )
    if p is None or b is None:
        return CaseView(
            **base,
            scored=False,
            decision=_mark(V.DECISION["not_scored"]),
            priority="",
            priority_class="pr-none",
            score="",
            category="",
            summary="",
            capped=None,
            policy_note="",
            reasons=(),
            context=(),
            gaps=None,
            gap_items=(),
            manual_review=(),
            flags=(),
            provenance=(),
            sections=(),
            captured=None,
            other=(),
        )
    groups = []
    for kind, title in V.REASON_KINDS:
        rows = tuple(
            ReasonRow(
                _v(r.rule, 80),
                int(r.points),
                _v(r.summary, 500),
                _v(r.explanation, 1000),
                _codes(r.evidence),
                _v(r.category or "", 60),
            )
            for r in p.reasons
            if r.kind == kind
        )
        if rows:
            groups.append(ReasonGroup(kind, title, rows))
    others = tuple(r for r in p.reasons if r.kind not in {k for k, _ in V.REASON_KINDS})
    if others:
        groups.append(
            ReasonGroup(
                "other",
                "Other",
                tuple(
                    ReasonRow(
                        _v(r.rule, 80),
                        int(r.points),
                        _v(r.summary, 500),
                        _v(r.explanation, 1000),
                        _codes(r.evidence),
                        _v(r.category or "", 60),
                    )
                    for r in others
                ),
            )
        )
    policy_note = ""
    if p.policy_version != info.policy_version:
        policy_note = (
            f"Scored under policy {_v(p.policy_version, 60)};"
            f" the snapshot's current policy is {info.policy_version}."
        )
    return CaseView(
        **base,
        scored=True,
        decision=_mark(V.DECISION["scored"]),
        priority=V.PRIORITY_WORDS.get(p.priority, _v(p.priority, 40)),
        priority_class=V.PRIORITY_CLASS.get(p.priority, "pr-none"),
        score=str(int(p.score)),
        category=_v(p.category, 100),
        summary=_v(p.summary, 1000),
        capped=_mark(V.TRACE["capped"]) if p.capped else None,
        policy_note=policy_note,
        reasons=tuple(groups),
        context=tuple(
            (_v(c.label, 80), _v(c.explanation, 1000), _codes(c.evidence)) for c in p.context
        ),
        gaps=_mark(V.GAPS["named" if p.unknowns else "none"]),
        gap_items=_codes(p.unknowns),
        manual_review=_codes(p.manual_review),
        flags=_codes(p.flags),
        provenance=(
            Field_("Policy", _v(p.policy_version, 60), True),
            Field_("Bundle schema", _v(p.bundle_schema, 40), True),
            Field_("Bundle sha256", _v(p.bundle_sha256, 80), True),
            Field_("Scored at", (history[-1].at.text if history else "unknown"), True),
            Field_(
                "Round",
                "not recorded"
                if b.http.analysis_round is None
                else str(int(b.http.analysis_round)),
                True,
            ),
        ),
        sections=_sections(b),
        captured=_captured(b),
        other=_other(b),
    )


def _empty_case(info: SnapshotInfo, case_id: int, name: NameForms, *, unreadable: str) -> CaseView:
    return CaseView(
        info=info,
        disclaimer=DISCLAIMER,
        case_id=case_id,
        name=name,
        status="",
        sources=(),
        readable=False,
        unreadable=_mark(V.UNREADABLE),
        unreadable_reason=unreadable,
        scored=False,
        decision=_mark(V.UNREADABLE),
        priority="",
        priority_class="pr-none",
        score="",
        category="",
        summary="",
        capped=None,
        policy_note="",
        reasons=(),
        context=(),
        gaps=None,
        gap_items=(),
        manual_review=(),
        flags=(),
        provenance=(),
        history=(),
        labels=(),
        render_requests=(),
        sections=(),
        captured=None,
        other=(),
    )


def case_ids(view: QueueView) -> tuple[int, ...]:
    return tuple(r.case_id for r in (*view.scored, *view.unscored, *view.unreadable))


# --- served Queue: validated filters and paging (PV5-1) -----------------------------------

PER_PAGE = 100
SHOW = (("all", "All cases"), ("scored", "Scored"), ("unscored", "Not scored yet"),
        ("unreadable", "Cannot be read"))  # fmt: skip


def _category_options() -> tuple[tuple[str, str], ...]:
    from brandsentinel.policy.scorer import CATEGORIES

    return (("", "Any category"), *((c, c) for c in CATEGORIES))


PRIORITY_OPTIONS = (("", "Any priority"), *((k, w) for k, w in V.PRIORITY_WORDS.items()))
EVIDENCE_OPTIONS = (
    ("", "Any evidence"), ("read", "Page read"), ("unseen", "Answered, content not seen"),
    ("error", "Error answer"), ("redirect", "Redirect not followed"),
    ("not_fetched", "No page request"), ("unscored", "Not looked at yet"),
)  # fmt: skip
VERDICT_OPTIONS = (("", "Any review state"), ("none", "No analyst verdict"),
                   ("any", "Has an analyst verdict"))  # fmt: skip
_BRAND = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_UNSEEN = frozenset({"error", "redirect", "script", "empty", "failed", "not_fetched"})


class FilterError(ValueError):
    """A query parameter outside its fixed set; the request is refused, not guessed."""


@dataclass(frozen=True)
class QueueFilter:
    priority: str = ""
    category: str = ""
    show: str = "all"
    page: int = 1
    brand: str = ""
    evidence: str = ""
    verdict: str = ""
    # Filled by `filter_queue`.
    total: int = 0
    group_totals: tuple[int, int, int] = (0, 0, 0)  # scored, unscored, unreadable (matching)
    start: int = 0
    end: int = 0
    prev: tuple = ()
    next: tuple = ()
    priority_options: tuple = PRIORITY_OPTIONS
    category_options: tuple = ()
    show_options: tuple = SHOW
    evidence_options: tuple = EVIDENCE_OPTIONS
    verdict_options: tuple = VERDICT_OPTIONS
    brand_options: tuple = ()

    @classmethod
    def parse(cls, params) -> QueueFilter:
        """Only fixed codes and a bounded page number are accepted."""
        allowed = {"priority", "category", "show", "page", "brand", "evidence", "verdict"}
        if set(params) - allowed or any(len(params.getlist(k)) > 1 for k in params):
            raise FilterError("unexpected parameter")
        priority = params.get("priority", "")
        category = params.get("category", "")
        show = params.get("show", "all")
        page_text = params.get("page", "1")
        if priority not in dict(PRIORITY_OPTIONS):
            raise FilterError("priority")
        if category not in dict(_category_options()):
            raise FilterError("category")
        if show not in dict(SHOW):
            raise FilterError("show")
        if not page_text.isdigit() or not 1 <= int(page_text) <= 10_000:
            raise FilterError("page")
        brand = params.get("brand", "")
        evidence = params.get("evidence", "")
        verdict = params.get("verdict", "")
        if brand and not _BRAND.fullmatch(brand):
            raise FilterError("brand")
        if evidence not in dict(EVIDENCE_OPTIONS):
            raise FilterError("evidence")
        if verdict not in dict(VERDICT_OPTIONS):
            raise FilterError("verdict")
        return cls(priority=priority, category=category, show=show, page=int(page_text),
                   brand=brand, evidence=evidence, verdict=verdict)  # fmt: skip

    @property
    def narrowed(self) -> bool:
        return bool(self.priority or self.category or self.brand or self.evidence or self.verdict)

    def params(self, page: int) -> dict:
        return {"priority": self.priority, "category": self.category,
                "show": "" if self.show == "all" else self.show, "brand": self.brand,
                "evidence": self.evidence, "verdict": self.verdict, "page": page}  # fmt: skip


def _row_matches(r: QueueRow, f: QueueFilter, priority_code: dict, facets=None) -> bool:
    if f.priority and priority_code.get(r.priority) != f.priority:
        return False
    if f.category and r.category != f.category:
        return False
    if f.verdict and (r.verdict is None) != (f.verdict == "none"):
        return False
    seen, brands = (facets or {}).get(r.case_id, ("", ()))
    if f.brand and f.brand not in brands:
        return False
    if f.evidence == "unseen":
        return seen in _UNSEEN
    return not (f.evidence and seen != f.evidence)


def filter_queue(
    base: QueueView, f: QueueFilter, facets: dict | None = None, brands: tuple = ()
) -> tuple[QueueView, QueueFilter]:
    """Filter and page a Queue view that was built once for the snapshot. Scored, unscored
    and unreadable cases stay separate groups, in that order, and are paged together: a
    page holds at most PER_PAGE rows of all three, and the counts cover all three. Unscored
    and unreadable cases have no readable priority or category, so a priority or category
    filter never matches them. `facets` maps a case id to (what was seen, brand ids) for
    the evidence and brand filters; `brands` are the (id, name) options."""
    import dataclasses

    words = {w: k for k, w in V.PRIORITY_WORDS.items()}
    scored = [
        r for r in base.scored if f.show in ("all", "scored") and _row_matches(r, f, words, facets)
    ]
    unscored = (
        [r for r in base.unscored if _row_matches(r, f, words, facets)]
        if f.show in ("all", "unscored") and not (f.priority or f.category)
        else []
    )
    unreadable = list(base.unreadable) if f.show in ("all", "unreadable") and not f.narrowed else []
    rows = [(0, r) for r in scored] + [(1, r) for r in unscored] + [(2, u) for u in unreadable]
    total = len(rows)
    pages = max(1, -(-total // PER_PAGE))
    page = min(f.page, pages)
    lo, hi = (page - 1) * PER_PAGE, min(page * PER_PAGE, total)
    shown = rows[lo:hi]
    view = dataclasses.replace(
        base,
        scored=tuple(r for g, r in shown if g == 0),
        unscored=tuple(r for g, r in shown if g == 1),
        unreadable=tuple(r for g, r in shown if g == 2),
    )
    filt = dataclasses.replace(
        f,
        page=page,
        total=total,
        group_totals=(len(scored), len(unscored), len(unreadable)),
        start=lo + 1 if total else 0,
        end=hi,
        prev=tuple(f.params(page - 1).items()) if page > 1 else (),
        next=tuple(f.params(page + 1).items()) if page < pages else (),
        category_options=_category_options(),
        brand_options=(("", "Any brand"), *brands),
    )
    return view, filt
