"""State words and marks, copied from the accepted capability contract.

Source: `r7-contract/1.1` (marks §1; decision §3.5; known gaps §3.7; trace §3.10), the
DP-2 accepted baseline. Words are copied exactly; any addition is listed in
`PV5_ADDITIONS` with its reason. CSS classes come only from these fixed tables, never
from data.
"""

from __future__ import annotations

from dataclasses import dataclass

CONTRACT = "r7-contract/1.1"

# Mark name -> CSS class. Form carries the state; hue only attention and unknown.
MARKS = {
    "solid": "mk-solid",
    "half": "mk-half",
    "hollow": "mk-hollow",
    "clock": "mk-clock",
    "dash": "mk-dash",
    "slashed": "mk-slashed",
    "cross": "mk-cross",
    "hatched": "mk-hatched",
}


@dataclass(frozen=True)
class State:
    word: str
    mark: str  # a key of MARKS
    means: str

    @property
    def mark_class(self) -> str:
        return MARKS[self.mark]


DECISION = {
    "not_scored": State(
        "Not scored yet", "hollow", "No score row. There is no priority, and that is not low risk."
    ),
    # PV5-0 addition (see PV5_ADDITIONS): provisional/final needs E2.
    "scored": State(
        "Scored",
        "half",
        "Whether this score is provisional or final is not shown in this version.",
    ),
}

GAPS = {
    "none": State(
        "No known gaps in the applicable checks",
        "solid",
        "The latest score lists no unknowns. Still not complete knowledge.",
    ),
    "named": State("Known gaps", "hatched", "The latest score lists unknowns, named here."),
}

TRACE = {
    "capped": State(
        "Held at P3", "solid", "The priority cap applied: no abuse evidence observed yet."
    ),
    "label": State("Analyst label", "solid", "A person's disposition, attributed and timed."),
    "no_record": State(
        "No record",
        "hatched",
        "Nothing in the local index. A statement about our records, not about the name.",
    ),
}

UNREADABLE = State(
    "Stored decision cannot be read by this version",
    "hatched",
    "The stored row does not match what this version reads. Nothing is shown in its place.",
)

# PV5-ISHA addition: a score no analyst has reviewed is provisional, whatever its priority.
PROVISIONAL = State(
    "Provisional",
    "dash",
    "Set by the rules alone. No analyst has reviewed it, so it is not a finding.",
)

PV5_ADDITIONS = {
    "provisional": "A scored case with no analyst verdict is marked provisional beside its "
    "priority (owner instruction, PV5-ISHA), so a rule's ranking is never read as confirmed.",
    "decision.scored": "r7 §3.5 has provisional and final; deriving them needs pending-stage data "
    "(question E2). Until then a scored case says so with the half mark.",
    "unreadable": "A stored row this version cannot validate is named, not hidden or guessed.",
}

PRIORITY_WORDS = {"P1": "P1", "P2": "P2", "P3": "P3", "P4": "P4", "no_action": "No action"}
PRIORITY_CLASS = {
    "P1": "pr-p1",
    "P2": "pr-p2",
    "P3": "pr-p3",
    "P4": "pr-p4",
    "no_action": "pr-none",
}

REASON_KINDS = (
    ("abuse", "Abuse evidence"),
    ("supporting", "Supporting evidence"),
    ("relief", "Relief"),
)

DISCLAIMER_SOURCE = "brandsentinel.triage.report.DISCLAIMER"

MODE_BANNERS = {
    "production": "Snapshot of the production store.",
    "lab": "Snapshot of the synthetic lab (RD-1). Examples, not a measure of detection.",
    "development": "Development snapshot, read from a development store. Not production.",
}

LABEL_HISTORY_NOTE = "Latest answer per question. The engine does not keep earlier answers."
SCORE_HISTORY_NOTE = "Stored decisions are never rewritten."
CONTEXT_NOTE = "Context. Does not change the score."
CAPTURED_NOTE = "Text captured from the page. Untrusted, shown as text."
RECORDED_NOTE = "Recorded evidence as stored. Values may quote the page; shown as text."
NOT_LIVE = "Not live."
ENGINE_VALUE = "engine value"
NOT_BUILT: tuple[str, ...] = ()

# What an analyst can do, and where. "Here" means this dashboard, read-only.
CAPABILITIES = (
    (
        "Rank and read cases, with every rule, point and evidence reference",
        "Here",
        "From the snapshot; scores are as stored.",
    ),
    (
        "Find a name, address, name server, registrar or registry entry",
        "Here",
        "Look up searches this snapshot only. No record is not a statement about the name.",
    ),
    (
        "See related cases (shared name server, address, registrar, destination)",
        "Here",
        "Shared hosting is common and is not proof of one operator.",
    ),
    (
        "See what is watched and why",
        "Here",
        "Suggestions come from recorded evidence; nobody saved them.",
    ),
    (
        "Record a verdict or answer a decision question",
        "Command line",
        "brandsentinel -c CONFIG cases label CASE --verdict VALUE --by NAME. The dashboard"
        " cannot write; a label shows after the next snapshot.",
    ),
    (
        "Check whether a name would match the registry",
        "Command line",
        "brandsentinel -c CONFIG match NAME. Offline; nothing is contacted.",
    ),
    (
        "Look at a new name or read a page again",
        "Needs approval",
        "Contacts third parties: a separate, approved run (submit or a scoped run).",
    ),
    ("Add a name to a personal watchlist", "Not available", "No analyst write path exists yet."),
    (
        "Live updates",
        "Not available",
        "Pages show the last published snapshot. A new export replaces it within the refresh"
        " interval.",
    ),
    (
        "Monitor impersonating social accounts",
        "Not available",
        "Accounts in the registry are an inventory; no source finds lookalike accounts.",
    ),
    (
        "Rescore or change the policy",
        "Not here",
        "cases rescore on the command line adds a new score row; stored scores are never"
        " rewritten.",
    ),
)
