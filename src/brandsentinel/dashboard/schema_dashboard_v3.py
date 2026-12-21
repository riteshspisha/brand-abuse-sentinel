"""The reduced dashboard snapshot schema, `dashboard_schema` version 3.

Two parts. `COLUMNS` is a strict subset of store schema v5: the tables and columns that
the engine's own triage readers (`triage.list_cases`, `triage.load_case`,
`policy.scorer.latest_score`) and the dashboard read, with the same names, so those
readers run unchanged. Its constraints are its own: `scores.bundle_json` and `result_json`
are NULL except on a case's current and latest rows. The structure hash is pinned here and
checked by a test against `DDL`.

`DERIVED` is written by the exporter: the Brand Registry's entries from the registry file in
force, per-source discovery summaries counted from the store, and (new in version 3) how each
name was found, the names a sweep could not resolve, the work still queued, scheduled
rechecks and the scoring rules in force. Nothing in it is page text or an error message.

What is left out, and why, is in `docs/development/dashboard.md` ("Reduced snapshot").
"""

import hashlib
import json
import sqlite3

VERSION = 3
ENGINE_SCHEMA_VERSION = 5

DDL = """
CREATE TABLE dashboard_schema (
    version               INTEGER NOT NULL,
    engine_schema_version INTEGER NOT NULL,
    exported_at           REAL NOT NULL
);
CREATE TABLE candidates (
    id                 INTEGER PRIMARY KEY,
    name               TEXT NOT NULL,
    registrable_domain TEXT,
    match_strength     TEXT NOT NULL,
    first_seen         REAL NOT NULL,
    last_seen          REAL NOT NULL
);
CREATE TABLE cases (
    id           INTEGER PRIMARY KEY,
    candidate_id INTEGER NOT NULL,
    status       TEXT NOT NULL,
    priority     TEXT,
    category     TEXT,
    created_at   REAL NOT NULL,
    updated_at   REAL NOT NULL,
    score_id     INTEGER
);
CREATE TABLE candidate_sources (
    candidate_id INTEGER NOT NULL,
    source       TEXT NOT NULL,
    PRIMARY KEY (candidate_id, source)
);
CREATE TABLE scores (
    id             INTEGER PRIMARY KEY,
    case_id        INTEGER NOT NULL,
    analysis_round INTEGER,
    policy_version TEXT NOT NULL,
    bundle_schema  TEXT NOT NULL,
    bundle_sha256  TEXT NOT NULL,
    bundle_json    TEXT,
    result_json    TEXT,
    priority       TEXT NOT NULL,
    category       TEXT NOT NULL,
    score          INTEGER NOT NULL,
    created_at     REAL NOT NULL
);
CREATE INDEX scores_case ON scores (case_id, id);
CREATE TABLE labels (
    id          INTEGER PRIMARY KEY,
    case_id     INTEGER NOT NULL,
    question    TEXT NOT NULL,
    value       TEXT NOT NULL,
    labelled_by TEXT,
    created_at  REAL NOT NULL
);
CREATE INDEX labels_case ON labels (case_id);
CREATE TABLE facts (
    id         INTEGER PRIMARY KEY,
    case_id    INTEGER NOT NULL,
    name       TEXT NOT NULL,
    value_json TEXT NOT NULL
);
CREATE INDEX facts_case_name ON facts (case_id, name);
CREATE TABLE registry_entries (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    brand       TEXT NOT NULL,
    value       TEXT NOT NULL,
    detail      TEXT,
    status      TEXT NOT NULL,
    suppresses  INTEGER NOT NULL,
    source      TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE TABLE discovery_sources (
    source          TEXT PRIMARY KEY,
    candidates      INTEGER NOT NULL,
    first_seen      REAL,
    last_seen       REAL,
    last_message_at REAL
);
CREATE TABLE discovery_targets (
    source      TEXT NOT NULL,
    target      TEXT NOT NULL,
    status      TEXT NOT NULL,
    started_at  REAL NOT NULL,
    finished_at REAL,
    registered  INTEGER,
    new_count   INTEGER,
    checked     INTEGER,
    absent      INTEGER,
    not_checked INTEGER,
    PRIMARY KEY (source, target)
);
CREATE TABLE unresolved_names (
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    name   TEXT NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (source, target, name)
);
CREATE TABLE case_discovery (
    case_id     INTEGER PRIMARY KEY,
    source      TEXT NOT NULL,
    observed_at REAL NOT NULL,
    target      TEXT,
    method      TEXT,
    hits_json   TEXT NOT NULL,
    dns_json    TEXT NOT NULL
);
CREATE TABLE work_counts (
    stage  TEXT NOT NULL,
    status TEXT NOT NULL,
    jobs   INTEGER NOT NULL,
    oldest REAL,
    PRIMARY KEY (stage, status)
);
CREATE TABLE rechecks (
    case_id    INTEGER NOT NULL,
    not_before REAL NOT NULL,
    PRIMARY KEY (case_id, not_before)
);
CREATE TABLE policy_rules (
    rule    TEXT PRIMARY KEY,
    kind    TEXT NOT NULL,
    points  INTEGER NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE policy_thresholds (
    priority TEXT PRIMARY KEY,
    minimum  INTEGER NOT NULL
);
CREATE TABLE coverage_gaps (
    id         INTEGER PRIMARY KEY,
    source     TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at   REAL
);
CREATE TABLE totals (
    name  TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""

# Columns copied, per table, in this order (the exporter reads exactly these).
COLUMNS = {
    "candidates": ("id", "name", "registrable_domain", "match_strength", "first_seen", "last_seen"),
    "cases": (
        "id", "candidate_id", "status", "priority", "category", "created_at", "updated_at",
        "score_id",
    ),
    "candidate_sources": ("candidate_id", "source"),
    "scores": (
        "id", "case_id", "analysis_round", "policy_version", "bundle_schema", "bundle_sha256",
        "bundle_json", "result_json", "priority", "category", "score", "created_at",
    ),
    "labels": ("id", "case_id", "question", "value", "labelled_by", "created_at"),
    "facts": ("id", "case_id", "name", "value_json"),
}  # fmt: skip
TABLES = tuple(COLUMNS)
# Columns the exporter fills with values it derives, per table.
DERIVED = {
    "registry_entries": (
        "kind", "brand", "value", "detail", "status", "suppresses", "source", "recorded_at",
    ),
    "discovery_sources": ("source", "candidates", "first_seen", "last_seen", "last_message_at"),
    "discovery_targets": (
        "source", "target", "status", "started_at", "finished_at", "registered", "new_count",
        "checked", "absent", "not_checked",
    ),
    "unresolved_names": ("source", "target", "name", "reason"),
    "case_discovery": (
        "case_id", "source", "observed_at", "target", "method", "hits_json", "dns_json",
    ),
    "work_counts": ("stage", "status", "jobs", "oldest"),
    "rechecks": ("case_id", "not_before"),
    "policy_rules": ("rule", "kind", "points", "summary"),
    "policy_thresholds": ("priority", "minimum"),
    "coverage_gaps": ("source", "started_at", "ended_at"),
    "totals": ("name", "value"),
}  # fmt: skip
# Only these facts are read (render requests and decisions, `triage.pending_render_requests`).
FACT_NAMES = ("render_request", "render_decision")

STRUCTURE_QUERY = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
STRUCTURE_SHA256 = "bb41fd12d80bb2bffdc443b2850da48608a44ee24d44935473b0d8c6157acd1e"


def canonical_structure(conn: sqlite3.Connection) -> str:
    rows = [list(r) for r in conn.execute(STRUCTURE_QUERY)]
    return json.dumps(rows, ensure_ascii=True, separators=(",", ":"))


def structure_sha256(conn: sqlite3.Connection) -> str:
    return hashlib.sha256(canonical_structure(conn).encode("ascii")).hexdigest()


def create(conn: sqlite3.Connection, exported_at: float) -> None:
    conn.executescript(DDL)
    conn.execute(
        "INSERT INTO dashboard_schema VALUES (?, ?, ?)",
        (VERSION, ENGINE_SCHEMA_VERSION, exported_at),
    )
