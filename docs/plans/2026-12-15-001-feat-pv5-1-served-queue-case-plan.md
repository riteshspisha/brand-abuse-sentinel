---
title: PV5-1 reduced snapshot exporter and served Queue and case - Plan
date: 2026-12-15
type: feat
status: implemented on a local branch (development-tested); not merged, not promoted
---

# PV5-1: reduced snapshot exporter and served Queue and case

The public summary of the owner-approved PV5-1 plan (revision 2). The full plan, its
independent review and the disposition are kept outside the repository with the
product-design records. It builds on
[PV5-0](2026-12-14-002-feat-pv5-0-snapshot-queue-case-plan.md).

## Scope

- **In scope:**
  - a reduced, versioned snapshot format, `bs-dashboard-snapshot/1`, that is a strict
    subset of store schema v5 (`dashboard/schema_dashboard_v1.py`);
  - a development exporter for a **closed** store (`dashboard/export.py`);
  - the reader changes, with a pinned publisher uid (`dashboard/snapshot.py`);
  - the existing Queue and case pages served on IPv4 loopback with sign-in, with htmx
    filtering and paging (`dashboard/app.py`, `holder.py`, `security.py`, `config.py`,
    `serve.py`);
  - linear-time, non-recursive defanging (F7) and IPv6 literals.
- **Out of scope:**
  - exporting a store that is being written, and any production export, service unit or
    CLI subcommand (PV5-2, after engineering review of the store-opening rules);
  - Today, Coverage & Health and Watchlist;
  - analyst writes (labels, dispositions);
  - remote access;
  - changes to `store/`, `triage/`, `policy/`, `cli.py`, `net/`, `sandbox/`, migrations or
    the shared test infrastructure.
- **Dependencies:** FastAPI, uvicorn and httpx in a separate `dashboard` dependency group.
  The core dependencies, the `dev` group, the wheel and the sandbox image are unchanged.
- **Sequencing:** not merged before the B7 release commit and the review that then applies.

## Requirements

| ID | Requirement |
|---|---|
| P1-1 | The exporter never writes to its source and never opens it with SQLite: a closed store is read once from an `O_NOFOLLOW` descriptor, its identity re-checked, and an open store (`-wal`, `-shm` or `-journal` present) refused |
| P1-2 | The exporter refuses root, relative paths, production stores, marked copies and linked database files, using the engine's own read-only store checks |
| P1-3 | Publication is atomic and locked; an interruption keeps `CURRENT` on the last valid snapshot; retention never removes the current or a recent snapshot |
| P1-4 | The reader refuses everything PV5-0 refuses, a snapshot from an account other than the configured publisher, and the PV5-0 format |
| P1-5 | Parity: the engine readers give the same case data on the snapshot as on the source |
| P1-6 | The server binds only an IPv4 loopback address from a configuration the dashboard account cannot change, answers only GET and HEAD (and the sign-in POST), only for the configured Host, after single-use-token sign-in, with the security headers on every response |
| P1-7 | Refresh never mixes snapshots; an invalid replacement keeps the last valid one with a banner; no snapshot shows the named error page |
| P1-8 | Text is capped (16 KiB) before defanging; nested URLs and IPv6 candidates are defanged without recursion or backtracking, in linear time, for inputs up to 1 MiB |
| P1-9 | The PV5-0 hostile-input, accessibility and wording rules hold on the served pages |

## Verification

`tests/unit/dashboard/` and `tests/unit/dashboard/served/` (with the `dashboard` group),
offline. Development validation used engine-generated results from
`docs/demo/offline_demo.py` on the synthetic lab sites. See
[Analyst dashboard](../development/dashboard.md).

## Promotion (D9)

None. The wheel ships the whole package, so a later merge changes the next wheel and
sandbox image. The dashboard stays development-only until a separately gated promotion,
and production export needs PV5-2.
