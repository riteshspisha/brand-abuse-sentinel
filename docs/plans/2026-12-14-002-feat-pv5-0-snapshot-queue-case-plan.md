---
title: PV5-0 read-only snapshot boundary, Queue and case page - Plan
date: 2026-12-14
type: feat
status: implemented on a local branch (development-tested); not merged, not promoted
---

# PV5-0: read-only snapshot boundary, Queue and case page

The public summary of the owner-approved PV5-0 plan. The full plan and its two independent
reviews are kept outside the repository with the product-design records.

## Scope

- **In scope:** a validated read-only snapshot reader (`dashboard/snapshot.py`); view models
  for the Queue and the case page, built only from `triage.list_cases` and `triage.load_case`
  (`dashboard/views.py`); Jinja2 templates in the accepted DP-2 design tokens; a static
  development preview (`python -m brandsentinel.dashboard.preview`).
- **Out of scope:**
  - the snapshot exporter;
  - any listener (FastAPI and HTMX come in PV5-1, separately gated, localhost-only);
  - Today, Coverage & Health and Watchlist;
  - new dependencies, schema changes, and changes to `store/`, `triage/`, `policy/`,
    `cli.py`, `net/` or `sandbox/`.
- **Sequencing:** developed in parallel with B7. Not merged before the B7 release commit
  (B7 plan, KTD11) and the review that then applies.

## Requirements

| ID | Requirement |
|---|---|
| P0-1 | The dashboard never opens the live store; it reads only a published `bs-snapshot/1` snapshot and refuses any other input with a named error |
| P0-2 | The snapshot is identified by its manifest, verified by size and sha256 of the inode SQLite reads, schema v5 exactly, and integrity-checked |
| P0-3 | Readers run under a read-only, defensive, authorizer-restricted connection |
| P0-4 | A stored row this version cannot read is named per case and hides nothing else |
| P0-5 | Untrusted text is escaped, invisible characters are made visible, names and URLs are defanged and never links; pages make no network request (CSP `default-src 'none'`) |
| P0-6 | Product semantics: a priority is not a finding of fraud; unscored is not low priority; unknown is not benign; no percentages; "not in our local index"; label and score history shown as the engine stores them |
| P0-7 | Accessibility at implementation time: landmarks, heading order, captions, marks beside words, contrast in both themes, focus rule, no motion, 320 px reflow; human evaluation outstanding |

## Verification

`tests/unit/dashboard/`, offline. See [Analyst dashboard](../development/dashboard.md).

## Promotion (D9)

None. The wheel ships the whole package, so a later merge changes the next wheel and sandbox
image. The dashboard stays development-only until a separately gated promotion.
