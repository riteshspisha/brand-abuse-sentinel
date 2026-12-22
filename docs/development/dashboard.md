# Analyst dashboard (development)

!!! warning "Development only"
    The dashboard is **development-tested code**. It is not installed or promoted, nothing
    in production runs it, and no production store is exported. The served dashboard binds
    only an IPv4 loopback address. Today's analyst interfaces remain the CLI, the static
    HTML reports and CSV ([Status](../project/status.md)).

`src/brandsentinel/dashboard/` is a public **landing page** and, behind sign-in, a
read-only analyst workspace over a published **snapshot** of a store: **Today**, the
**Queue** and **case page**, **Look up**, **Watchlist**, **Overview**, **Coverage &
Health** and a **Knowledge Center**. The dashboard never opens a store: it does not call
`open_store`, does not load the pipeline configuration and does not know where the data
directory is. It runs the engine's own readers (`triage.list_cases`, `triage.load_case`)
on the snapshot, so it shows the same data `cases show --json` prints, and renders
server-side with Jinja2 autoescaping and a strict Content Security Policy.

There are four parts, each a separate development entry point:

| Part | Module | What it does |
|---|---|---|
| Exporter | `dashboard/export.py` | publishes a reduced snapshot of a development store |
| Automatic feed | `dashboard/feed.py` | publishes a new snapshot when the development store changes (PV5-ISHA) |
| Static preview | `dashboard/preview.py` | writes the pages as files (PV5-0) |
| Served dashboard | `dashboard/serve.py`, `app.py`, `holder.py`, `security.py`, `config.py` | serves the same pages on `127.0.0.1` with sign-in (PV5-1) |

## Local quickstart

Run the [offline demo](../guide/demo.md#run-it) first. It installs the dashboard group
and seeds five synthetic cases. Use the same checkout and non-root account for all
terminals. Run each block from the repository root with no `BRANDSENTINEL_*` overrides.
Use only your private demo directory, outside version control. Never use production
paths or credentials. Keep login tokens, snapshots and collected evidence private.

### Configure and check the port

This writes a development configuration only when missing. It preserves local edits
on repeat runs. Run this check before each start. If the port is occupied, stop here
and choose a free port in your own configuration. The dashboard reads a separate
snapshot directory. Reserve a distinct runtime directory, snapshot root and port
for each instance.

```sh
DEMO="$HOME/.brandsentinel-demo"
.venv/bin/python - "$DEMO" <<'PYTHON'
import os
import socket
import sys
from pathlib import Path
from brandsentinel.dashboard.config import DashboardConfig, load

os.umask(0o077)
base = Path(sys.argv[1])
if not (base / "data" / "brandsentinel.db").is_file():
    raise SystemExit("Run the offline demo first")
path = base / "dashboard.json"
if not path.exists():
    config = DashboardConfig(
        snapshot_root=str(base / "snapshots"), publisher_uid=os.geteuid(),
        runtime_dir=str(base / "runtime"), development=True,
        host="127.0.0.1", port=18772, refresh_seconds=2,
    )
    with path.open("x") as stream:
        stream.write(config.model_dump_json(indent=2))
config = load(str(path))
with socket.socket() as probe:
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    probe.bind((config.host, config.port))
print(config.origin)
PYTHON
```

### Terminal 1 — automatic feed

```sh
DEMO="$HOME/.brandsentinel-demo"
.venv/bin/python -m brandsentinel.dashboard.feed \
    --data-dir "$DEMO/data" --root "$DEMO/snapshots" \
    --policy config/policy.yaml --registry registry/lab-overlay.yaml --interval 10
```

Wait for `feed: published`. The feed builds under `.incoming`, seals the snapshot,
renames it and atomically replaces `CURRENT`. The server validates the new snapshot
before swapping it in. The last valid snapshot remains available on failure.
Leave this process running. Only one feed should publish to this root.

The demo pipeline loads the base registry plus the synthetic overlay. The feed takes
one registry file for display and provenance. Use the Lumina overlay here to display
the fixture brand. Keep the default `development` snapshot mode for same-owner serving,
even though the demo CLI uses lab settings. For other authorized development data use
its actual registry and policy files. These arguments cannot change stored scores.

### Terminal 2 — frontend

```sh
DEMO="$HOME/.brandsentinel-demo"
.venv/bin/python -m brandsentinel.dashboard.serve --config "$DEMO/dashboard.json"
```

Open the printed origin (default `http://127.0.0.1:18772/`) in a dedicated browser
profile and select **Launch workspace** to reach sign-in. Use the literal address,
including the port. Cookies for the same host can span ports, so keep other local
apps in another profile. Read the current one-time token privately
in a third terminal and paste it into the login form. Keep it out of URLs and logs.

```sh
DEMO="$HOME/.brandsentinel-demo"
cat "$DEMO/runtime/login-token"
```

Today summarizes review work. Open Queue and follow a case number to see the reasons
and evidence. Look up and Watchlist search the snapshot. Overview and Coverage &
Health summarize stored observations and gaps. Knowledge Center explains the terms.
The fixture cases are manual submissions, so discovery-specific lists can be empty.

### Verify a change without restarting

Leave Queue open. In terminal 3, record an analyst observation on **synthetic case 1
only**. This adds a verdict without fetching anything or changing the policy decision.

```sh
DEMO="$HOME/.brandsentinel-demo"
.venv/bin/brandsentinel -c "$DEMO/demo.yaml" cases label 1 --verdict unsure --by demo
.venv/bin/brandsentinel -c "$DEMO/demo.yaml" cases show --json 1
```

Within about 25 seconds on an idle machine, look for another `feed: published`
and `unsure` in the Queue's Analyst verdict column. The feed checks every 10 seconds,
the server checks every 2 seconds and the page polls every 10 seconds. If a form has
focus, use the offered reload button. For a repeat demonstration on this fixture,
alternate between `unsure` and `suspicious`. Equal exported data can be skipped.

### Inspect and restart

```sh
DEMO="$HOME/.brandsentinel-demo"
cat "$DEMO/snapshots/CURRENT"
.venv/bin/python -m json.tool "$DEMO/snapshots/FEED"
```

Compare the pointer with `snapshot_id` in FEED. The timestamps are Unix seconds.
`checked_at` advances on healthy polls even when `published_at` stays unchanged.
In the signed-in browser, open `/feed` for the served ID, published ID, state and
error code. Automatic refresh is implemented. Scheduled external discovery is not.
Any real collection requires separate explicit authorization.

Stop your feed with Ctrl+C and watch for **stopped** while the server continues
serving the last snapshot. Stop your server with Ctrl+C. Repeat the port check, then the two
terminal commands, feed first. Reuse the store and configuration. Sign in again
after a server restart.

### Troubleshooting

| Symptom | What to check |
|---|---|
| Old data or scores | Compare the CLI's `cases show --json` with the case page. Check that `demo.yaml` names the feed's data directory and `dashboard.json` names its root. Restart the feed to republish. A fresh snapshot preserves old policy decisions. |
| Wrong registry or policy | Check the feed arguments against the files used for the run and the policy version and registry digest in the current snapshot's `manifest.json`. Restart with matching inputs after changing files. Never edit a sealed snapshot. |
| Manual, stopped or stale | Check the feed terminal, FEED and the clock. A missing or invalid heartbeat gives manual status. A delayed heartbeat or mismatched IDs can give stale status. Wait for the next tick or restart the feed. |
| Error or refused | Read the code on `/feed`. Check ownership, real directories without symlinks, space for the private copy and snapshot, and whether writes are continuous. Let transient changes retry. |
| Disconnected or signed out | Check the server terminal and `/healthz` on the configured origin. Reopen the page and sign in after restart. A successful login rotates the token. After five failures wait 30 seconds and read the new token. |
| Port occupied | Leave the other listener alone. Choose a free port in your private `dashboard.json` and use the matching URL. Never share another server's runtime directory. |
| No snapshot or incompatible schema | Check `/readyz`. Use feed and server from the same revision and environment. Publish into a fresh sibling root and update both configurations if needed. For an incompatible source schema, create a fresh synthetic demo. Reload an initial 503 page after publication. |

## Reduced snapshot (`bs-dashboard-snapshot/1`)

The snapshot (`schema_dashboard_v3.py`, dashboard schema version 3) has two parts. The first
is a **strict subset of store schema v5**: the tables and columns the readers use, with the
same names, so the engine's readers run on it unchanged. The second is a few small tables
the exporter derives for the analyst pages. The structure hash is pinned and checked.

| Table | Exported | Left out |
|---|---|---|
| `cases` | `id, candidate_id, status, priority, category, created_at, updated_at, score_id` | `subject_url` (the current bundle carries it), `escalated` |
| `candidates` | `id, name, registrable_domain, match_strength, first_seen, last_seen`, only those with a case | candidates without a case |
| `candidate_sources` | `candidate_id, source` | per-source counts and dates |
| `scores` | every row's time, priority, category, score, policy and bundle identity; `bundle_json` and `result_json` **only** on each case's `score_id` row and its newest row | historical evidence bundles |
| `labels` | all columns | — |
| `facts` | only `render_request` and `render_decision`, reduced to `{"analysis_round": …}` | every other fact (page data, raw responses, payee facts) |
| `dashboard_schema` | format version, engine schema version, export time | — |

Derived tables:

| Table | Holds |
|---|---|
| `registry_entries` | brands, keywords, domains, social accounts, reference pages and images from the `--registry` file, each with its status and first source. Payees are left out |
| `discovery_sources` | per source: candidate names, first and last candidate, and when a live feed last received a message |
| `discovery_targets` | the latest sweep of each target: status, times; registered, new, checked, absent and not-checked counts |
| `unresolved_names` | the names each latest sweep could not resolve (at most 200), with a one-word reason (`servfail`) or "reason not shown" |
| `case_discovery` | per case, how its name was last found: source, sweep target, fuzzer, matcher hits (type, keyword, brand, reason) and the sweep's DNS answers (name servers, addresses) |
| `work_counts` | jobs per stage and state, with the oldest |
| `rechecks` | scheduled rechecks: case and earliest time (at most 500) |
| `policy_rules`, `policy_thresholds` | the rules, kinds, points and summaries, and the priority thresholds, from the `--policy` file and the rule table |
| `coverage_gaps` | the 50 newest gaps: source, start and end |
| `totals` | candidate names stored, and names suppressed as confirmed official |

From stored sweep and feed details only counts and times are copied, never text, which may
quote an error. From discovery events only values that pass a fixed pattern are copied
(host names, IP addresses, single words, the matcher's own string fields cut to 80
characters); anything else is dropped.

Not exported at all: deferred jobs other than rechecks, stage runs, judgments, features,
artifacts, blobs, health samples, the enrichment cache, the reference corpus and
`schema_migrations`; of jobs and discovery events only the counts and fields above.

The current evidence bundle is exported whole, because its sha256 binds the decision to
it. It can hold personal data (payee identifiers, captured page text, analyst names).
That is acceptable for a same-host view whose reader account is controlled by root.
Field-level redaction is required before any external sink, and is not built.

```text
<root>/                 publisher-owned 0750
<root>/.lock            exporter mutual exclusion (flock), 0600
<root>/.incoming/       work area, 0700, emptied by the next export
<root>/CURRENT          one line: the snapshot id, replaced by rename, 0640
<root>/<id>/            sealed 0550
<root>/<id>/store.sqlite      0440, single file, rollback-journal header
<root>/<id>/manifest.json     0440
```

Snapshot ids look like `20261214T120000Z-ab12cd34`. The manifest records the format, id,
creation time, mode (`development` or `lab`; `production` is accepted by the reader but no
exporter produces it), the **publisher uid**, the engine and dashboard schema versions,
package version and commit, policy version and the sha256 of `config/policy.yaml` and
`policy/rules.py`, the registry digest, row counts per table, and the database's size,
sha256, page size and count.

## Exporter (development)

```sh
python -m brandsentinel.dashboard.export --data-dir /abs/closed/store/data \
    --root /abs/snapshot/root --policy config/policy.yaml --registry registry/lab-overlay.yaml
```

This command exports only a **closed, idle** store, one that no process has open, and
refuses a store being written with `export_source_busy`. A development store that a
running pipeline holds open is read by the automatic feed (below). For a closed store the
source is never opened by SQLite and never written:

1. It refuses root. The data directory must be absolute; no environment variable or
   configuration file is read.
2. It runs the engine's read-only store checks, `store.identity.check_integrity` and
   `classify` with the root anchor, and refuses a production store, a marked copy and a
   linked database file.
3. It opens the database once with `O_NOFOLLOW` (a single-link regular file), reads its
   bytes, then checks that the file's identity did not change, repeats the store checks,
   and refuses if a `-wal`, `-shm` or `-journal` file exists before or appeared after.
4. A cleanly closed WAL-mode store keeps the WAL marker in its header with no `-wal` file.
   Only the **private in-memory copy** of the header is set to rollback mode before
   `deserialize`; the source file is untouched. Any other header value is refused.
5. It copies the reduced tables in one read transaction into `.incoming/<id>/`, runs
   `integrity_check`, writes the manifest, removes write bits, renames the directory into
   place, seals it and replaces `CURRENT` (temporary file, fsync, rename, fsync).

The root must be this account's own directory, not a link, and outside the store and every
production path (`export_bad_path`); a work area that is a link is refused, and write bits
are restored through `O_NOFOLLOW` descriptors only. An interruption leaves `CURRENT` naming
the last valid snapshot; the next export, under the
lock, removes abandoned work. Retention keeps the three newest snapshots, anything younger
than one hour and always the one `CURRENT` names.

| Code | Exit | Refused when |
|---|---|---|
| `export_refused_root` | 40 | run as root |
| `export_bad_path` | 41 | a path is relative or cannot be opened without following a link |
| `export_production_store` | 42 | the store is classified as production (anchor or marker) |
| `export_store_integrity` | 43 | a linked or multiply-linked database file or directory |
| `export_source_busy` | 44 | the store has a `-wal`, `-shm` or `-journal` file (it is open) |
| `export_source_changed` | 45 | the file or the directory changed while it was read |
| `export_source_too_large` | 46 | the database is over 512 MiB |
| `export_source_schema` | 47 | not SQLite, an unknown journal mode, or a schema other than v5 |
| `export_snapshot_too_large` | 48 | the snapshot would exceed 128 MiB |
| `export_no_space` | 49 | less than twice the snapshot cap is free |
| `export_locked` | 50 | another export is running |
| `export_failed` | 51 | the new snapshot failed its own checks |
| `export_registry_invalid` | 52 | the `--registry` file cannot be read or does not validate |

## What the reader checks

In order, each with a stable exit code (the preview exits with it; the served dashboard
names it on its error page and banner):

| Code | Exit | Refused when |
|---|---|---|
| `snapshot_live_path` | 10 | the root is relative, contains `..`, is under a production path (by device and inode), or an ancestor holds a store marker |
| `snapshot_linked` | 11 | any path component is a link, or an ancestor can be replaced by another account |
| `snapshot_missing` | 12 | the root or `CURRENT` is missing, or `CURRENT` is not one valid id |
| `snapshot_vanished` | 13 | the directory `CURRENT` names disappeared |
| `snapshot_is_store` | 14 | the snapshot directory holds a store marker |
| `snapshot_writable` | 15 | a file or directory has a write bit or an ACL, or belongs to the reading account |
| `snapshot_not_single_file` | 16 | a journal file exists, the file is not SQLite, or the header is in WAL mode |
| `manifest_invalid` | 17 | the manifest is missing, too large or does not match `bs-dashboard-snapshot/1` exactly (a PV5-0 `bs-snapshot/1` manifest is refused) |
| `snapshot_digest_mismatch` | 18 | the size or sha256 differs from the manifest |
| `snapshot_open_failed` | 19 | SQLite could not open the file with the hardened settings |
| `snapshot_schema_unsupported` | 20 | the dashboard or engine schema version differs from the manifest or from this code |
| `snapshot_structure_unexpected` | 21 | the tables, columns, indexes, views or triggers differ from the reduced schema |
| `snapshot_integrity_failed` | 22 | `PRAGMA quick_check` did not return `ok` |
| `snapshot_unreadable_row` | 23 | a stored row could not be read at all |
| `snapshot_changed` | 24 | the file changed after it was hashed |
| `snapshot_unexpected_file` | 25 | the snapshot directory holds other files |
| `snapshot_too_large` | 26 | the database is over 128 MiB or holds more than 50,000 cases (it is held in memory) |
| `snapshot_publisher_untrusted` | 27 | the manifest or the files name an account other than the trusted publisher |

Every path step is opened with `O_NOFOLLOW` from `/`. The root, `CURRENT`, the snapshot
directory and both files must have one owner, the **trusted publisher** from the dashboard
configuration, and every directory above belongs to root or to that owner. The database is
read once from one descriptor, hashed, compared with the manifest and handed to SQLite
with `deserialize`, so SQLite queries exactly the bytes that matched. The connection has
the defensive flag on, triggers and views off, `query_only`, and an authorizer that allows
only `SELECT` on the reduced tables. The `cases` and `scores` row counts must equal the
manifest's (the other tables' counts are recorded, not re-counted: the sha256 already binds
every byte of the database to the manifest). A case whose
current score is not its newest row, whose historical rows carry evidence, or whose stored
decision this version cannot read is listed as unreadable by number and shows no data;
other cases are unaffected.

Ownership and a matching hash give **consistency and integrity, not authenticity**. On one
host, the pinned publisher uid plus account separation says which account published. A
compromised publisher can publish any consistent snapshot; that is out of scope because the
same account owns the store. There is no signature until snapshots leave the host.

## What the pages show

Every number is counted from the snapshot, and every page shows the snapshot's time and age
and "Not live". A priority with no analyst verdict is **provisional** (a dashed badge and
the word): set by the rules alone, not a finding. Missing evidence is shown as unknown,
never as benign.

- **Landing page** (`/`, no sign-in): the dark BrandSentinel overview ported from the
  accepted DP-2 design. It is fixed text and a synthetic illustration of the pipeline,
  labelled "not live telemetry"; it reads no snapshot and shows no case, count, token or
  path. "Launch workspace" goes to `/today`, which asks for sign-in first. Its stylesheet
  (`static/home.css`) is inlined and hashed like the workspace's. One script,
  `static/home.js` (served from this origin under `script-src 'self'`, landing page only),
  restores the prototype's motion: names flow from the sources to Match, and candidates go
  on to a priority; under "How it works" one synthetic name (`donate-lumina[.]test`,
  labelled "not a recorded case") moves step by step with buttons, Previous/Next and arrow
  keys. Motion starts only without a reduced-motion preference (otherwise Play is an
  opt-in), has a Pause button and stops off screen or in a hidden tab. The script only moves
  the server-rendered SVG: no network request, storage, `innerHTML` or `eval`. Without it
  the page shows a still picture and hides the controls. The static preview has no script.
- **Today** (`/today`): what to look at first. External cases at P1–P3 without a verdict; scored
  cases whose page was not read, grouped by why (error answer, redirect not followed, built
  by script, empty page, no page request) with the next step for each; registered names
  not looked at yet, by brand; what needs attention; what was recorded in the 7 days before
  the snapshot.
- **What was seen** (`insight.py`), per case, from the stored bundle: page read, error
  answer (HTTP 400 or above), redirect not followed, request failed, built by script, empty
  page, no page request, or not looked at yet. Only "page read" lets the evidence stage go
  past "name exists".
- **Read with care**: warnings from fixed rules over the stored evidence, which never
  change a score: the category comes from an error answer; for-sale or parked page; the
  abuse rules rest only on the name and page words (no login form, payment or donation
  request recorded); the page carries a disclaimer. They exist because the first real-data
  run showed these patterns producing misleading priorities.
- **Queue** (`/queue`): scored cases in the engine's order, then **Not scored yet** (no
  priority, which is not low risk), then any unreadable cases. Each row shows what was seen,
  the main reason and the warnings. Served, it filters by priority, evidence, review state,
  brand, category and group. The disclaimer is always shown.
- **Case** (`/cases/{id}`): first an answer: priority and review state, what was seen, page
  title, main reason, registration, hosting, how the name was found; then the warnings;
  related cases in the snapshot (shared name server, address, registrar or destination,
  which is a lead and not proof of one operator); previous and next in Queue order. Then the
  decision with its rules, points and evidence references; known gaps with their plain
  meaning; decision provenance; every stored score row; analyst labels and the command that
  records one; and the other recorded evidence, folded. Text captured from the page appears
  only inside a labelled box. Every DNS name (in any script), IPv4 address and URL in stored
  text is defanged (`example[.]test`, `192[.]0[.]2[.]10`, `hxxps://`) and none is a link.
  Defanging only prevents accidental navigation: escaping and the absence of links are
  separate controls. Invisible and bidirectional control characters are shown as
  `⟨U+202E⟩`-style markers. Fetch and enrichment errors show only their class; a `reason`
  that is free text is not shown.
- **Look up** (`/lookup?q=`): searches this snapshot only, for a name, a URL (defanged or
  not; it is reduced to its host), an address, a name server, a registrar, a page title, a
  registry entry or an unresolved name. Control and format characters and input over 253
  characters are refused. No match says "not in our local index", which is a statement about
  our records, not about the name, and points to the offline `match` command. Without a
  query it lists values shared by more than one case.
- **Watchlist** (`/watchlist`): scheduled rechecks; names worth another look by fixed rules
  (for sale or parked, sends visitors elsewhere, registered with no site seen, registration
  ending within 180 days, registered in the last 365 days); registrations; and every
  registry entry with its source and status, filterable by brand and kind. Nobody saved
  these: there is no analyst write path.
- **Overview** (`/overview`): external discoveries by priority, how far the evidence goes,
  the four case groups (external, unverified registry domain, confirmed partner, confirmed
  official), the highest-ranked discoveries, new cases per day and the monitored brands.
  Served, it can be narrowed to one brand by the case **name**.
- **Coverage & Health** (`/health`): discovery, analysis and evidence limits in words; what
  needs attention; the latest sweep of each target with checked, registered, absent,
  unresolved and not-checked counts; unresolved names; registry domains never swept;
  sources and coverage gaps; what was seen across all cases; jobs by stage and state; and
  how many scored cases list each gap code.
- **Knowledge Center** (`/knowledge`): the investigation workflow, what a priority means
  (thresholds from the snapshot), the known limits of the scores, the words for what was
  seen and each gap code, the scoring rules in force (from the snapshot), and what can be
  done where: here, on the command line, only with approval, or not available.
- **Not shown, because the engine does not record it:** whether a score is final,
  monitoring priority, label history (the engine keeps only the latest answer per
  question), per-stage progress. No freshness threshold exists yet, so nothing is called
  stale. Error pages show no data.

## Served dashboard (development)

```sh
python -m brandsentinel.dashboard.serve --config /abs/dashboard.json
```

The **trusted configuration** is a small JSON file (`config.py`); unknown keys and wrong
types are refused:

| Key | Meaning |
|---|---|
| `snapshot_root` | absolute publication root |
| `publisher_uid` | the account whose snapshots are trusted |
| `host` | an IPv4 loopback literal, default `127.0.0.1`; anything else is refused before binding |
| `port` | 1024–65535 |
| `runtime_dir` | the dashboard account's own 0700 directory, for the sign-in token |
| `development` | `true` accepts a configuration owned by this account and only `development` snapshots that it published itself; the banner says so |
| `refresh_seconds`, `session_seconds`, `max_snapshot_bytes`, `max_cases` | bounded; defaults 30 s, 8 h, 128 MiB, 50,000 |

The file and its directory must not be writable by the group or others. Outside
development they must belong to root, the dashboard account must not be able to write the
file, and it must not run as the publisher. The command refuses root.

**Routes** (all read-only): `GET /` (the public landing page), `GET /today`, `GET /queue`, `GET /overview` (optionally
`?brand=`, a brand id of the snapshot's registry), `GET /lookup` (optionally `?q=`),
`GET /watchlist` (optionally `?brand=` and `?kind=`), `GET /health`, `GET /knowledge`,
`GET /cases/{id}`, `GET /partials/queue` (an
htmx partial; needs `HX-Request`), `GET /static/…` (a fixed allowlist of package files),
`GET /feed` (authenticated), `GET /healthz`, `GET /readyz` (503 without a valid snapshot), `GET /login` and
`POST /login`. GET routes also answer HEAD. Any other method gets 405. Without a session,
every path except the public ones (`/` exactly, `/login`, `/healthz`, `/readyz`, `/static/…`) redirects to
sign-in (htmx requests get 401); with one, any other path gets a 404 page. A parameter
that is not one of a page's fixed set gets a 400 page. No API documentation routes exist.

**Controls**, checked by an ASGI guard before routing and applied to every response,
including errors:

- **Host**: only `<host>:<port>` from the configuration; anything else (including
  `localhost` and rebinding names) gets 421 and no data.
- **Sign-in**: localhost is not a boundary. The sign-in page is a centred card without
  the section rail; a failed attempt shows an alert and marks the field invalid, and never
  echoes what was typed. A one-time token is written 0600 to
  `<runtime_dir>/login-token`; the command prints its path, never the token. The analyst
  pastes it into the `POST /login` form, which needs a matching `Origin`, a form encoding
  and a small body. It is compared in constant time and consumed atomically, and a new
  token is written. Five failures lock sign-in for 30 s and replace the token. The
  session cookie is random, `HttpOnly; SameSite=Strict; Path=/`, held in memory with an
  absolute expiry; a restart ends every session. There is no `Secure` flag, because this
  is plain HTTP on loopback.
- **Cross-origin**: `Sec-Fetch-Site` must be `same-origin` or `none` when present (another
  local port is `same-site`, and is refused); an `Origin` header must equal the bound
  origin. No CORS headers.
- **Headers**: the CSP (`default-src 'none'`, the workspace and landing stylesheets by hash, `script-src 'self'`,
  `connect-src 'self'`, `img-src 'none'`, `frame-ancestors 'none'`, no `unsafe-*`),
  `Cache-Control: no-store`, `Referrer-Policy: no-referrer` (the sign-in page alone uses
  `same-origin`: a browser sends `Origin: null` on a POST from a `no-referrer` page, and
  sign-in requires the real origin), `X-Content-Type-Options`,
  `X-Frame-Options: DENY`, and same-origin opener and resource policies. No `Server`
  header.
- **htmx 2.0.11**, vendored with its licence and sha256 (`static/HTMX-SOURCE.txt`), with
  `selfRequestsOnly`, no eval, no script tags, no history cache and no `hx-on`. It filters
  the Queue (priority, evidence, review state, brand, category, and scored, unscored or
  unreadable) and pages it: at most 100 rows per page across the three groups, which stay
  separate and in that order, with counts covering all three (unscored cases match no
  priority or category filter; unreadable cases appear only when nothing narrows the view);
  plain links
  work without script. Query parameters are fixed codes and a bounded page number;
  anything else is refused, not guessed.
- **Logs**: uvicorn runs with its access log, proxy headers and server header off.
  Failures become a page that names an error code and shows no data.

**Refresh.** One holder owns the current snapshot. A background thread checks `CURRENT`
every `refresh_seconds`, opens and fully validates a new snapshot outside the lock, then
swaps it in and closes the old one. Requests read the holder only under its lock. If the
newest snapshot is refused, the last valid one keeps serving with a banner that names the
refusal; when `CURRENT` again names the snapshot shown, the banner clears. Snapshots are
never mixed: the filter form sends the id of the snapshot its page shows, and a partial
requested for any other snapshot returns no rows and makes htmx reload the whole page
(`HX-Refresh`). The partial also names the Queue URL to keep in history (`HX-Push-Url`),
built from the validated filter. With no valid snapshot, every page is the named error
page.

**Cookies are not isolated by port** (residual R3). Another service the browser visits on
the same host name receives the session cookie. Use an isolated browser profile for the
dashboard only, or a dedicated loopback address that no other service uses.

## Automatic feed (development)

```sh
python -m brandsentinel.dashboard.feed --data-dir /abs/dev/store/data \
    --root /abs/snapshot/root --policy /abs/policy.yaml --registry /abs/registry.yaml \
    --interval 10
```

It keeps the dashboard current while development observations change, with the exporter
and atomic publication above, and the server's background refresh (`refresh_seconds`)
that already swaps in a newly published snapshot. No server restart and no manual export.

- **Change detection.** Every tick checks store classification, file identities and
  the published pointer. An unchanged store skips copying while its snapshot is current.
- **Live reads.** Run the feed in a separate process from the writer. Closing a raw file
  descriptor can release SQLite locks held by the same process. The feed checks the
  database, WAL and shared memory files for ownership, regular type and single links.
  It copies the database and WAL through no-follow descriptors into a private temporary
  directory under `/tmp` (up to 512 MiB plus SQLite overhead). SQLite opens only that
  copy in read-only mode and rebuilds its own WAL index to recover committed rows.
  A rollback journal or a change detected during copying causes a retry on the next
  tick. Sustained writes can delay updates. Normal exits remove the private copy.
  A hard kill can leave sensitive raw data there. Closed stores are read into memory.
- **Publication.** The publisher pins the directory, checks ancestors and refuses links
  and store markers before creating control files. Use a dedicated publisher-owned
  directory, one feed per root. FEED and CURRENT reads are bounded and nonblocking.
- **No repeated exports.** The digest of the snapshot's rows (and of the policy, registry
  and commit) is compared with the last published one; equal data is discarded
  unpublished.
- **Failures stay visible.** An export error is written to `<root>/FEED` by its code (times
  and codes only, 0640, replaced by rename); the last valid snapshot keeps serving and the
  next tick tries again.
- **What the pages show.** Signed-in pages load `/static/feed.js`, which polls the
  authenticated `/feed` (ids, times and codes, `no-store`) every 10 s and shows one of:
  live, stale (over three intervals with a 30 s minimum, a future check or a snapshot mismatch), error, refused, stopped, manual (no feed
  running) or no snapshot; *disconnected* when a poll fails or times out after 10 s, and *signed
  out* when the session ended. When the server serves a newer snapshot, the page reloads,
  so every view on it comes from one snapshot; while a form field has focus, it offers a
  reload button instead. Text is set with `textContent` only. The indicator says that no
  discovery runs from the dashboard: a snapshot shows what the development store holds.

Set `refresh_seconds` in the dashboard configuration to a few seconds for development.
The feed refuses root, relative paths, a root inside the store or under a production path,
and a production store.

## Known limits before production use

- **No production export.** The automatic feed reads development stores only. Exporting
  the production store, through the guarded CLI and the service account, is PV5-2 and
  needs engineering review of the store-opening rules; the live read path here is a
  candidate for that review, not an approval.
- **Publisher identity** rests on account separation on one host (see above). A signed
  manifest is needed before snapshots leave the host.
- **Memory.** Opening holds about 2.5 times the snapshot size; during a refresh two
  snapshots are live. The 128 MiB cap bounds the peak.
- **Packaging.** FastAPI, uvicorn and httpx are in the separate `dashboard` dependency
  group, not in the core dependencies and not in `dev` (which the production install
  exports), so the wheel, the production venv and the sandbox image are unchanged. How the
  served dashboard is packaged for production is undecided.
- **Defanging** of names written without dots is not done; IPv6 literals are defanged.
- **Sign-in lockout.** Any local process can send five wrong tokens and lock sign-in for
  30 s, repeatedly. That is a local denial of service, accepted for a single-analyst
  development tool; the token file's permissions remain the access control.
- **Read-only.** Verdicts, watchlist entries and rechecks cannot be recorded from the
  dashboard; the pages say where each is done. Pages change only when a new snapshot is
  published (by the automatic feed or by hand).
- **Warnings are not rules.** "Read with care" flags known misleading patterns; it does not
  change a score, and the scoring refinement it points to is separate work.
- **Look up is exact or substring matching** over at most 50 results per group, in memory.
- **`--code-commit` is not checked by the exporter.** A value that is not a hex commit
  (such as `abc1234-dirty`) is published, and the reader then refuses the snapshot as
  `manifest_invalid`. Pass a plain commit id.

## Static preview

```sh
python -m brandsentinel.dashboard.preview --snapshot-root /abs/path/to/root --out /abs/new/dir
```

It writes `index.html` (the Queue), `home.html` (the landing page), `today.html`, `overview.html`, `lookup.html` (which
says that look-up needs the served dashboard), `watchlist.html`, `health.html`,
`knowledge.html`, one `case-N.html` per case and `static/fonts/` into a new directory
(files 0600) and makes no network request. It refuses to run as root and refuses an existing
`--out`. A refused snapshot produces only an error page, and the command exits with the code
above. `--allow-same-owner` accepts a `development` snapshot published by the developer's
own account; it is refused for `lab` and `production` snapshots.

## Tests

`tests/unit/dashboard/` runs offline, with no Docker or external network. It includes:

- a refusal test for each reader and exporter check, and for the trusted configuration;
- byte-identity of a closed source store after an export, and of the snapshot after
  rendering;
- interruption, locking and retention of publication;
- parity of the engine readers on the snapshot and on the source;
- a test that records every SQLite authorizer callback the readers make;
- hostile stored values (markup, script URLs, bidi and invisible characters, very long
  text, deep nesting) checked against an allowlist and against the page shape for a plain
  value, on the static and the served pages;
- linear-time defanging of nested URLs and hostile colon runs (inputs up to 1 MiB are
  first capped to 16 KiB);
- static accessibility and packaging checks.

`tests/unit/dashboard/served/` needs the `dashboard` dependency group
(`uv sync --group dashboard`). Without it, those tests are skipped with the reason
"dashboard dependency group not installed", which is what plain `uv sync` and CI do. They
include the security controls through the test client, holder concurrency during
refreshes, and one test that binds a real listener on `127.0.0.1` for its own duration.

The Docker, lab and security suites do not load this directory's helpers, so the SP3 gate
does not apply. The human accessibility review, participant testing and timed
comprehension evaluation are outstanding. They are reserved for the first build that reads
a lab (RD-1) or authorized real-pipeline snapshot.

## Fonts

Geist and Geist Mono (SIL Open Font License 1.1) are vendored in
`src/brandsentinel/dashboard/static/fonts/` with their licence and sha256 values.
