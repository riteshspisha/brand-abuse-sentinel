# Analyst dashboard (development)

!!! warning "Development only"
    The dashboard is **development-tested code**. It is not installed or promoted, nothing
    in production runs it, and no production store is exported. The served dashboard binds
    only an IPv4 loopback address. Today's analyst interfaces remain the CLI, the static
    HTML reports and CSV ([Status](../project/status.md)).

`src/brandsentinel/dashboard/` shows an **Overview**, the **Queue** and the **case page** of a published,
read-only **snapshot** of a store. The dashboard never opens a store: it does not call
`open_store`, does not load the pipeline configuration and does not know where the data
directory is. It runs the engine's own readers (`triage.list_cases`, `triage.load_case`)
on the snapshot, so it shows the same data `cases show --json` prints, and renders
server-side with Jinja2 autoescaping and a strict Content Security Policy.

There are three parts, each a separate development entry point:

| Part | Module | What it does |
|---|---|---|
| Exporter | `dashboard/export.py` | publishes a reduced snapshot of a **closed** development store |
| Static preview | `dashboard/preview.py` | writes the pages as files (PV5-0) |
| Served dashboard | `dashboard/serve.py`, `app.py`, `holder.py`, `security.py`, `config.py` | serves the same pages on `127.0.0.1` with sign-in (PV5-1) |

## Reduced snapshot (`bs-dashboard-snapshot/1`)

The snapshot (`schema_dashboard_v2.py`, dashboard schema version 2) has two parts. The first
is a **strict subset of store schema v5**: the tables and columns the readers use, with the
same names, so the engine's readers run on it unchanged. The second is a few small tables
the exporter derives for the Overview. The structure hash is pinned and checked.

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
| `discovery_targets` | the latest sweep of each target: status, times, registered and new counts |
| `coverage_gaps` | the 50 newest gaps: source, start and end |
| `totals` | candidate names stored, and names suppressed as confirmed official |

From stored sweep and feed details only counts and times are copied, never text, which may
quote an error.

Not exported at all: jobs, deferred jobs, stage runs, judgments, features, artifacts, blobs,
discovery events, health samples, the enrichment cache, the reference corpus and
`schema_migrations`.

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

It exports only a **closed, idle** store, one that no process has open. A store being
written (the live pipeline) is refused with `export_source_busy`; exporting one is deferred
to PV5-2, because it touches the store-opening rules (AGENTS.md section 3, item 3) and
needs engineering review. The source is never opened by SQLite and never written:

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

- **Overview:** every number is counted from the snapshot.
  - External discoveries by priority, how many are not scored yet, and how many have no
    analyst verdict; then the ten highest-ranked ones.
  - How far the evidence goes, each scored external discovery counted once: the name
    exists but no page was read, a page was read without abuse evidence, a rule recorded
    abuse evidence, or an analyst labelled it abusive. Only the last two speak of
    impersonation, and only the last is confirmed by a person.
  - Every case in one of four groups: external, on an unverified registry domain, on a
    confirmed partner domain, on a confirmed official domain. Only external discoveries are
    ranked as suspected impersonation. A partner entry covers its exact host only.
  - New cases per day for 14 days, the monitored brands with their confirmed and
    unconfirmed identities, every registry entry with its source, and what each discovery
    source last did.
  - Served, it can be narrowed to one brand. A case counts for a brand when its **name**
    matches the brand's terms or domains; a page that only mentions a brand does not.
  - Zero findings is shown as zero. Social accounts are an inventory: the page says that
    impersonating accounts are not monitored.
- **Queue:** scored cases in the engine's order, then **Not scored yet** as its own group
  (no priority, which is not low risk), then any unreadable cases. The disclaimer is always
  shown: a priority ranks attention and is not a finding of fraud.
- **Case:** the decision with its rules, points and evidence references; known gaps; decision
  provenance (policy, bundle schema and hash); every stored score row; analyst labels; then
  the recorded evidence. Text captured from the page appears only inside a labelled box.
  Every DNS name (in any script), IPv4 address and URL in stored text is defanged
  (`example[.]test`, `192[.]0[.]2[.]10`, `hxxps://`) and none is a link. Defanging only
  prevents accidental navigation: escaping and the absence of links are separate controls. Invisible and bidirectional control characters are shown as `⟨U+202E⟩`-style
  markers. Fetch and enrichment errors show only their class; a `reason` that is free text
  is not shown.
- **Not shown, because the engine does not record it:** whether a score is provisional or
  final, monitoring priority, label history (the engine keeps only the latest answer per
  question), per-stage progress. The pages say so instead of inferring it.
- Every Queue and case page shows the snapshot's time and age, and "Not live". No
  freshness threshold exists yet, so nothing is called stale. Error pages show no data.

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

**Routes** (all read-only): `GET /` (Queue), `GET /overview` (optionally `?brand=`, a brand
id of the snapshot's registry), `GET /cases/{id}`, `GET /partials/queue` (an
htmx partial; needs `HX-Request`), `GET /static/…` (a fixed allowlist of package files),
`GET /healthz`, `GET /readyz` (503 without a valid snapshot), `GET /login` and
`POST /login`. GET routes also answer HEAD. Any other method gets 405. Without a session,
every path except the public ones (`/login`, `/healthz`, `/readyz`, `/static/…`) redirects to
sign-in (htmx requests get 401); with one, any other path gets 404. No API documentation routes exist.

**Controls**, checked by an ASGI guard before routing and applied to every response,
including errors:

- **Host**: only `<host>:<port>` from the configuration; anything else (including
  `localhost` and rebinding names) gets 421 and no data.
- **Sign-in**: localhost is not a boundary. A one-time token is written 0600 to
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
- **Headers**: the CSP (`default-src 'none'`, the stylesheet by hash, `script-src 'self'`,
  `connect-src 'self'`, `img-src 'none'`, `frame-ancestors 'none'`, no `unsafe-*`),
  `Cache-Control: no-store`, `Referrer-Policy: no-referrer` (the sign-in page alone uses
  `same-origin`: a browser sends `Origin: null` on a POST from a `no-referrer` page, and
  sign-in requires the real origin), `X-Content-Type-Options`,
  `X-Frame-Options: DENY`, and same-origin opener and resource policies. No `Server`
  header.
- **htmx 2.0.11**, vendored with its licence and sha256 (`static/HTMX-SOURCE.txt`), with
  `selfRequestsOnly`, no eval, no script tags, no history cache and no `hx-on`. It filters
  the Queue (priority, category, and scored, unscored or unreadable) and pages it: at most
  100 rows per page across the three groups, which stay separate and in that order, with
  counts covering all three (unscored and unreadable cases match no priority or category
  filter); plain links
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

## Known limits before production use

- **No production export.** Exporting a live store, through the guarded CLI and the
  service account, is PV5-2 and needs engineering review of the store-opening rules.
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
- **Error codes.** An invalid filter (400) or case number (404) shows the generic
  `snapshot_open_failed` code, not a request-specific one.

## Static preview

```sh
python -m brandsentinel.dashboard.preview --snapshot-root /abs/path/to/root --out /abs/new/dir
```

It writes `index.html` (the Queue), `overview.html`, one `case-N.html` per case and `static/fonts/` into a new directory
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
