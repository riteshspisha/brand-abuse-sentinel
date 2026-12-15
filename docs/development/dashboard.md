# Analyst dashboard (development preview)

!!! warning "Development only"
    The dashboard is **development-tested code with no listener**. It is not installed or
    promoted, and nothing in production runs it. Today's analyst interfaces remain the CLI,
    the static HTML reports and CSV ([Status](../project/status.md)).

`src/brandsentinel/dashboard/` renders the **Queue** and the **case page** from a published,
read-only **snapshot** of a store. It never opens the live store: it does not call
`open_store`, does not load a configuration and does not know where the data directory is.
It reads the snapshot with the engine's own readers (`triage.list_cases`,
`triage.load_case`), the same data `cases show --json` prints, and renders server-side
with Jinja2 autoescaping and a strict Content Security Policy.

## The snapshot contract (`bs-snapshot/1`)

A snapshot is written by an **exporter** under its own account. The exporter is not built
yet. The dashboard checks this contract and refuses, with a named error, on any failure.

```text
<root>/CURRENT                 one line: the snapshot id, replaced atomically
<root>/<id>/manifest.json      0440
<root>/<id>/store.sqlite       0440, single file, rollback-journal header
```

The exporter must:

1. Copy the live store with the SQLite online backup API from a read transaction, into a
   work directory under the root.
2. Switch the copy to `journal_mode = DELETE`, close it, and confirm that header bytes 18–19
   are 1 and 1 and that no `-wal`, `-shm` or `-journal` file remains.
3. Run `PRAGMA integrity_check`, compute size and sha256, and write the manifest. The
   manifest records the format, id, creation time, mode (`production`, `lab` or
   `development`), schema version, package version and commit, policy version and the
   sha256 of `config/policy.yaml` and `policy/rules.py`, the registry digest, the database
   facts and the exporter's name and version.
4. Remove write bits from both files, rename the directory into place, remove its write bit
   (a directory needs its own write bit to be renamed), then replace `CURRENT`.
5. Keep at least the previous three snapshots, and anything younger than one hour, so that
   a reader that has just read `CURRENT` never loses its directory.

Snapshot ids look like `20261214T120000Z-ab12cd34`.

### What the reader checks

In order, each with a stable exit code from the preview:

| Code | Exit | Refused when |
|---|---|---|
| `snapshot_live_path` | 10 | the root is relative, contains `..`, is under a production path (by device and inode), or an ancestor holds a store marker |
| `snapshot_linked` | 11 | any path component is a link, or an ancestor can be replaced by another account |
| `snapshot_missing` | 12 | the root or `CURRENT` is missing, or `CURRENT` is not one valid id |
| `snapshot_vanished` | 13 | the directory `CURRENT` names disappeared |
| `snapshot_is_store` | 14 | the snapshot directory holds a store marker |
| `snapshot_writable` | 15 | a file or directory has a write bit or an ACL, or belongs to the reading account |
| `snapshot_not_single_file` | 16 | a journal file exists, the file is not SQLite, or the header is in WAL mode |
| `manifest_invalid` | 17 | the manifest is missing, too large or does not match `bs-snapshot/1` exactly |
| `snapshot_digest_mismatch` | 18 | the size or sha256 differs from the manifest |
| `snapshot_open_failed` | 19 | SQLite could not open the file with the hardened settings |
| `snapshot_schema_unsupported` | 20 | the schema version is not 5, or differs from the manifest |
| `snapshot_structure_unexpected` | 21 | the tables, indexes, views or triggers differ from schema v5 |
| `snapshot_integrity_failed` | 22 | `PRAGMA quick_check` did not return `ok` |
| `snapshot_unreadable_row` | 23 | a stored row could not be read at all |
| `snapshot_changed` | 24 | the file changed after it was hashed |
| `snapshot_unexpected_file` | 25 | the snapshot directory holds other files |
| `snapshot_too_large` | 26 | the database is larger than 1 GiB (it is held in memory) |

Every path step is opened with `O_NOFOLLOW` from `/`. The root, `CURRENT`, the snapshot
directory and both files must have one owner, and every directory above belongs to root or
to that owner. The database is read once from one descriptor (a single-link regular file),
hashed, compared with the manifest (size, sha256, page size and count), and handed to
SQLite with `deserialize`. SQLite therefore queries exactly the bytes that matched, and
never opens a file. The connection has the defensive flag on, triggers and views off,
`query_only`, and an authorizer that allows only `SELECT`, reads of the six tables the
readers use and the functions `group_concat`, `json_extract` and `max`. When the preview
finishes, an `fstat` comparison reports whether the published file changed meanwhile.

A case whose stored decision this version cannot read is listed as such, by number, and
shows no data. The other cases are unaffected.

## What the pages show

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

## Known limits before production use

- **Publisher identity.** Ownership and a matching manifest hash do not prove who
  published a snapshot. A production-connected dashboard needs an explicitly authorized
  publisher identity (for example a pinned exporter account and a signed manifest). This
  is not built.
- **Memory.** The 1 GiB input limit is not a memory limit. Opening holds the file and
  SQLite's in-memory copy, about twice the snapshot size (measured: 106 MiB snapshot,
  271 MiB peak).
- **IPv6** literals and names written without dots are not defanged.

## Development preview

```sh
python -m brandsentinel.dashboard.preview --snapshot-root /abs/path/to/root --out /abs/new/dir
```

It writes `index.html`, one `case-N.html` per case and `static/fonts/` into a new directory
(files 0600) and makes no network request. It refuses to run as root and refuses an existing
`--out`. A refused snapshot produces only an error page, and the command exits with the code
above.

`--allow-same-owner` accepts a `development` snapshot owned by the developer's own account,
which is the only way to test on a single-account machine. The page banner says so. It is
refused for `lab` and `production` snapshots.

## Tests

`tests/unit/dashboard/` runs offline, with no Docker, network or listener. It includes:

- a refusal test for each check;
- byte-identity of the snapshot after rendering;
- a test that records every SQLite authorizer callback the readers make;
- parity with the real `cases show --json`;
- hostile stored values (markup, script URLs, bidi and invisible characters, very long
  text, deep nesting) checked against an element and attribute allowlist and against the
  page shape for a plain value;
- static accessibility checks;
- packaging checks.

Those suites do not load this directory's helpers, so the SP3 gate does not apply. The
human accessibility review, participant testing and timed comprehension evaluation are
outstanding. They are reserved for the first build that reads a lab (RD-1) or authorized
real-pipeline snapshot.

## Fonts

Geist and Geist Mono (SIL Open Font License 1.1) are vendored in
`src/brandsentinel/dashboard/static/fonts/` with their licence and sha256 values.
