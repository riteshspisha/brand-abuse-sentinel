# Residual findings: offline build inputs (B7 U13, 2026-12-14)

These are the known limits of the change that makes `scripts/build-sandbox-image.sh` build
only from verified local inputs ([Build inputs](../runbooks/sandbox.md#build-inputs);
plan `docs/plans/2026-12-14-001-feat-offline-build-inputs-plan.md`).

**Status: accepted on the developer's host and merged (#40, 2026-12-18); not used for a release
build yet.** Two images have been built this way on scratch rootless daemons (2026-12-17 and
2026-12-18), and SP3 passed on the second. The owner accepted the tools at the development
checkpoint on 2026-12-16. The tools were tested with synthetic wheels and archives, real uv run offline,
and the build script's fragments run against a stubbed Docker. On the developer's machine,
offline, the image path's wheel command with genuine backend wheels gave the same wheel as
`install.sh`'s command, for one source commit and those two commands only. The
table of open limits below was written before those builds.

## Fixed after review (full-depth review, 2026-12-14)

- A backend index lookup that failed or matched no pinned file let `fetch` report
  `missing: 0` and exit 0. It is now reported as missing (exit 1).
- A build refused after `docker build` (legacy-builder, consumed-ID, log or daemon-event
  check) still left the image tagged `$TAG`. The build now uses a temporary tag; `$TAG` moves
  only after every check passes, and the temporary tag is removed on every exit.
- The one-`FROM` check missed lowercase or indented `FROM`, `COPY`/`ADD --from` and
  `ONBUILD`. All of these are now refused.
- A pinned wheel for another platform, renamed to an x86_64 file name, would have been
  staged: uv and pip choose wheels by file name. Each staged wheel's `WHEEL` metadata must
  now include every tag its file name claims.
- curl's `--max-filesize` has no effect without a `Content-Length`. The file-size limit is
  now enforced by the kernel (`RLIMIT_FSIZE`), and the index JSON is size-checked before it
  is read.
- An empty parse of uv's dry-run output made the runtime subset check pass vacuously. It is
  now a refusal.
- `docker load` had no timeout. Malformed archive shapes the schema does not name could end
  in a traceback instead of a refusal. A truncated archive or oversized metadata was refused
  with a misleading message.
- The build script's cleanup did not run on SIGINT, SIGTERM or SIGHUP under shells that skip
  the EXIT trap on a signal.
- Several tests passed through an unrelated check (the FROM guard, the size cap, the
  truncated archive, the refused archive). They now assert the specific refusal.

## Fixed after the owner's review (F6, F7, 2026-12-14)

- `fetch` derived its targets from the runtime and backend pins together, so a backend-only
  acquisition was not expressible. `fetch-backend`, `verify-backend` and `stage-backend` use
  `build-constraints.txt` alone: they never export the runtime requirements or request a
  runtime file, a backend-scope cache refuses any other file, and each requested file is
  recorded (name, version, URL, sha256, size cap, outcome).
- The archive verifier read whatever followed the last member without checking it. Python's
  streaming tar reader also ends silently at an invalid header after the first member. After
  the members, only the end-of-archive marker (two zero blocks) and at most one record of zero
  padding are accepted, block-aligned: appended bytes, a concatenated archive, a missing or
  partial marker and excess padding are refused. The retained genuine `docker save` archive
  ends with exactly the two zero blocks.
- A PAX or GNU long-name header body larger than 64 KiB is refused before tarfile reads it
  into memory (`docker save` writes none for these names and sizes); so is any GNU sparse
  member, before its map is read. A long chain of small extended headers, which makes tarfile
  recurse without bound, is a refusal and not a traceback. The caps hook a tarfile internal
  (`TarInfo._proc_member`, present in CPython 3.12 and 3.14); without it the verifier refuses.
- A refused fetch now records the outcome of the file it stopped on.

## Fixed after the input acquisition (2026-12-16)

- `verify` refused the genuine pinned Playwright wheel for the image
  (`playwright-1.63.0-py3-none-manylinux1_x86_64.whl`, whose sha256 is the one `uv.lock`
  records): Playwright renames its `py3-none-any` build per platform, so the file name claims
  a tag its `WHEEL` metadata does not. The tag check could not have caught a renamed file of
  another Playwright platform anyway, since all of them say `py3-none-any`. In the runtime
  scope, pinned bytes that `uv.lock` records must now carry exactly the file name it records
  for them, which refuses any such rename by its bytes. The tag check stays for every wheel;
  a mismatch is accepted only for a package in `RETAGGED` (Playwright), with metadata of
  exactly `py3-none-any`, a name that narrows only the platform, and that `uv.lock` binding.
  The backend scope is unchanged: it reads no `uv.lock` and makes no exception. A damaged
  archive (a corrupt deflate or LZMA stream, an encrypted member) and an unreadable `uv.lock`
  now refuse instead of ending in a traceback.
- Found by the review of that fix: `stage` accepted a copy whose bytes were any pinned hash
  of the name and version, and every Playwright platform file is pinned. A file replaced
  between the check and the copy could have staged another platform's bytes under the image's
  name. Each copy must now be exactly the bytes `select` checked.

## Accepted development residuals (owner, 2026-12-16)

The builds keep the exclusive-checkout assumption and the accident-oriented archive threat
model.

| Limit | Consequence | Why it is not fixed here |
|---|---|---|
| A write to the archive during `load` is detected only afterwards | The engine may hold the content it read; the refusal names what docker load reported | The archive is read-only and checked again; a same-account writer is out of scope (threat model in the runbook) |
| The retained-metadata budget is spent in tar order | An unusual valid archive with many small layers before its metadata is refused (fails closed) | No such archive is known from the bound engine |
| A fetch killed by a signal leaves `.part` files | `verify` and `stage` refuse until they are removed by hand (fails closed); two concurrent fetches can fail at publish | One fetch at a time; the runbook names the cleanup |
| The acquisition record lists the wheel files requested, not the PyPI index pages looked up | An audit of every URL contacted also needs the lookup URLs, which follow from the package names (`https://pypi.org/simple/<name>/`) | The index pages carry no artifact; the hashes are the trust anchor |
| Two builds in one checkout share `docker/dist` | They can mix staged inputs | One build per checkout, as before |
| A forked `uv.lock` (one package at two versions under markers) | `read_pins` refuses "pinned twice"; the build cannot run | Not present today; a fork goes back to review |
| The three acquisition scripts each carry their own `Refused`, hashing and curl wrapper | A future hardening fix must be applied in each | Kept separate on purpose, like `ubuntu-snapshot-cache.py`; a shared module is future work |

## Open for U6 and integrated acceptance

**Update 2026-12-18.** Both builds requested no pull, and their consumed-ID, log and daemon-event
checks passed on a dedicated scratch daemon. In both images the installed modules import from the
image's environment and `pip check` reports only the known `virtualenv`/`filelock` conflict. The
daemon kept its network, so this is still observation, not prevention. U3 builds the release
commit's wheel and image.

Not claimed: zero daemon egress. Log and event silence is observation, not prevention.

| Limit | Consequence | Why it is not fixed here |
|---|---|---|
| The daemon keeps its network | A registry pull despite a present base is detected by the consumed-ID check, the daemon's `pull` events and the log, not prevented | Prevention needs a daemon network change or a kit-level registry block (owner decision; see the plan, KTD10) |
| `docker events --since` replays a bounded in-memory buffer (about 256 events in moby) | On a busy daemon, a pull event during the build could be evicted, and the event check alone would pass | The consumed-ID and log checks remain; a background subscription or a dedicated scratch daemon (the acceptance kit) closes it |
| Pull events on the containerd store from a legacy-builder pull were shown once, outside a build: one completed pull on a scratch daemon of the same engine version (2026-12-16). Failed pulls of the base emitted no pull event | A failed or partial pull, and other daemon registry traffic, are not detectable through the event check | U6 must show the event check in the build itself on the bound engine |
| `uv --python-version 3.12` means 3.12.0, while the image runs 3.12.x | A patch-level `Requires-Python` difference fails closed | Not present today |
| The image venv uses `--system-site-packages` (pre-existing) | pip can treat a requirement the base already satisfies as installed, without checking its hash | Unchanged by this work |
| The staged wheels stay in an image layer, as the snapshot copy does | The image grows by the staged set (about 130-250 MB) | The legacy builder has no build-time mount; U6 records the size |
| The wheel of the commit that carries this change is not yet built | Its identity is unknown until built | Shown at the next acceptance build; the backend-path equality above was for the parent commit |
| The installed runtime dependencies are not yet observed | Which files the image venv holds (with `--system-site-packages`) is unknown | Shown by the acceptance build's install record |

## Review record

- 2026-12-14: full-depth review of the whole change (correctness, security, adversarial,
  testing, maintainability with project standards, reliability with learnings). No P0 or
  P1; fixes listed above.
- 2026-12-14 to 2026-12-16: focused review of the F6 and F7 change (correctness, security,
  adversarial, testing). A usage limit interrupted it; the reviewers resumed afterwards.
  Maintainability, project standards and a cross-model pass did not review that change.
  The reviewers ran small focused test files at overlapping times, against the rule of one
  test run at a time; this was not repeated. No P0 or P1; fixes listed above.
- 2026-12-16: review of the Playwright tag-check fix (correctness, security, adversarial,
  testing, project standards). No P0 or P1; the copy check, the archive and lock refusals and
  the missing tests were fixed. Maintainability, learnings and a cross-model pass did not
  review it. The tests use synthetic Playwright-like wheels; the genuine wheel was verified
  separately, offline, against the acquired cache.
