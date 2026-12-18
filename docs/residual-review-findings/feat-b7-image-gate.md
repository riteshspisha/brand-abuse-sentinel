# Residual findings: staging, approval and activation by image ID (B7 U13b, 2026-11-27)

These are the known limits of `scripts/service-account/image_gate.py` and the rewired `load-image.sh`, the second part of U13 in the [B7 plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md) ("Image loading and activation", KTD12, invariant I-IMG).

**Status: accepted on the developer's host and merged (#40, 2026-12-18).** Nothing here is installed in production: the installed M8 loader still loads and tags before it verifies. Staging, the load-profile check, approval and activation have run on a scratch rootless daemon, with the root side simulated on scratch paths (2026-12-17). U13c's Compose wrapper ([residual findings](feat-b7-compose-gate.md)) shares this tool's lock and Docker runner (`image_common.py`). U3 and the promotion gates remain.

## What it does

| Step | Who | Command | Changes |
|---|---|---|---|
| G1 stage | account | `load-image.sh <ID>` (`image_gate.py stage`) | an unnamed image, present by ID |
| G5a verify | account | `image_gate.py verify` | a new report file |
| G5b approve | root | `image_gate.py approve --id --g5a-report` | the approval record |
| G5r restore | root | `image_gate.py restore --id` | the approval record (only the bound M8 ID) |
| G5c activate | account | `image_gate.py activate --id` | a hold tag on the previous image; `:local` |
| lock | account | `image_gate.py init-lock` | creates the lock file |

- **Eligibility is the record plus `:local`, both by ID.** U14 runs sandbox stages and the proxy only when the root-owned record names an ID and `:local` resolves to it. These tools are the only writers of either, and they accept only `sha256:<64 hex>` arguments, never a name. A rollback by a tag is refused at the argument.
- **Staging** loads only through the G1 stream filter (no other `docker load` exists in the tools). It then checks, after the fact, that the image is present by its ID, gained no name, and that `:local` did not move; a difference is a named STOP (`staged_image_named`, `local_moved`). That check is detection, not prevention: prevention is the filter's.
- **Verification** runs the load profile of `image_manifest.py` by ID (`--image <ID> --expect-id <ID>`), from the installed tree, against it, and saves its report to a new file. It changes nothing eligible.
- **Approval** reads the saved report safely: it locates the file without opening it for reading (`O_PATH`, no symlink as the last component), checks that it is a regular file within the cap, then reads that same file. Duplicate keys are refused. It requires `profile: load`, `verdict: ok`, the same `image_id`, `id_matches: true`, the ID bound to `--expect-id`, zero violations and no `incomplete` key. Running it is the owner's approval; the tool cannot tell where its arguments came from.
- **Restore** writes the record with no report (plan, G5r), and only for the ID of the **rollback binding**: `/etc/brandsentinel/image-rollback.yaml`, in the record's exact format and with the reader's checks, which root writes from the sealed M8 promotion record before the first activation of a new image. Without it, or for any other ID, restore writes nothing (`rollback_unbound`, `restore_not_bound`). This is how the plan's "G5r only for the sealed M8 ID" is enforced; the binding file itself is an implementation choice of this step, recorded for the owner's review. A rollback is `restore` (root), then `activate` (account).
- **Activation** needs the record to name exactly that ID and the image to be present by it. It keeps the image `:local` named before under `brandsentinel-sandbox:held-<its 64 hex digits>`. Because the tag embeds the ID, a hold tag never moves; one that names another image is a STOP. It then tags `:local` by ID and re-reads `:local` and the record.

## Contracts for U13c and later steps

Since U13c, the lock and the Docker runner live in `scripts/service-account/image_common.py`, loaded by path by this tool and by `compose_gate.py`, so both use one implementation. It is standard library only, so `stage` still runs under the installed M8 interpreter at G1; the sealed kit carries it with this tool.

- **The image lock.** An exclusive `flock` on `/run/user/<account UID>/brandsentinel/image.lock`. Both sides compute this path the same way; it is never taken from `XDG_RUNTIME_DIR`, so the account and root can never lock different files.
  - The account creates it: directory 0700, file 0600, both its own, opened without following links, close-on-exec (never inherited by this tool's Docker calls), with one link only. Since U13 P-1, the Compose wrapper passes its held lock descriptor to Compose and its Docker calls on enforced starts and `recover`, so a Compose process that outlives a killed wrapper keeps the lock ([residual findings](fix-b7-u13-compose-lock-and-start.md)); this tool's own children still do not inherit it. Since U13c the check matches that contract: a lock file with any group or other permission bit is refused (`lock_unsafe`); before, only group or other write was.
  - Trust boundary: the account's own private directory. The lock keeps the kit's tools from interleaving; it does not resist the account deliberately replacing its own lock between its own steps (accident control).
  - Both walk from `/` one directory at a time without following links, checking each owner and mode on its descriptor: `/run` and `/run/user` root's and not writable by others, the account's directories its own and private. Root uses the anchor account's UID, opens the existing file read-only and never creates anything there.
  - Waiting is bounded (`--lock-timeout`, default 120 s, at most 3600 s). A timeout is exit 7, `lock_timeout`.
  - After locking, the name must still be the locked file, else `lock_unsafe`: a lock on a replaced file serializes nothing.
  - The record and `:local` are read only after the lock is held.
  - U13c's Compose wrapper must take this same lock for creating subcommands, read the record through `brandsentinel.store.approval` under it, and re-read it after the start.
- **The record.** Path, format and checks are those of `brandsentinel.store.approval` (U14), unchanged. The writer:
  - opens the directory chain the same way the reader does;
  - creates `.image-approval.yaml.new` exclusively without following links, at mode 0644, writes and flushes it to disk;
  - renames it over the record and flushes the directory.

  A reader sees the old record or the new one; the sentinel line comes last. A file left at the temporary name by an interrupted write is removed by the next write only if it is a regular file owned by root; anything else at that name is refused.

## State transitions and interruption

| Interrupted at | State left | Eligible image |
|---|---|---|
| staging, before or during the load | the filter is killed, so its load is killed; `index.json` is withheld, so at most unnamed content remains | unchanged |
| staging, after the load | an unnamed image present by ID | unchanged |
| verification | a partial or failing report file | unchanged |
| approval, before the rename | the old record, a temporary file | unchanged |
| approval, after the rename | the new record (maybe not yet durable: after a crash, old or new, both whole) | record = new ID, `:local` = old ID: U14 disables sandbox stages until activation |
| activation, after the hold tag | hold tag set, `:local` unchanged | unchanged; re-run is idempotent |
| activation, after the `:local` tag | `:local` = the record's ID | the approved ID |

As a program (`cli`), a signal (TERM, INT, HUP) raises once and blocks later ones, and signals are held off while the report is written; `main()` alone never changes its caller's signal state. Cleanup closes descriptors; the kernel drops the lock. A child the tool starts (the filter, the verifier) gets SIGKILL if the tool dies, and a verifier being stopped gets SIGTERM first, so it can remove its measurement container. Every exit prints one JSON line, usage errors included: 0 pass, 2 usage, 3 refused (before anything eligible changed), 4 Docker, the filter or a re-read failed, 5 interrupted, 6 any other error (named by type), 7 lock timeout. Once a record write or a tag has started, a failure or interruption is never reported as a refusal, and the report says what the record or `:local` is now.

## Evidence

`tests/unit/test_image_gate.py` uses a stub `docker` that keeps images by ID and tags in a state file and records every call: its argv, its environment, its PID, and any descriptor it holds on the lock. It also uses the filter tests' own archive builder. Root is simulated: the record chain and `/run/user` live under each test's temporary directory (never the host's), and the UIDs meaning root are patched. Subprocess tests run the tool as a program through a runner that applies the same paths.

On 2026-11-27, under CPython 3.12.14, `uv run pytest tests/unit/test_image_gate.py -q -p no:cacheprovider` ran:
- against the tree without the tool (and with the old `load-image.sh`): 5 failed, 158 errors;
- with it: 163 passed, 0 failed, 0 skipped.

The offline suite (`-m "not docker and not lab and not models"`) ran 3744 passed, with 1 skipped (the existing tesseract skip) and 119 deselected.

The load-and-verify tests of the old `load-image.sh` were removed from `tests/unit/test_image_manifest.py` with that behaviour. Their checks are covered here: the ID form, the named host, the verifier's exact arguments, isolation and environment, and a missing verifier.

## Residual limits

- **The account controls its own daemon.** A manual `docker load`, `tag` or `run` outside the tools bypasses them, as does a lock file the account replaces between its own steps. These are accident controls (`AGENTS.md` section 3); file permissions are the boundary between accounts. The account can also hold the lock so that root's steps time out: that is availability, never eligibility.
- **Provenance is procedural.** The expected and approved IDs, and the rollback binding's ID, must be copied from sealed records. The G5a report is produced by the account (with any `--prefix` it chose), and only the owner's approval binds it. `approve` checks the report's structure and its ID binding; it does not authenticate its origin, and a well-formed passing report does not prove that the verifier ran. Since U13c, `verify` prints `report_sha256` and `approve` prints `g5a_report_sha256`, and the runbook (step 6) requires the operator to compare them with the sealed G5a evidence before approving.
- **Between approval and activation** the record and `:local` differ, so U14 disables sandbox stages (fail closed), and U13c's wrapper refuses to start the proxies (`not_activated`): eligibility is the record and the active reference together.
- **Durability.** The record and the directory are flushed. A crash between the rename and the directory flush can show the old record after reboot, never part of either.
- **Hold tags accumulate**, one per image ever replaced. The tools never untag, remove or prune; cleanup is a separate, authorized step.
- **Staging's post-checks are detection.** A daemon that named the image despite the filter is reported as a STOP, after the fact.
- **Docker calls and interruption** (corrected in U13c). Before, an ordinary Docker call's CLI had no parent-death signal: a SIGKILLed tool left it running, and a tag could be applied after the tool and its lock were gone, inside the next holder's transaction; a SIGTERM killed the CLI mid-call, so the report could be read before a request already sent had completed. Now every Docker CLI dies with the tool, and as a program the tool holds TERM, INT and HUP until the call returns. Remaining: a request the CLI had already sent when the tool was SIGKILLed (or the call timed out) may still complete in the daemon; killing a client does not cancel a daemon operation. Effect on I-IMG: such a tag is one the tool had decided under the lock (the hold tag, or `:local` to the record's ID at that moment), so at worst `:local` and the record differ afterwards and U14 and the wrapper fail closed. Recovery: re-run activation, or re-read `:local`. A real-daemon case is in the integrated gate.
- **Offline tests use a stub.** Tagging by ID, the hold-tag form, `RepoTags` for an unnamed image and "No such image" detection rely on U15's DV4/DV5 evidence and the stub. U13's integrated run then exercised the tools on a real daemon (2026-12-17); the G8 rollback has not been run.
- **The Docker CLI's own configuration** (`~/.docker/config.json`, read through the password database) is the account's own; the child gets no `DOCKER_*` variable and an explicit `--host`, as for the filter.
- **A signal before the handlers exist** (interpreter start) ends the tool without a report, before it has changed anything.
- **Staging holds the lock for the whole load** (up to the filter's timeout), so root's steps and U13c's wrapped creates wait or time out meanwhile: availability, not eligibility.
- **Staging checks only `:local` and the staged image's own tags.** Movement of other names during a load is for the real-daemon gate's full inventories.
- **Root follows the operator's report path** through intermediate symlinks; the file itself is located without being opened for reading and must be a regular file.

## Review (2026-11-27)

A full-depth review (correctness, security, adversarial, reliability, testing, maintainability, standards) found no P0 or P1 defect. Fixed, each with tests:
- **Restore authority** (adversarial, P2): restore wrote any ID. It is now bound to the rollback binding, as above.
- **One lock path** (security, P2): the account took its lock path from `XDG_RUNTIME_DIR`, so it and root could lock different files.
- **Outcomes after a change** (reliability): a refusal or interruption after the rename or a tag could read as "nothing changed". It is now a failure, with the current state reported.
- **Children outliving the tool** (reliability): the filter and the verifier now die with it, and a stopped verifier is sent SIGTERM first.
- **Report robustness** (correctness, reliability): usage errors now print a report, numeric arguments are validated, and the report survives a late signal or a closed stdout.
- **Report reading as root** (adversarial): the report is located without opening it for reading.
- **Test gaps** (testing): tests added for descriptor inheritance observed while each call runs, the load surviving an interruption, the real `load-image.sh`, partial activation, the anchor lookup, filter-output handling, writer edge cases, root-side lock checks, the verify path, and a full stage, verify, approve and activate flow.

Found while fixing: the first version of the report-time signal block ran inside `main()`. That left in-process callers with signals blocked, and the processes they started inherited the block. It now runs only in `cli()`, with a regression test.
