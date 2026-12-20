# Residual findings: the Compose wrapper's lock, start and recovery (B7 U13 P-1, 2026-12-09)

These are the known limits of the U13 P-1 correction to `scripts/service-account/compose_gate.py` and `scripts/service-account/image_common.py`, on top of the [Compose wrapper](feat-b7-compose-gate.md) (B7 U13c). The plan's [Compose (F6) amendment](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md#compose-f6) records the decision.

**Status: merged (#40, `main` `1207acb`, 2026-12-18) and in production since 0.2.1, 2026-12-20** (promotion record: [Status](../project/status.md#promotion-b7-021-2026-12-20)). Wrapped starts ran under the service account in G8; `recover` and the rollback start did not. Earlier runs used scratch rootless daemons ([results](#real-daemon-results-2026-12-18)). Revision 2 (2026-12-11) adds the debris/anomaly distinction in recovery and judges an event answer's completeness by the bytes Docker wrote; the owner's decisions of 2026-12-11 are recorded below.

## Why

U13's integrated real-daemon gate stopped in its kill trial. A follow-up diagnostic on the developer's daemon, which was inconclusive about its own question, established the first two facts below; the third is from Compose's source:

1. **The image lock was free while Compose still ran.** The lock was held on a close-on-exec descriptor of the wrapper alone. After the wrapper was SIGKILLed, the Docker CLI died with it (parent-death signal). The Compose plugin has no parent-death signal and lived on for about 1–3 ms, until the CLI's plugin socket closed. This happened in 23 of 23 trials.
2. **The daemon's work outlives every client.** A request's service time reached about 0.8 s under light load. Requests caught early were cancelled (HTTP 499), and started containers were rolled back. Creates that completed after the kill left `Created` containers.
3. **Compose's `start` and `restart` choose containers by listing the project at that moment** (Compose 5.8.1, `pkg/compose/start.go`, `restart.go`). Before this change, the wrapper's `start`/`restart` precheck ran before Compose. A create from a killed earlier operation that landed between the precheck and Compose's own listing would then be **started** by the next wrapped start: a container on a once-approved, since-withdrawn image, with its egress route, removed only by the containment afterwards.

## What changed

| | Before (`e1cd2328`) | After |
|---|---|---|
| Image lock | held by the wrapper only (`O_CLOEXEC`) | on enforced starts and `recover` (not on development starts, nor on `stop`, `down`, `ps` or `logs`, which take no lock), every child the wrapper starts while holding it (Compose, every Docker CLI call) gets the lock's descriptor (`pass_fds`, `Docker.inherit`): the lock is free only when the last of them has ended (PF-1) |
| `up` | Compose `up --detach` creates and starts | Compose `up --no-start` creates or recreates only; the wrapper then verifies and starts by container ID |
| `start`, `restart` | precheck, then Compose `start`/`restart` | verify, then `docker start`/`restart <container ID>` for exactly the checked containers; Compose is not run |
| Verification | sandbox-image containers on the ID (`start`/`restart` only) | every sandbox-image container (fixed name and Compose labels) on the ID, every sandbox-image service present; the lab's `lab-web` present and on the image its Compose file pins; the stack's fixed-name containers pinned by ID. Failures: `container_not_eligible`, `container_missing`, `container_unknown` (refusal before any change for `start`/`restart`; for `up`, nothing is started and containment decides the verdict) |
| Abnormal end | nothing recorded | marker `compose-<stack>.intent` in the lock directory, written before the first change and removed only by a clean end (PF-2′) |
| Next start after one | precheck and Compose | under the lock, before any check: settle (events quiet), then contain against the current record (`recovery` in the report); then eligibility |
| New action | | `recover`: write the marker if there is none, settle and contain only, then remove the marker (enforced stacks only; `not_enforced` otherwise). It removes only sandbox-image containers not on the record's ID, so it is safe at any time |
| Lock timeout | `lock_timeout` | also `lock_open_by`: the processes that have the lock open (PID, parent PID, command name), waiters included; empty means unknown |
| New failures | | `settle_failed`, `settle_timeout`, `recovery_failed`, `recovery_anomaly`, `start_failed` (exit 4); `review_pending` (exit 3); `marker_unsafe`, `marker_corrupt`, `marker_unwritable`, `container_missing`, `not_enforced` (exit 3) |

Behaviour that is stricter than before:
- `start` with a sandbox-image service missing is now refused (3) before any change. Before, it failed in Compose (4).
- `start`/`restart` of the lab with `lab-web` missing, uninspectable or not on its pinned image is refused (3) before any change; `up` that leaves it so starts nothing (4). Before, Compose started whatever was there.
- `up` never starts a container that failed verification.
- A failed start, or a start refused by a container check, leaves the marker, so the next start settles and recovers first. That costs time, and a busy sandbox can make it time out (`settle_timeout`).

One case that used to stop now passes, narrowed in revision 2:
- **Before:** a `start`/`restart` that found a sandbox-image container on a non-record image refused (`container_not_eligible`, 3) and left it in place.
- **Now, with a marker present,** recovery removes that container first, and what follows depends on whether it had ever run:
  - **Debris** (created, never started: what an interrupted create leaves): removed without force, which the daemon refuses for a running container, and the start continues. If the stack is then complete and on the record's ID, it passes.
  - **Anomaly** (it had started, or started between inspection and removal): removed by force; the start then stops (`recovery_anomaly`, exit 4, nothing started, eligibility not reached) for an operator's review. The marker becomes `review`: every later start refuses (`review_pending`, exit 3, before any Docker call) until an operator runs `recover`. A marker attests an interrupted operation, not where every container came from. The report keeps each removed container's ID, image ID and start time (`recovery.removed`).
  - The commonest expected trigger is benign: a wrapped `up` killed after an activation leaves the previous, superseded proxy, which had run. The stop is then a review of a known transition, closed by `recover`. Recovery cannot tell a superseded image from a failed one: the record holds only the current ID.
- Without a marker, `start`/`restart` refuse as before; `up` recreates as before. `recover` itself is the containment step: it removes both kinds, names any anomaly in `recovery.anomaly`, and passes.
- **Against I-IMG:** nothing on a non-record image is started or made eligible in either case. A debris container never ran, and its removal is complete containment. The only automatic progression is past a container that never executed.
- Limits: removal goes by the inspected container ID. A start that the daemon completes after the inspection and before the removal is caught by the unforced removal failing. A container that starts and exits again between the two would be taken for debris; a proxy does not exit by itself. The inspection now also parses `StartedAt`: an answer in another shape makes every check `container_unknown` (every start refuses: an outage, not a bypass), which V1 checks on the real daemon.

## Security properties

- **Prevention, for every wrapped start: no sandbox-image container (found by fixed name or by Compose labels) on an image other than the record's ID (read under the lock) is started, and nothing but `lab-web`'s pinned image is started under `lab-web`'s name.**
  - The wrapper starts only container IDs it has just checked: the sandbox-image services against the record's ID, `lab-web` against its pin.
  - A container's image never changes, and a container ID is never reused.
  - Compose never chooses what starts.
  - This holds whatever the daemon completes later and whenever it lands. It does not depend on settling, or on Compose's internals.
  - Tests: `test_a_late_create_after_the_precheck_is_never_started`, `test_a_late_create_during_up_is_never_started` (with a Compose that re-lists, as v2 did), `test_a_late_create_after_the_quiet_interval_is_still_never_started`, `test_a_container_on_another_image_after_up_is_not_started`, `test_a_lab_web_not_on_its_pinned_image_refuses_before_any_start`, `test_an_up_that_leaves_lab_web_on_another_image_starts_nothing`, `test_a_partial_start_failure_still_starts_nothing_else_unchecked`.
- **On enforced starts and `recover`, the lock covers every process the wrapper started.**
  - It is free only when the last of them has ended, so an activation, a restore or another start cannot begin while a killed wrapper's Compose still runs.
  - Test: `test_a_compose_tree_outliving_a_killed_wrapper_keeps_the_lock`, which uses a fake plugin that inherits descriptors and has no parent-death signal.
  - Checked offline with the bound Go release (go1.27.4): a stand-in for the Docker CLI's plugin start (`exec.Command` and `Run`, no `SysProcAttr`, no `ExtraFiles`), driven by the wrapper's own `run_compose`. The plugin inherited the lock's descriptor and ran in the CLI's process group. After the driver was SIGKILLed the CLI died, and the lock stayed held while the plugin lived and was freed when it ended. Without PF-1 the lock was free while the plugin lived.
  - docker/cli 29.10.1 source (`cmd/docker/docker.go`, `cli-plugins/manager/manager.go`) shows the plugin as a plain child in the CLI's group, so `_kill_group` reaches it.
- **Recovery is serialized and fails closed.**
  - The marker is read through the lock directory's checked descriptor and never followed. Anything but a private, single-link regular file of the account that parses exactly is refused and left untouched.
  - Settling never treats a failed, unreadable, truncated (more than 64 KiB written by the CLI) or unterminated event answer as quiet; a complete answer is judged by its events, whatever its length. A timeout is a failure, checked before each interval; each event query is bounded by the time left, but never by less than 1 s, so settling ends within about `SETTLE_TIMEOUT` + 1 s.
  - A recovery that removes a container that had run stops the start, and every later start, until an operator runs `recover` (`recovery_anomaly`, then `review_pending`); never-started debris does not.
  - Containment precedes eligibility.
  - The marker survives any interruption, including during recovery. A `recover` writes one first, so a failed `recover` is retried by the next start. A marker that cannot be written refuses before any change; one that cannot be removed is reported (`marker: clear_failed`) and recovered next time.
  - Tests: `test_an_unsafe_or_corrupt_marker_refuses_every_start` (13 kinds), `test_a_failed_recover_without_a_marker_leaves_one_for_the_next_start`, `test_an_unwritable_marker_refuses_before_any_change`, `test_a_marker_that_cannot_be_cleared_is_reported_and_recovered_next_time`, `test_a_settle_deadline_shorter_than_one_interval_never_reads_as_quiet`, `test_recover_after_a_withdrawal_removes_every_sandbox_container`, `test_a_recovery_that_removes_a_started_wrong_image_container_stops`, `test_never_started_debris_is_removed_and_the_start_continues`, `test_a_start_landing_between_inspection_and_removal_is_an_anomaly`, `test_recover_removes_a_started_wrong_image_container_and_reports_it`, `test_after_an_anomaly_only_recover_lets_starts_continue`, `test_a_failed_removal_with_an_anomaly_is_a_recovery_failure`, `test_an_uninspectable_container_in_recovery_is_never_taken_for_debris`, `test_an_answer_of_exactly_max_output_bytes_is_complete`, `test_a_long_complete_answer_of_unrelated_events_is_quiet`, `test_an_answer_truncated_exactly_at_a_line_end_is_never_quiet`, `test_an_event_query_never_outlives_the_settle_budget_by_more_than_a_second`, `test_a_marker_of_another_owner_is_unsafe`, `test_settling_never_takes_a_failed_or_incomplete_observation_as_quiet`, `test_repeated_interruption_during_recovery_stays_recoverable`, `test_a_failed_recovery_containment_keeps_the_marker_and_stops`.

## Residual limits and the owner's decisions

Owner decisions of 2026-12-11, in principle and pending the validations assigned to them (nothing here is production-accepted):
- **Accepted in principle:** for an ordinary transition from one approved image to another, the lack of instantaneous mid-operation revocation (item 1, superseded case), subject to the runbook, runtime checks and reconciliation; settling as a clean-up heuristic (item 3), with the bounded event history disclosed; an orphaned lock holder as an availability limit with recovery steps (item 4); temporary-name containers as an availability limit (item 7); the accident-control boundary (item 8); automatic recovery of debris, provided containment and the later checks pass (revision 2 stops on anything that had run).
- **Not accepted:** continued execution of an image withdrawn because it failed a security requirement (item 1, failed case). A bounded procedure is proposed below for decision.
- **Conditional:** the G8 rollback start outside the wrapper (item 2), on verification; a correction is proposed below. The tmpfs marker and daemon-restart behaviour (item 5), on validation. `image_gate.py` (item 6) stays covered by the reference-race and activation acceptance cases.

1. **Late completion of a start requested under an approval that is withdrawn immediately after.**
   - A wrapped start sends `docker start <ID>` for a verified container on the then-approved ID.
   - The wrapper is killed, and its CLI with it, so the lock is released.
   - Root then withdraws or replaces the approval.
   - The daemon completes the start afterwards. The container was verified against the approval in force when the start was requested.
   - The outcome is the same as a proxy that was already running when the approval was withdrawn. The plan's accepted "no mid-run revocation" limit says only that a `run` keeps the ID it resolved at start; whether it also covers a proxy start that the daemon completes after a withdrawal is the open question below.
   - Root's restore does not wait for daemon quiescence and does not contain.
   - The next wrapped start removes such a container in recovery (marker) or in containment, and U14 refuses every sandbox job while the proxy is not on the record's ID.
   - For a **failed** image (withdrawn because it failed a security requirement), it can run with its egress route until then. For a **superseded** image, the effect is only that an outdated proxy runs.
   - **Superseded image: accepted in principle (2026-12-11). Failed image: not accepted.** The architecture cannot revoke immediately: a running container keeps its image, a request the daemon has accepted completes without any client, and nothing running consults the record. What can be bounded is containment. Proposed procedure for withdrawing a **failed** image (owner-operated, as the account unless marked root; **proposed, not accepted, not yet validated**): **Superseded 2026-12-12 by the order under [results](#real-daemon-results-2026-12-18); do not use the steps below.**
     1. Stop the account's BrandSentinel service: no new job, no new sandbox stage.
     2. Wrapped `stop` of `sandbox` and `lab` (no lock, no record needed): the proxies stop now. An explicitly stopped container is not restarted by `unless-stopped` when the daemon starts.
     3. Confirm the account's daemon has live-restore off (`docker info --format '{{.LiveRestoreEnabled}}'` is `false`; with it on, stopping the daemon would leave containers running), then stop the account's rootless daemon and confirm its unit is inactive. Every container stops, and every request sent before it can no longer complete. This, not a quiet interval, is what establishes that no earlier request is outstanding. An orphaned Compose process loses its daemon and ends, releasing the lock (otherwise: the lock-timeout procedure).
     4. Root: G5r withdraws the record.
     5. Start the account's daemon. A container that had started and was not explicitly stopped (a start completing between steps 2 and 3) comes back with `unless-stopped`, on its creation-time image, with no job to serve (the service is stopped, and U14 refuses every sandbox stage with no record).
     6. Wrapped `recover` of `sandbox` and `lab`. With no record, every sandbox-image container is removed; `recovery.anomaly` names those that had run.
     7. Check that no container of the daemon uses the failed ID (`docker ps --all --filter ancestor=<ID>`, empty) and that `sandbox check --strict` refuses. Remove any leftover job container by ID and repeat the check.
     8. Preserve the failed image as evidence, or remove it, as the owner decides. Resume only after a new approval and activation.
   - Guarantees: after step 3, no request from before the withdrawal can complete, provided nothing starts the daemon again before step 5; after steps 6 and 7, no container on the failed image exists. The failed image can run from its detection until step 2 for the proxies, and until step 3 for sandbox job containers that stopping the service did not end (operator time); a proxy may run without a job between steps 5 and 6. That is containment, not prevention. Validation: steps 2–7 on a scratch daemon in the P-1 real-daemon validation (V6); the procedure itself at G8 rehearsal.
2. **The G8 rollback start runs outside the wrapper.**
   - It uses the M8 tree's Compose files, which name `:local`.
   - It is preceded by a wrapped `recover` of both stacks (runbook), which removes every container not on the restored record's ID.
   - A create from an earlier, killed B7 operation that lands after that `recover` is not started by that Compose `up` only because Compose 5.8.1 starts the containers of its single plan by ID (`up.go`, `executor_ops.go`; partly read from source). That is a property of the bound Compose, not of the wrapper.
   - The post-start check is containment.
   - **Proposed correction (procedural; not accepted):** the M8 and candidate Compose files differ only in the sandbox-image services' `image:` line (`:local` versus the required ID variable; checked against the M8 release commit). So the rollback can start the M8 image **through the wrapper, before the code is exchanged back**: G5r writes the M8 ID and `:local` is retagged by it under the lock (both are already rollback steps), the M8 ID is then eligible, and the installed B7 wrapper runs `recover` of both stacks, then `up --force-recreate` for `sandbox` (started by verified ID: prevention), and `up` then `stop` for `lab` (the plan's "recreate the lab stopped"). Then the code is exchanged. This makes the **rollback's own** start wrapped. It does not change what follows: after the exchange the M8 tree operates as it did before B7, with its own unwrapped Compose (its `validate.sh` recreates the proxy from `:local`, because the `image:` line changes Compose's configuration hash), which is M8's state, not a B7 guarantee. The unwrapped rollback start stays as the fallback for a rollback whose cause is the wrapper itself, with the limits above.
   - G8 acceptance coverage (G8 rehearsal on scratch daemons): the restored M8 identity (record, `:local`, `sandbox.image`); recovery of both stacks; a late B7 create injected around the rollback start (never started); an interrupted rollback, resumed; the post-rollback check that every sandbox-image container runs the M8 ID and the lab is absent or on it.
3. **Settling is a heuristic.** "Quiet" means no event of the stack for `SETTLE_QUIET` seconds (2 s, provisional, not a measured bound). A create can complete after it. No security property depends on it:
   - prevention is the start by verified ID;
   - settling only lets recovery remove leftovers before the next checks;
   - it gives the integrated gate's second kill trial a clean separation.
   - Event times are the daemon's own wall clock. A clock step between windows could hide an event, which again affects only the clean-up.
   - The daemon keeps only its most recent events (256 in moby). Far more unrelated events than that inside one window could push the stack's out and read as quiet; again only the clean-up is affected.
   - Events of a sandbox job on the stack's networks keep `sandbox` from settling, so a recovery during a busy `run` may time out (`settle_timeout`): retry when the run has ended.
4. **An orphaned lock holder.**
   - A Compose process that outlives a killed wrapper and does not end keeps the lock, and with it every activation, restore (withdrawal) and start, which wait and time out (exit 7).
   - The report's `lock_open_by` names the processes, with parent PID and command name; a waiter also appears there, and an empty list means unknown. End the orphaned Compose group (runbook: only when no wrapper of the account is alive), then run `recover`.
   - A recovery itself holds the lock while it settles: at most about `SETTLE_TIMEOUT` (60 s) plus one bounded event query. A withdrawal waiting behind it can time out and must be retried.
   - Withdrawal of a failed image is delayed until then: an availability limit with a runbook step, not a bypass.
   - Any sharer of the lock's open file description could release it for all (`flock(LOCK_UN)`). Docker and Compose do not lock descriptors they did not open.
5. **The marker lives on tmpfs** (`/run/user/<uid>`), so a reboot removes it.
   - A reboot also ends the daemon's in-flight work, so nothing is left to settle.
   - Leftover containers are still never started unverified, and containment and U14 still apply.
   - A daemon restart does not start a container that was never started: docker-v29.10.1 `daemon/daemon.go` `restore` requires `HasBeenStartedBefore`, which `containerStart` sets only after a successful start.
   - A container that did run once and has `restart: unless-stopped` comes back with the daemon on its creation-time ID. That is the plan's existing limit ("a running or restarted container keeps its image ID"). U14 refuses jobs while it is not the record's ID.
6. **`image_gate.py` is unchanged.** Its children do not inherit the lock, so a late `docker tag` completion is possible after it is killed.
   - Eligibility requires the record and both references to name the same ID, and a wrapped start creates and starts by ID.
   - A tag that moves late can therefore make starts refuse (`not_activated`) or report `reference_moved` (STOP), never start another image.
7. **An interrupted recreate can leave only a temporary name.** Compose recreates by creating a temporarily named container and renaming it. If that is interrupted, the record-image container may exist only under the temporary name. Recovery keeps it (it is on the record's ID); `start`/`restart` refuse with `container_missing`. Whether `up --no-start` with Compose 5.8.1 renames or replaces it is unverified, so the stack may need `down` and `up`: an availability limit, not a bypass.
8. **Accident control only.** The account still controls its own daemon (unchanged from U13c): a manual `docker start` of a leftover container bypasses all of this, and is contained by U14's checks.

## Test limits

These describe the offline tests. The real-daemon results are [below](#real-daemon-results-2026-12-18).

- The stub models the daemon and Compose. Late completions are injected at named points, and Compose's start phase is modelled on 5.8.1 or on v2's re-listing. Neither real Compose nor real daemon timing is exercised.
- The offline Go check used stand-ins built with the bound Go release, not the real `docker` and `docker-compose` binaries. Inheritance through the real binaries is part of the real-daemon test.
- `up --no-start` is assumed to create or recreate without starting and to return. This is the documented meaning of the flag; it is first checked in the real-daemon test.

## Real-daemon results (2026-12-18)

All on scratch rootless daemons of the developer's account (Docker 29.10.1, Compose 5.8.1), with the root side simulated on scratch paths. The wrapper and its shared module have not changed since the first of these runs.

- **V1 to V6 (2026-12-12): passed.** V6 also showed that the withdrawal order proposed above was insufficient: a proxy started after the wrapped `stop` came back with the daemon, on the failed image. The order the owner accepted instead, for an owner-operated withdrawal with nothing else using the account's daemon:
  1. stop the service;
  2. G5r: root restores the prior ID in the record and `:local` (or removes the record if there is none);
  3. wrapped `recover` of `lab` and `sandbox`;
  4. remove every other container on the failed ID, by ID;
  5. confirm live-restore is off, stop the account's daemon, confirm it has ended, and start it;
  6. remove by ID any never-started container left on the failed ID, then wrapped `up`.

  The test made late starts and creates by explicit calls; it did not exhaust real requests racing a daemon shutdown. The G8 rehearsal of the procedure is still to come.
- **Integrated run (2026-12-17).** The wrapper phase passed. The kill trials ended as residuals, which the owner accepted:
  - kill during `up` (15 trials): 8 clean; in 7, creates completed within 2 s of the kill and were never started;
  - kill, then activation of another image (3 trials): one late create, removed and never started, so close to the kill that it barely exercised the race; two trials did not exercise it and are not counted as passes;
  - competing activation and start: passed.
- **SP3 (2026-12-18):** `docker or security` 630 passed, `lab` 73 passed, 0 skipped.
- **Not exercised:** the service account, the G8 rollback start, and restart behaviour under the production daemon.

## Real-daemon validation (the checks; run 2026-12-12)

These ran on a dedicated scratch rootless daemon of the developer account (the integrated kit's daemon recipe and teardown), with synthetic stand-in images and the root and anchor simulated on scratch paths; never on the service account, and not on the developer's everyday daemon. Each is a STOP if it does not hold:
1. **V1** a wrapped `up` (lab and sandbox): Compose `up --no-start` creates or recreates without starting and returns; the wrapper starts by 64-hex ID only; `lab-web`'s pinned reference resolves; a created container reports Docker's zero `StartedAt`; containment is clean. `start` and `restart` run no Compose;
2. **V2** during a wrapped `up`, every live process of the wrapper's Docker and Compose tree holds the lock's open file description, not close-on-exec, and the plugin's process group is the CLI's;
3. **V3** SIGKILL of the wrapper during `up`: the lock stays held while any Compose process lives and is free after the last ends; the marker remains;
4. **V4** the next wrapped `start` settles and recovers before eligibility and starts only verified IDs; never-started debris is removed without force and the start continues; a container that had run is removed and the start stops (`recovery_anomaly`); `recover` passes and removes the marker;
5. **V5** `docker events --since/--until` with fractional Unix times selects by sub-second time, returns promptly for a past `--until`, and exits 0;
6. **V6** (revised before the run to test the withdrawal order under results as well) daemon restart and restart policy, through steps 2–7 of the failed-image procedure: explicitly stopped proxies stay stopped, a started and not stopped one returns on its creation-time image, a never-started one is not started; `recover` with no record removes all and names the anomaly; nothing on the withdrawn ID remains.

Late creates around the verify/start boundary, SP3 and the integrated kill trials belong to r9 (kit v22), and the G8 rollback cases to the G8 rehearsal.
