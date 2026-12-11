# Residual findings: the Compose wrapper's lock, start and recovery (B7 U13 P-1, 2026-12-09)

These are the known limits of the U13 P-1 correction to `scripts/service-account/compose_gate.py` and `scripts/service-account/image_common.py`, on top of the [Compose wrapper](feat-b7-compose-gate.md) (B7 U13c). The plan's [Compose (F6) amendment](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md#compose-f6) records the decision.

**Status: development-tested offline only, with a stubbed Docker and Compose.** Nothing here is installed or promoted. No real daemon or Compose plugin has run this version. A real-daemon test on the developer's daemon needs its own authorization (section "Real-daemon validation" below). After that come kit v22, the integrated gate, U3 and the promotion gates.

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
| New failures | | `settle_failed`, `settle_timeout`, `recovery_failed`, `start_failed` (exit 4); `marker_unsafe`, `marker_corrupt`, `marker_unwritable`, `container_missing`, `not_enforced` (exit 3) |

Behaviour that is stricter than before:
- `start` with a sandbox-image service missing is now refused (3) before any change. Before, it failed in Compose (4).
- `start`/`restart` of the lab with `lab-web` missing, uninspectable or not on its pinned image is refused (3) before any change; `up` that leaves it so starts nothing (4). Before, Compose started whatever was there.
- `up` never starts a container that failed verification.
- A failed start, or a start refused by a container check, leaves the marker, so the next start settles and recovers first. That costs time, and a busy sandbox can make it time out (`settle_timeout`).

One case that used to stop now passes, and it is called out here for the owner rather than counted as stricter:
- **Before:** a `start`/`restart` that found a sandbox-image container on a non-record image refused (`container_not_eligible`, 3) and left it in place. **Now**, if a marker is present (an earlier start ended abnormally), the start first removes that container in recovery. If the stack is then complete and on the record's ID, the start passes. Without a marker, `start`/`restart` still refuse as before; `up` recreates as before.
- **Against I-IMG:** nothing on a non-record image is started or made eligible. The container is removed, not started, under the lock and before eligibility; the start that follows starts only containers verified on the record's ID. Recovery removes; it never starts.
- What changes is that such a container is treated as debris of the interrupted operation, which the marker attests, rather than as a reason to stop for an operator. The removal itself and the record ID are in the report (`recovery`). If the owner wants that case to stop for review, recovery can refuse after removing instead of continuing; that is a one-line change.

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
  - Settling never treats a failed, unreadable, truncated or unterminated event answer as quiet. A timeout is a failure, checked before each interval, and each event query is bounded by the time left.
  - Containment precedes eligibility.
  - The marker survives any interruption, including during recovery. A `recover` writes one first, so a failed `recover` is retried by the next start. A marker that cannot be written refuses before any change; one that cannot be removed is reported (`marker: clear_failed`) and recovered next time.
  - Tests: `test_an_unsafe_or_corrupt_marker_refuses_every_start` (13 kinds), `test_a_failed_recover_without_a_marker_leaves_one_for_the_next_start`, `test_an_unwritable_marker_refuses_before_any_change`, `test_a_marker_that_cannot_be_cleared_is_reported_and_recovered_next_time`, `test_a_settle_deadline_shorter_than_one_interval_never_reads_as_quiet`, `test_recover_after_a_withdrawal_removes_every_sandbox_container`, `test_a_marker_of_another_owner_is_unsafe`, `test_settling_never_takes_a_failed_or_incomplete_observation_as_quiet`, `test_repeated_interruption_during_recovery_stays_recoverable`, `test_a_failed_recovery_containment_keeps_the_marker_and_stops`.

## Residual limits (for owner decision; none is accepted here)

1. **Late completion of a start requested under an approval that is withdrawn immediately after.**
   - A wrapped start sends `docker start <ID>` for a verified container on the then-approved ID.
   - The wrapper is killed, and its CLI with it, so the lock is released.
   - Root then withdraws or replaces the approval.
   - The daemon completes the start afterwards. The container was verified against the approval in force when the start was requested.
   - The outcome is the same as a proxy that was already running when the approval was withdrawn. The plan's accepted "no mid-run revocation" limit says only that a `run` keeps the ID it resolved at start; whether it also covers a proxy start that the daemon completes after a withdrawal is the open question below.
   - Root's restore does not wait for daemon quiescence and does not contain.
   - The next wrapped start removes such a container in recovery (marker) or in containment, and U14 refuses every sandbox job while the proxy is not on the record's ID.
   - For a **failed** image (withdrawn because it failed a security requirement), it can run with its egress route until then. For a **superseded** image, the effect is only that an outdated proxy runs.
   - **This is not yet an accepted residual.** The owner decides whether "no mid-run revocation" covers it, or whether withdrawal of a failed image must also stop the proxy. A procedural step could do that: after G5r for a failed image, a wrapped `recover` of both stacks, then a check.
2. **The G8 rollback start runs outside the wrapper.**
   - It uses the M8 tree's Compose files, which name `:local`.
   - It is preceded by a wrapped `recover` of both stacks (runbook), which removes every container not on the restored record's ID.
   - A create from an earlier, killed B7 operation that lands after that `recover` is not started by that Compose `up` only because Compose 5.8.1 starts the containers of its single plan by ID (`up.go`, `executor_ops.go`; partly read from source). That is a property of the bound Compose, not of the wrapper.
   - The post-start check is containment.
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

- The stub models the daemon and Compose. Late completions are injected at named points, and Compose's start phase is modelled on 5.8.1 or on v2's re-listing. Neither real Compose nor real daemon timing is exercised.
- The offline Go check used stand-ins built with the bound Go release, not the real `docker` and `docker-compose` binaries. Inheritance through the real binaries is part of the real-daemon test.
- `up --no-start` is assumed to create or recreate without starting and to return. This is the documented meaning of the flag; it is first checked in the real-daemon test.

## Real-daemon validation (needs its own authorization)

These run on the developer's own rootless daemon only, with the lab stack and a scratch configuration, never on the service account. Each is a STOP if it does not hold:
1. a wrapped `up` of the lab: Compose `up --no-start` creates or recreates without starting and returns; the wrapper starts by ID; containment is clean;
2. during that `up`, every live process of the Compose tree holds the lock's open file description (`/proc/<pid>/fdinfo`, or the lock's inode in `/proc/<pid>/fd`), and the plugin's process group is the CLI's;
3. SIGKILL the wrapper during `up`: the lock stays held until the last Compose process has ended (structural check), and the marker remains;
4. a wrapped `start` then settles and recovers before its checks, and starts only verified IDs; `recover` passes and removes the marker;
5. `docker events --since/--until` with fractional Unix times returns and exits as used.
