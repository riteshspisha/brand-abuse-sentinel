# Residual findings: the Compose wrapper (B7 U13c, 2026-11-28)

These are the known limits of `scripts/service-account/compose_gate.py`, the third part of U13 in the [B7 plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md) ("Compose (F6)", KTD12, invariant I-IMG), and of the call-site changes that go with it: `docker/compose.yaml`, `docker/lab.compose.yaml`, `scripts/service-account/validate.sh`, `tests/docker_support.py` and the two direct test starts.

**Superseded in part by [U13 P-1](fix-b7-u13-compose-lock-and-start.md) (2026-12-09):**
- `up` runs Compose as `up --no-start`, and the wrapper starts verified container IDs.
- `start` and `restart` no longer run Compose.
- The lock spans every child.
- A recovery marker and a `recover` action were added.

The table below describes U13c as reviewed.

**Status: development-tested offline only, with a stubbed Docker and Compose.** Nothing here is installed in production. No real daemon or Compose plugin has run the wrapper or the changed Compose files. Acceptance is U13's integrated real-daemon gate on its final head (including `docker or security` and the lab Compose path with zero skips), then U3 and the promotion gates.

## What it does

`egress-proxy`, `lab-proxy` and `lab-sandbox-proxy` take their image from `BS_SANDBOX_IMAGE`, with no default (`${BS_SANDBOX_IMAGE:?...}`) and `pull_policy: never`, so a Compose run outside the wrapper cannot start them. `certstream` and `lab-web` keep their pinned images.

The wrapper's grammar is closed: `--stack {sandbox,lab}` and one action; it builds the whole Compose command line itself, so no caller-supplied Compose option, file, profile, project, alias or subcommand reaches Compose. A `--` separator, abbreviated or repeated options and anything else are refused before any call (exit 2).

| Action | What Compose does | Wrapper |
|---|---|---|
| `up` (`--force-recreate` allowed) | creates or recreates, then starts | start rules below |
| `start`, `restart` | starts existing containers (they keep their creation-time image) | start rules below, plus a check before Compose runs: every existing sandbox-image container must already be on the selected ID, else `container_not_eligible` (use `up`) |
| `stop`, `down`, `ps`, `logs` | no container is created or started | no config, no record, no lock; the variable is an inert all-zero ID. Still refused as root, with a `.env` in `docker/`, or with a missing Compose file |
| `create`, `run`, everything else | | refused (`unsupported_command`) |

Classification is by what the fixed command line does, not by the plan's names: `start` and `restart` make containers run, so they are treated as starts (the plan listed them as non-creating); `create` and `run` are not used by the repository and are refused rather than supported.

**Start rules.**
- **D4:** an explicit `--config` (absolute path), loaded and validated; an absolute `data_dir`; no `BRANDSENTINEL_*` variable. Nothing is inferred from the working directory.
- **Selection:** U14's rule (`image_selection.gather` and `decide`), unchanged. A refused selection is a refusal with the same check name.
- **Enforced** (the anchor's account, or a production-class store): only as the anchor's account (effective and real UID), under the shared image lock. It reads the record through `brandsentinel.store.approval` under the lock and requires the **complete eligibility** U13b defines: the record names an ID, and both `brandsentinel-sandbox:local` and the configured `sandbox.image` resolve to it. It passes that ID. After Compose returns, fails or is interrupted, still under the lock with signals held off, it re-reads the record and both references, then checks each sandbox-image container of the stack.
- **Not enforced** (a development host; another account with a non-production store): `sandbox.image` resolved once to an ID, no lock, no record; the same post-start check against that ID.
- **Post-start check (containment):** every sandbox-image container of the stack, found by its fixed name and by its Compose project and service labels (so a recreate's temporary name or a second instance is not missed); a Docker failure on one never skips the others. A container on another ID is removed (`docker rm --force`) and the run fails (`containment_mismatch`); one that cannot be removed is `containment_failed` (STOP); a missing one after a successful `up` is `containment_missing`; an unlistable stack or an uninspectable container is `containment_failed` too; a changed record or reference is `record_changed` (STOP), reported before a removal, and with a changed record the containers are checked against the new record, so they are removed. This is detection after the fact: a wrong container can run briefly. The primary control is the ID fixed before creation.

**Isolation of the Compose run:** a fixed environment (PATH, LC_ALL, the variable, and a fresh private empty directory as `DOCKER_CONFIG` and `HOME` holding `config.json` = `{}` and the empty env file), so no inherited `BS_SANDBOX_IMAGE`, `COMPOSE_*`, `DOCKER_*`, context, credential helper, proxy setting or user plugin directory applies. Explicit `--host`, `--project-directory` (the tree's `docker/`), `--file`, `--env-file` and `--ansi never`. A `.env` (any type) in the project directory is refused.

**Interruption:** Compose is started with signals held, in its own process group (the Docker CLI and the Compose plugin it runs as its child), and the CLI dies with the wrapper (parent-death SIGKILL). On a signal or the timeout, the wrapper kills the whole group and reaps it within a bound, then runs the re-read and containment under the lock with signals held before reporting `interrupted` (exit 5), or `containment_failed` (STOP) if containment could not finish. If the wrapper itself is SIGKILLed, the CLI dies with it and the kernel releases the lock; no containment runs, and whether the Compose plugin also stops depends on the Docker CLI (see the residuals).

## Decisions to review

- **Eligibility between approval and activation (reviewer finding 4).** The plan's interruption table says that between G5b and G5c "a wrapped create would start the recorded, approved B7 ID". The wrapper refuses instead (`not_activated`). Reason: U13b's invariant and U14 both define eligibility as the record **and** the active reference; starting the proxy (which has egress) on B7 while U14 has sandbox stages disabled would be a controlled path around that fail-closed state. No planned step needs a wrapped start in that interval: G8 follows G5c, and the G8 rollback starts the proxy only after restore and the activation of the M8 ID. The effect is stricter, never wider. A plan amendment is proposed in the U13c handoff.
- **Both references.** Requiring only `sandbox.image` (U14's comparison) would let a configuration whose `sandbox.image` is the record's ID itself pass before activation; the wrapper also requires `:local`. The same property in U14's preflight is recorded below.
- **No lock on a development host.** The plan puts creating subcommands under the lock; it is taken whenever enforcement applies. On a development host there is no record to serialize against, and taking it would create a lock directory in the developer's runtime directory during tests (the U13b incident).

## Residual limits

- **A SIGKILLed wrapper and the Compose plugin.** The plugin is the Docker CLI's child, not the wrapper's: only the CLI has the parent-death signal. Whether the plugin exits when its CLI dies is the Docker CLI's behaviour on this version, unverified here; if it does not, it can keep creating by the passed ID after the lock is released. That ID was eligible under the lock at the time. A case in the integrated gate (D8); running the plugin binary directly was considered and not done, because it would duplicate the CLI's plugin discovery and daemon selection unverified.
- **Restarts outside the wrapper.** `restart: unless-stopped` lets the daemon restart a proxy on its creation-time ID after a later activation or restore; the image tools never touch running containers. U14's proxy check refuses it; the runbook requires a wrapped `up` after activation.
- **start and restart's check is time-of-check.** An independent recreate between the check and Compose's start (a manual action by the account) is caught only by the containment after.

- **The account controls its own daemon.** A manual `docker compose` with the variable set by hand, `docker tag` or `docker run` bypasses the wrapper (accident control, `AGENTS.md` section 3). So does the documented certstream command (the inert ID with `--profile certstream`), which cannot start a sandbox-image service only as long as the profile is `certstream`.
- **In-flight daemon requests.** Killing Compose (or the wrapper) does not cancel a request already sent: a container create or start by the passed ID may land after the containment check or after the lock is released. That ID was eligible under the lock at the time; if the record changes afterwards, U14's proxy check and the next wrapped start's containment see it.
- **Containment is not prevention**, and it covers only the three sandbox-image services by their fixed container names.
- **The Compose plugin** is found in the system plugin directories (root-owned); the wrapper does not pin its version or hash. The environment fingerprint (KTD13) records it.
- **Unverified Compose behaviour** (stub only; cases in the integrated gate): the Compose labels and the temporary recreate name; the `${VAR:?}` form with this message; whether interpolation of an inactive-profile service fails without the variable; that the inert ID is accepted by `stop`, `down`, `ps` and `logs` and never pulled; that `start` and `restart` never create; that `--env-file` suppresses the project's `.env`; that `DOCKER_CONFIG` hides the account's configuration while the system plugin is still found; DV7 on this Compose version.
- **DV7 STOP.** The wrapper has no fallback to a name. If a real daemon's Compose rejects an ID for `image:`, every start fails (`compose_failed`), and that is a STOP and owner review under the plan, never a switch to an ID-embedding tag.
- **U14 preflight (found here; fixed 2026-11-28).** U14 compared only the configured `sandbox.image` with the record, so a configuration whose `sandbox.image` is the approved ID passed preflight before activation. Enforcing now also requires `brandsentinel-sandbox:local` to name it ([U14 residuals](feat-b7-image-runtime-enforcement.md#complete-eligibility-2026-11-28)).
- **`image_common.py` is imported by path**; in the installed tree its bytecode cache, if any, is root's. `check_bytecode.py` covers the package, not the scripts directory.

## Review (2026-11-28)

A full-depth review (correctness, security, adversarial, reliability, testing, maintainability, project standards, past lessons) found no P0. Fixed, each with tests:
- **start and restart ran existing containers before any check** (security P1, correctness): now refused unless every existing sandbox-image container is on the selected ID.
- **The Compose plugin outlived a kill of the CLI** (adversarial P1, reliability, correctness): Compose runs in its own process group, the group is killed, and the reap is bounded. The SIGKILL-of-the-wrapper case stays a residual (above).
- **A Docker failure during containment aborted it** (reliability P1, correctness): every container is checked, failures are `unknown`, the verdict is `containment_failed`, and an interruption with failed containment reports the STOP.
- **Verdict order** (correctness): STOP, then `record_changed`, then removal, Compose's failure and a missing container.
- **Containment by fixed names only** (adversarial): it also finds containers by their Compose labels.
- **A signal between starting Compose and recording it** (security, adversarial, past lessons): Compose is started with signals held.
- **Repeated options** (testing): refused.
- **A terminal Ctrl-C reached the Docker CLI** (reliability): Docker CLI children run in their own process group.
- **Duplicated program scaffolding** (maintainability): the report and signal entry points are shared in `image_common.py`.
- **Docs** (project standards, adversarial): the security and status pages state the accident-control and detection-only limits; the runbook lists what can still refuse a stop; developer configs use `mktemp`.
- **Tests** (testing): containment under the lock, a withdrawn approval, Compose timeout and absence, a real/effective UID mismatch, label-found containers, failures per container, the process-group kill.

Not changed (recorded): the U13b runner's thread-scoped parent-death signal and per-thread signal mask for library callers (the tools are single-threaded programs; in a threaded caller another thread can take a held signal), and `--docker` being the caller's choice (accident-control model). U14's preflight comparison was fixed later (above).

## Acceptance correction (2026-11-28)

The independent acceptance review found that `run_compose` bound the Compose child while signals were held but entered the cleanup's `try` only after the mask was restored, so a signal pending since the spawn was delivered in between: Compose was then neither killed nor reaped, and containment ran while it still worked. Reproduced deterministically (a signal raised while held, delivered on restore): Compose survived. The same boundary existed in `image_gate.py verify`, where the verifier then missed its SIGTERM-first stop. Both now bind the child inside the protected `try`, so the restore delivers into the cleanup. Library callers are unaffected (nothing is held when not a program). Shown failing on `c8ce565` (2 failed), passing after. The follow-up review found the verifier's stop sequence after a timeout still ran with signals deliverable, so a second signal cut its grace period (and its container cleanup) short; it is now held, with a bounded final wait (shown failing on `f2408ec`).

## Evidence

`tests/unit/test_compose_gate.py` uses a stub `docker` that keeps images, tags, containers and their Compose labels in a state file and records each call's argv, environment, PID and whether the image lock was held. The runtime directory, the record chain, the anchor and the project directory live under each test's temporary directory; subprocess tests run the tools through a runner that applies the same paths. `validate.sh` is run with a stub prefix and a stub `docker` first on `PATH`.

On 2026-11-28, under CPython 3.12.14, offline:
- failing first, the final test files against the U13b tree (`0d71c3a`, no wrapper and no shared module): 12 failed, 7 passed (properties U13b already had), 261 errors. A harness for the old `image_gate.py` API showed the three U13b corrections failing: a 0640 and a 0604 lock accepted, no report hash, a tag applied after SIGKILL, a tag cut short by SIGTERM (5 failed; 0620, already refused, passed);
- final: `test_compose_gate.py` 112 passed; `test_image_gate.py` 168 passed; focused (wrapper, gate, filter, approval, selection, lab fixtures) 900 passed; the offline suite (`-m "not docker and not lab and not models"`) 3864 passed, 1 skipped (the existing tesseract skip), 119 deselected; `ruff check` clean; `tests/unit/test_docs.py` 221 passed; `mkdocs build --strict` clean.

No real daemon or Compose ran. `docker or security` and the lab Compose path (SP3, zero skips) have not run on this code.
