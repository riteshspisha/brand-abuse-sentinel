# Status and maturity

As of **2026-12-20**. This page separates what is implemented from what is accepted in
production, and both from what is only planned. Production facts come from the owner's
gated operations, whose evidence is kept outside this repository; they are marked
*operator-reported*.

## Maturity levels

| Level | Meaning |
|---|---|
| **Planned** | designed in a plan; no code |
| **Implemented** | merged to `main` with tests |
| **Development-tested** | its suites pass on the developer's machine or rootless runtime |
| **Production-accepted** | installed under the service account and accepted through gated operations |
| **Operational** | running for its real purpose (live collection, unattended) |
| **Experimental** | present but with known gaps that limit use |

## Capability matrix

| Capability | Implemented | Dev-tested | Prod-accepted | Operational | Notes |
|---|---|---|---|---|---|
| Registry and tiered matching (M1) | yes | yes | yes | no | the production registry has no confirmed domains yet |
| Discovery: CertStream, dnstwist, submit, raw log (M2) | yes | yes (short live smoke runs) | yes (installed) | **no** | live collection has not been authorized as an ongoing activity |
| Guarded fetch and passive enrichment (M3) | yes | yes | yes | no | |
| Sandbox runtime, egress proxy, lab (M4) | yes | yes | yes (proxy running) | n/a | |
| Static detection, policy, reports, CSV (M5) | yes | yes | yes | no | |
| Media sandbox and visual matching (M6) | yes | yes | yes | no | **experimental in production**: the reference corpus is empty, so visual matching is inert |
| Isolated browser and cloaking (M7) | yes | yes | yes | no | |
| CLI guard, production-store enforcement, bytecode-write prevention (B1–B3) | yes | yes | yes | n/a | the live store has not been opened by this release |
| Image approval, activation and creation by ID (U13, U14) | yes | yes | yes (proxy running) | n/a | |
| Analyst render request, render explanations, job telemetry, `--until-idle` (M8) | yes | yes | yes | no | analyst budget 0 in production |
| Analyst dashboard: snapshot, Today, Queue and case, Look up, Watchlist, Overview, Coverage & Health, Knowledge Center (PV5) | **no** (local branch) | yes | no | no | read-only; synthetic data and a closed development store ([page](../development/dashboard.md)) |
| Provisional registry extraction (PV5-ISHA) | **no** (local branch) | yes (one approved run on two real pages) | no | no | proposes `candidate` entries ([page](../development/registry-extraction.md)) |
| Bounded lookalike sweep (PV5-ISHA) | **no** (local branch) | yes (one approved DNS-only run) | no | no | queries an exact, approved list of names ([page](../development/bounded-sweep.md)) |
| Scoped enrichment, `run --scope` (PV5-ISHA) | **no** (local branch) | yes (one approved run of 15 names) | no | no | looks at chosen names within exact names and hard budgets ([page](../development/bounded-sweep.md#3-look-at-chosen-names)) |
| Contextual scoring, `policy/6` (PV5-ISHA) | **no** (local branch) | yes (offline rescore of the 15 real development cases) | no | no | for-sale, shared-name, error and block pages read in context; `bundle/5`, which 0.2.1 cannot read ([page](../concepts/scoring.md#context-for-word-only-evidence-policy6)) |
| Automatic dashboard feed (PV5-ISHA) | **no** (local branch) | yes (development store copy, live read while held open) | no | no | development stores only; no discovery ([page](../development/dashboard.md#automatic-feed-development)) |
| Decision models: Kev-0.8B, Laya (U20) | **no** | | | | planned; `eval` is a stub |
| Labelled evaluation (U21) | **no** | | | | planned; no detection-rate measurement exists |
| Instance lock (SP2) | **no** | | | | blocks M9 |
| Unattended operation, supervision, soak (M9, U22) | **no** | | | | |

## Milestone history and provenance

| Milestone | Scope | Merged (PR, merge commit) | Production |
|---|---|---|---|
| M0 | config, CLI, store, job queue, raw logs, artifacts | `b1bef5c` (2026-10-08) | |
| M1 | Brand Registry, tiered matcher | `1783218` (2026-10-09) | |
| M2 | CertStream, dnstwist, submit, durable intake | #1 `ebf5c49` (2026-10-09) | |
| M3 | netguard, hardened fetcher, enrichment | #2 `94df6dd` (2026-10-09) | |
| M4 | rootless runtime and runner, egress proxy, lab | #3 `2aafc09`, #4, #6 (2026-10-10/11) | |
| M5 | extractors, EvidenceBundle, policy, reports | #5 `a7d6611` (2026-10-11) | |
| SP1 | dedicated service account | #8 `f943177` (2026-10-11) | validated under the account (*operator-reported*) |
| M6 | media sandbox, reference corpus, visual matching | #9 `358bf40` (2026-10-17) | deployed 2026-10-28 (*operator-reported*) |
| M7 | isolated browser, triggers, cloaking | #12 `d3949a7`, #13 `d3adbe9` (2026-10-29) | promoted and accepted 2026-10-30 (*operator-reported*) |
| M8 | `submit --render`, render explanations, job telemetry, `run --until-idle`; version 0.2.0 | #14 `49340fa`, #15 `e40ffcb` (2026-10-31) | promoted 2026-11-05; promotion gates P0–P5 accepted (*operator-reported*) |
| B7 | security remediation B1–B3, image identity (U14), image loading and activation by ID (U13); version 0.2.1 | #21–#41, `012ccd8` (2026-12-19) | promoted 2026-12-20; gates G1–G10 passed (*operator-reported*) |

!!! note "What 'M8' means"
    The original plan defined M8 as decision models and evaluation (U20, U21). The M8 that
    shipped is a different, smaller scope, analyst-requested rendering and telemetry
    ([M8 plan](../plans/2026-10-30-001-feat-m8-analyst-render-telemetry-plan.md)), chosen
    after the first supervised trials. **U20 and U21 remain outstanding.** The `eval`
    command's stub message still says "planned for M8". That text predates the change and
    is inaccurate.

## Trials

| Trial | What | Outcome |
|---|---|---|
| T1 (M7) | first supervised live run, one owner-controlled domain | ran on M7; the four gaps it showed are the M8 scope |
| T2a-dev / T2a (M7, M8) | lab scenarios, developer runtime and service account | 28 detection criteria pass (M8 re-run on the developer runtime) |
| I1 r1 (M8) | bounded offline run on an isolated **copy** of a recovery point: no discovery, enrichment, fetch, sandbox or browser | **stopped before processing** (2026-11-05). A launch-ordering defect in the trial tooling: sudo after `setsid` lost the cached credential. Not accepted |
| I1 r2 | corrected trial tooling (sudo first, chain probed before any copy) | **not run.** Its snapshot check compared a raw hash that benign host-unit drift (removable media and peripheral state) had changed, so it could not pass its preconditions. Superseded by r3 |
| I1 r3 (M8) | r2 plus one change: the production snapshot must match the accepted one after setting aside an allowlist of host-volatile units (removable media and peripheral targets). The sudo chain was probed on the host first and passed | **accepted 2026-11-09** within its scope (*operator-reported*; owner acceptance after an independent evidence review). Run exit 0, ended by idle after 11 s; the 12 criteria pass. The two due rechecks were promoted to pending jobs and nothing else changed in the copy. The live store, the recovery point and the production snapshot stayed unchanged |

| B7 G3 (0.2.1) | `store check`, `status` and `cases list` on an isolated **copy** of the pre-B7 recovery point, as an identity with no access to the live store | **passed 2026-12-20** (*operator-reported*). No row of the copy changed; the live store and the recovery point stayed unchanged |

**What I1 does not show:** any stage execution (enrichment, fetch, media, browser), any
network egress, discovery, a run on the live store or under supervision, or behaviour
over more than seconds.

The trial tooling and its evidence live outside this repository.

## Incident 2026-11-06

*Operator-reported.*

**Failure class.** The installed CLI ran with root privileges against production. That
left root-owned data in the live store, a stray second store under the installation tree,
and Python bytecode in the code tree.

**Verified recovery.** The live store was restored from a verified recovery point and the
installation tree returned to its accepted listing. On 2026-11-08 production was verified
to be in its accepted M8 state. Forensic copies are retained.

**Preventive controls.** Installed in production since 0.2.1 (next section):

- the CLI guard, which refuses root and a missing configuration source in every
  store-opening command;
- bytecode-write prevention (precompiled bytecode and `-B` launchers, so a root run of a
  console script does not write bytecode into the code tree), which is not installation
  immutability;
- production-store enforcement (the anchor, the store marker, the account and
  approved-configuration policy, store integrity, root refusal for Docker and listener
  commands, `store check`).

## Promotion B7 (0.2.1), 2026-12-20

*Operator-reported.* Stage reached: **Production promoted**, not **Operationally validated**
([stages](https://github.com/riteshspisha/brand-abuse-sentinel/blob/main/AGENTS.md#7-definition-of-done)).

| Question | Answer |
|---|---|
| Is 0.2.1 installed in production? | yes: commit `012ccd8`, gates G1–G10 passed |
| Does the production egress proxy run the 0.2.1 image? | yes |
| Was a new recovery point created and verified? | yes, with the store marker |
| Was a restore from it tested? | **no** ([Recovery](../operations/deployment.md#recovery)) |
| Is live detection validated on 0.2.1? | **not yet**: this release has not opened the live store or run a collection |

What the gates showed:

- **Installation:** every file equals the rehearsed build. The image was staged without a
  name, checked, approved by its ID and only then activated.
- **Refusals:** the six refusal cases run in production were each refused with the expected
  check names. Refusal of root was tested only on the developer's host.
- **Validation under the service account:** `docker or security` 630 passed, 0 failed,
  0 errors, 0 skipped; `sandbox check --strict` and both self-tests passed. All 125
  containers created during the promotion used the approved image.
- **Data:** the only change in the data directory is the store marker.
- **Older installations:** moved into a root-only quarantine folder and kept for rollback.

Not shown in production: a rollback, a restart of the account's daemon with this image, and
any network-facing stage on real targets. Rolling back to 0.2.0 removes the controls above.

Accepted limits are on the [findings pages](../residual-review-findings/feat-b7-image-gate.md)
of each part; the design is in the
[B7 plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md).

The [production CLI rules](../operations/deployment.md#production-cli-operations) still apply:
the installed controls prevent accidents and grant no permission.

**Pending owner decision.** Two rechecks of the live store's only case are due. They must not be carried out without a separate owner decision. The first
live `run` with enrichment on will carry them out and contact that case's host.

## What is not true yet

- BrandSentinel has not run live collection unattended, and has no soak result.
- No real-world detection accuracy has been measured.
- No advisory model is integrated.
- Version 0.2.1 has not opened the live store.
- No restore from the current recovery point has been tested.
- No network-facing stage has been trialled in production after the M8 promotion. G8's
  sandbox tests used test targets, not suspect sites.
- The production Brand Registry has no maintainer-confirmed official domains, payees or
  reference assets.
