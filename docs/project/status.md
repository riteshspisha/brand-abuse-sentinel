# Status and maturity

As of **2026-11-09**. This page separates what is implemented from what is accepted in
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
| Analyst render request, render explanations, job telemetry, `--until-idle` (M8) | yes | yes | yes | no | analyst budget 0 in production |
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

**Preventive controls.** The CLI guard, which refuses root and a missing configuration
source in every store-opening command, is implemented and **not yet promoted**: production
still runs without it. These are still open, as the first work items on the
[Roadmap](roadmap.md):

- bytecode-write prevention (precompiled bytecode and `-B` launchers, so a root run of a console script does not write bytecode into the code tree): merged, **not promoted**, and not installation immutability;
- production-store enforcement (the anchor, the store marker, the account and approved-configuration policy, store integrity, root refusal for Docker and listener commands, `store check`): merged (#23), **not promoted**.

All three are in version 0.2.1, the release candidate for their promotion (backlog item B7,
[plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md)). 0.2.1 has not been
built, installed or promoted; production runs 0.2.0.

B7 also adds runtime image identity (U14): containers are created by the image ID resolved
once per run and, where enforced, only by the root-approved ID, with the proxy checked by
its container ([security model](../concepts/security.md#image-identity)). It is
implemented (merged as #37, 2026-11-25) and development-tested: its Docker gate (SP3) failed
on 2026-11-25 on a pre-existing lab-mode DNS lookup, since fixed, and then passed on the
integration commit (622 passed, 0 skipped). It is not promoted: release acceptance (U3) and production acceptance
(G8) take their own evidence. Compose starts by ID (U13c) are development-tested offline only.

U13's first step, the G1 stream filter (`scripts/service-account/stream_filter.py`), is
development-tested, and nothing calls it yet. Its previous version passed a test against a
scratch developer daemon; the current one, which also admits a representative sandbox-image
build's metadata, is tested offline only
([residual findings](../residual-review-findings/feat-b7-g1-stream-filter.md)).
It remains a proposed control. U13's second step, staging through the filter, approval and
activation by image ID (`scripts/service-account/image_gate.py`, `load-image.sh`), is
development-tested offline only with a stubbed Docker; it is not installed
([residual findings](../residual-review-findings/feat-b7-image-gate.md)). U13's third
step, the Compose wrapper (`scripts/service-account/compose_gate.py`), which starts the
proxies only by the approved and activated image ID, with the test starts and
`validate.sh` going through it, is development-tested offline only with a stubbed Docker
and Compose; no real daemon has run it. It is an accident control within the account,
and its post-start check is detection, not prevention
([residual findings](../residual-review-findings/feat-b7-compose-gate.md)). The U13 P-1
correction, on a feature branch and development-tested offline only, does three things:
- Compose only creates, and the wrapper starts verified container IDs;
- on enforced starts and `recover`, the image lock spans every process the wrapper starts;
- the next start recovers after an abnormal end.

Its real-daemon test needs a separate authorization
([residual findings](../residual-review-findings/fix-b7-u13-compose-lock-and-start.md)). U13's
integrated real-daemon gate, including `docker or security` and the lab Compose path, has
not run. The image build now reads its Ubuntu packages from a verified local copy of the
pinned snapshot files (`scripts/ubuntu-snapshot-cache.py`,
[Ubuntu package snapshot](../runbooks/sandbox.md#ubuntu-package-snapshot)): tested offline
with unit tests and against real APT on a scratch Ubuntu root with no network; no Docker
build has used it yet. On a feature branch, development-tested offline only: the build
also takes its Python wheels and base image only from verified local inputs
([Build inputs](../runbooks/sandbox.md#build-inputs)). No image has been built from them.
On the developer's machine, offline, the image path's wheel command with genuine backend
wheels gave the same wheel as `install.sh`'s command; the full image build and its
runtime wheels are not yet shown.

Until all of them ship, the
[production CLI rules](../operations/deployment.md#production-cli-operations) are
procedural.

**Pending owner decision.** Two rechecks of the live store's only case are due. They must not be carried out without a separate owner decision. The first
live `run` with enrichment on will carry them out and contact that case's host.

## What is not true yet

- BrandSentinel has not run live collection unattended, and has no soak result.
- No real-world detection accuracy has been measured.
- No advisory model is integrated.
- Production does not enforce the service account for every command: only `run` and
  `registry collect` check it there. Production-store enforcement
  ([security model](../concepts/security.md#production-store-enforcement)) is merged,
  not installed, and the guard against root and a missing configuration is not
  installed in production either.
- No network-facing stage has been trialled in production after the M8 promotion.
- The production Brand Registry has no maintainer-confirmed official domains, payees or
  reference assets.
