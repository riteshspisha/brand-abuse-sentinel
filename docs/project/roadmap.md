# Roadmap and known limitations

The roadmap follows the
[implementation plan](../plans/2026-10-08-001-feat-brandsentinel-local-pipeline-plan.md)'s
milestones. Nothing below is implemented unless [Status](status.md) says so.

## Next

The order below follows the post-I1 backlog
([`2026-11-09-001-post-i1-engineering-backlog.md`](../plans/2026-11-09-001-post-i1-engineering-backlog.md)).
Security remediation of the [2026-11-06 incident](status.md#incident-2026-11-06) comes first.

| Item | Plan ref | Depends on | Status |
|---|---|---|---|
| **1. CLI guard:** every store-opening command refuses UID 0 and refuses to run without an explicit configuration or data directory, before any store is opened ([security model](../concepts/security.md#which-commands-enforce-it)) | incident remediation; [plan](../plans/2026-11-09-002-cli-root-and-config-guard-plan.md) | owner confirmation of the plan's two decisions (done) | done: in production since 0.2.1 (item 4) |
| **2. Installation bytecode:** prevent bytecode writes by console scripts (checked-hash precompilation of the venv and the bundled interpreter, `-B` launchers) and verify the bytecode and launchers | incident remediation | 1 (same promotion) | done: in production since 0.2.1 (item 4) |
| **3. Production-store enforcement:** a root-owned anchor and a store marker identify the production store; only the service account with the approved absolute configuration and the installed code may open it; marked copies elsewhere are refused; store integrity for every store; root refused for Docker and listener commands; read-only `store check` ([security model](../concepts/security.md#production-store-enforcement)) | incident remediation; [plan](../plans/2026-11-10-001-feat-b3-production-store-enforcement-plan.md) | 1; owner decisions O2 (done) | done (#23): in production since 0.2.1 (item 4) |
| 4. Promotion of 1–3: new wheel and image, gated promotion. Item 3 is a required gate: no live-production promotion without it | (operations) | 1, 2 and 3 | done: promoted 2026-12-20 as 0.2.1 ([Status](status.md#promotion-b7-021-2026-12-20)) |
| Production Brand Registry confirmation: official domains, payees, reference assets and pages | R6, U17 | the organization | open decision |
| Instance lock so a sweep or check cannot remove another process's job containers | SP2 | sequenced after 1–2 (owner order: SP2, then M9) | not started |
| Continuous monitoring: health samples, thresholds that make `status` exit non-zero (so a supervisor or cron can alert), heartbeat, free-disk pause | U22 / M9 (R35, R36) | SP2 | not started |
| Unattended operation: supervision unit, retention, 24 h soak (the first soak runs rules-only) | U22 / M9 | SP2 ([owner decision 2026-10-31](../plans/2026-10-31-001-roadmap-alignment.md)) | not started |
| DecisionProvider with Kev-0.8B and Laya (advisory only) | U20 | model servers | not started |
| Labelled evaluation dataset and runner; rules-only vs models comparison | U21 | U20; labels; after M9 | not started |

## Product milestone: Isha Foundation registry and live dashboard (PV5-ISHA)

Owner priority, set 2026-12-19. **In progress**, on a local branch: the tools for I1 and I2
([registry extraction](../development/registry-extraction.md)) and the Overview of I4
([dashboard](../development/dashboard.md)) are development-tested. On 2026-12-20 one approved
run read the home page and the handles page and proposed 148 social accounts as unverified
candidates, kept outside the repository for review. The owner approved them the same day as
the **provisional development registry**; every entry stays an unverified candidate. The
[bounded sweep](../development/bounded-sweep.md) for I3 ran once, DNS only, and found 50 names.
One approved [scoped run](../development/bounded-sweep.md#the-first-scoped-run) then looked at 15 of
them, and the dashboard's analyst pages (Today, Queue and case, Look up, Watchlist, Overview,
Coverage & Health, Knowledge Center) show the result from a development snapshot. Some of those
scores mislead: the pages mark every unreviewed priority as provisional and warn where a score
rests on an error answer, a parked page or page words alone. No analyst has reviewed a case,
so I3 to I5 are still open. It continues [PV5-1](../plans/2026-12-15-001-feat-pv5-1-served-queue-case-plan.md) and
tracks 5 and 6 of the [roadmap alignment](../plans/2026-10-31-001-roadmap-alignment.md).

**Goal:** one complete vertical slice on real data. Isha official website -> provisional
brand registry -> discovery of external candidate sites -> scoring and evidence -> stored
findings -> dashboard statistics and cases.

Build it in this order, each step usable on its own:

| Step | Deliver | Reuse | Done when |
|---|---|---|---|
| I1 Provisional registry | Domains, official handles, related names, keywords, logo/image/icon references, each with source URL, collection time and status. Seeds: <https://isha.sadhguru.org> and its [official digital handles](https://isha.sadhguru.org/en/official-digital-handles) page, plus the legacy keywords, fuzzy targets and exclusions | `registry/brands.yaml`, `registry/model.py`, `registry/legacy_import.py`. New: the `accounts` section for handles | `brandsentinel registry validate` passes and every entry cites its source |
| I2 Website extraction | Brand names, metadata, handles, image and icon references from permitted official pages, written as `candidate` entries for review | The hardened fetcher and the existing page extractors | A bounded, rate-limited run that respects `robots.txt` produces a reviewable registry diff |
| I3 Live detection | Real external candidates discovered, matched, scored and stored in a development store | The existing discovery, matching, scoring and evidence stages | Persisted cases that cite their evidence |
| I4 Dashboard | Selected brand, registry and monitored identities, discovered sites, suspected impersonation with scores, evidence and source URLs, Queue, Cases, summary metrics, trends and timestamps | The PV5-1 snapshot exporter, Queue and case pages | Every number comes from the store; no findings shows zero |
| I5 Demonstration | The whole slice, end to end | all of the above | One recorded acceptance run on real data |

**Trusted and untrusted sites.** Four groups stay distinct in the registry and on screen:

| Group | How it is recorded | Effect |
|---|---|---|
| Verified official site or account | `confirmed`, with who verified it and when | may suppress, only if flagged |
| Confirmed authorized partner | `third_party` with a `confirmed` relationship | may suppress |
| Discovered third party that mentions, imitates or may impersonate Isha | a case in the store, **never** a registry entry | evaluated and scored |
| Unknown or unverified | `candidate` or `legacy-unverified`, or a case with visible unknowns | never suppresses |

Rules for every step:

- Discovery and extraction never add a third-party domain to the official or partner lists.
  Links found on an official page are candidates, not proof of a relationship.
- Third party does not mean malicious. Keep the evidence, score the indicators, and separate
  harmless references from suspected impersonation.
- The registry stays provisional until the Isha team validates it. Only the organization
  confirms an entry.
- No mock or demonstration figures on the dashboard. Zero findings is shown as zero, and
  missing data as unknown.
- Every request goes through the hardened fetcher. Scrapling is
  [not used](../development/registry-extraction.md#why-not-scrapling).

Open points:

- Discovery finds domains today. Finding social-media **accounts** needs a new source and
  its own decision; until then the dashboard says accounts are not monitored.
- Starting live collection (I2 and I3) needs the owner's go-ahead for that run.

## Known limitations

Carried from the review findings and runbooks:

- **Detection**
  - Lazy-loaded images (`data-src`, `srcset`, CSS backgrounds) are not collected.
  - Cropped, mirrored or transformed assets evade whole-image matching.
  - Changes behind an unchanged image URL may not be re-fetched on rechecks.
  - Matcher false positives exist for context terms appearing anywhere in a name.
- **Isolation**
  - Containers share the host kernel.
  - HTML is parsed on the host.
  - Egress is attributable.
  - The proxy's TLS check is a prefix filter.

  See [Security model](../concepts/security.md#limits-and-residual-risks).
- **Operations**
  - There is no supervision unit and no instance lock.
  - `version`, `match`, `registry validate` and `eval` still run as root. Store commands
    refuse it and open the production store only for the account.
  - No restore from the current recovery point has been tested
    ([Recovery](../operations/deployment.md#recovery)).
  - An explicit configuration with no `data_dir`, or a relative one, resolves against the
    current directory.
  - Every store open writes: it creates missing files, applies migrations and sweeps
    orphan blobs.
- **Product**
  - The CLI has no offline or fixture mode. The [offline demo](../guide/demo.md) uses the
    test harness instead. An explicit, clearly-labelled demo mode would be a product
    decision.
  - No analyst UI beyond the CLI, static HTML reports and CSV.

## Documentation follow-ups

- Decide whether the service-account runbook and the session handoff can be published
  after removing host-specific records. They are excluded from the site for now, but
  they are public in the repository and its history either way.
- Fix the `eval` stub text ("planned for M8") in `src/brandsentinel/cli.py` to name the
  outstanding U20/U21 work. This is a one-line code change and not made here.
- Add a license.
- Make the full offline suite pass on a hosted CI runner, then add it to
  `.github/workflows/checks.yml` (see [Testing](../development/testing.md#ci)). The
  `docker or security` gate is not in CI: it needs the rootless sandbox runtime.
