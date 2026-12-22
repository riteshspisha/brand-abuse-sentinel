# BrandSentinel

BrandSentinel is a local-first tool for **brand-abuse detection and triage**. It finds
domains and URLs that may impersonate a protected brand, collects evidence about them
without trusting them, and ranks each case for an analyst with an explanation that cites
the evidence. Its Brand Registry describes the Isha ecosystem; the controlled lab uses a
fictional brand, "Lumina Foundation".

It is a single Python application with a SQLite store, a hardened network layer, and
rootless-Docker sandboxes for the parts that handle hostile content (images and browser
rendering). It is **not** a takedown service: it never submits anything to a suspect
site, and a priority is a ranking of analyst attention, not a finding of fraud.

> **Project maturity (2026-12-20).** Version 0.2.1 (promotion B7, commit `012ccd8`) is the
> installed production build. It has not yet opened the live store or run live collection, so
> it is promoted but **not** operationally validated. Decision models
> (Kev/Laya), model evaluation, unattended operation (M9) and the SP2 instance lock are
> **not implemented**. See [Status and maturity](docs/project/status.md).

## The problem

The earlier proof of concept (kept unchanged under [`legacy/`](legacy/)) found candidate
domains but silently dropped real lookalikes. For example, a substring whitelist treated
`sadhguru.org.verify-login.xyz` as official, and exclusion words were matched before
brand matching. It also stopped at discovery: analysts got no evidence and no reason why
a domain mattered. The original audit is recorded in the
[implementation plan](docs/plans/2026-10-08-001-feat-brandsentinel-local-pipeline-plan.md).

## What it does

| Capability | Implemented | Where it is described |
|---|---|---|
| Tiered brand matching with registry provenance (homoglyphs, IDN, folded and hyphenated forms, scoped exclusions) | yes | [Pipeline](docs/concepts/pipeline.md) |
| Discovery: CertStream, scheduled dnstwist sweeps, manual `submit`, durable raw log, `replay` | yes | [Pipeline](docs/concepts/pipeline.md) |
| Passive enrichment: DNS, RDAP, TLS, name similarity | yes | [Pipeline](docs/concepts/pipeline.md) |
| Hardened static fetch: `netguard` address policy, pinned DNS, per-hop redirect checks, size and time caps | yes | [Security model](docs/concepts/security.md) |
| Static extractors (credentials, payments/UPI, brand references, commerce, editorial cues) → versioned EvidenceBundle | yes | [Evidence and scoring](docs/concepts/scoring.md) |
| Deterministic, explainable policy (P1–P4 / `no_action`) with evidence references | yes | [Evidence and scoring](docs/concepts/scoring.md) |
| Media sandbox: images decoded, hashed, OCR'd and QR-decoded only in a network-less container; visual matching against a reference corpus | yes (production corpus is empty) | [Media runbook](docs/runbooks/media.md) |
| Isolated browser rendering (Chromium in a per-job container behind a validating egress proxy), cloaking comparison | yes | [Browser runbook](docs/runbooks/browser.md) |
| Analyst-requested render (`submit --render`, budget default 0), job telemetry, `run --until-idle` | yes (M8) | [CLI reference](docs/reference/cli.md) |
| HTML reports (strict CSP, escaped), CSV export, analyst labels | yes | [Triage runbook](docs/runbooks/triage.md) |
| Advisory decision models (Kev-0.8B, Laya) and labelled evaluation (`eval`) | **no** (`eval` is a stub) | [Roadmap](docs/project/roadmap.md) |
| Unattended 24×7 operation, supervision, soak (M9); instance lock (SP2) | **no** | [Roadmap](docs/project/roadmap.md) |

## Architecture in one picture

```mermaid
flowchart LR
  subgraph Discovery
    CS[CertStream] --> I
    DT[dnstwist sweeps] --> I
    SUB[brandsentinel submit] --> I
  end
  I[Intake + registry matcher] --> Q[(SQLite: cases, jobs, facts)]
  Q --> E[Enrich: DNS, RDAP, TLS]
  E --> F[Static fetch via netguard]
  F --> X[Extractors] --> B[EvidenceBundle] --> P[Policy scorer]
  F -. trigger .-> R[Browser sandbox]
  F -. images .-> M[Media sandbox]
  R --> B
  M --> B
  P --> O[cases show / report / CSV]
```

Details, trust boundaries and the sandbox network: [Architecture](docs/concepts/architecture.md).

## Quickstart (safe, offline)

Use a non-root Linux account, [uv](https://docs.astral.sh/uv/) and Python 3.12
(the checkout pin). The package supports 3.12 and 3.13. Start at the repository root
on a revision that includes the dashboard. Each worktree needs its own `.venv`.
Deactivate any environment from another checkout and unset all `BRANDSENTINEL_*`
variables in each shell. Keep the checkout and private demo directory separate.

```sh
uv sync --locked --group dashboard
.venv/bin/brandsentinel version
.venv/bin/brandsentinel registry validate
```

This installs the locked project, development tools and dashboard dependencies.
Installation may download packages. The demo uses Linux loopback, including
`127.77.0.0/24`. It needs no Docker, external services, credentials or JavaScript build.
Use the worktree's executables directly. Include `--group dashboard` whenever you
sync this environment so the served pages and tests keep their dependencies.

## Demo: from submission to explained case (offline, Linux)

```sh
DEMO="$HOME/.brandsentinel-demo"
if [ ! -e "$DEMO" ]; then
    .venv/bin/python docs/demo/offline_demo.py "$DEMO"
fi
```

Use this location exclusively for your synthetic demo. The first run processes five
Lumina Foundation pages through intake, the queue, enrichment, fetching, extraction
and scoring. Expect five `[ok]` rows. Later starts reuse the store. Stop on any error.
For a new run use a fresh private directory throughout the walkthrough.

```sh
.venv/bin/brandsentinel -c "$DEMO/demo.yaml" status
.venv/bin/brandsentinel -c "$DEMO/demo.yaml" cases list
.venv/bin/brandsentinel -c "$DEMO/demo.yaml" cases show --json 1
```

**[Start the automatic feed and local dashboard](docs/development/dashboard.md#local-quickstart)**
to inspect these cases in a browser and verify a live update. The
[offline walkthrough](docs/guide/demo.md) explains the evidence and expected results.
Always use an explicit scratch configuration. Even inspection can migrate a store
and perform housekeeping. Never use production paths or credentials, and never commit
tokens, snapshots, collected pages or private evidence. Live refresh is implemented.
Scheduled external discovery is separate and remains unimplemented. Any external
collection requires explicit authorization.

## Testing

| Suite | Needs | Command |
|---|---|---|
| Backend demo and scoring | Locked dev dependencies | `.venv/bin/pytest tests/integration/test_offline_demo.py tests/unit/test_policy*.py` |
| Dashboard including sign-in and feed | Dashboard group | `.venv/bin/pytest tests/unit/dashboard` |
| Unit, integration, security (no containers) | Linux loopback | `.venv/bin/pytest -m "not docker and not lab and not models"` |
| Real-container isolation and lab | Linux, rootless Docker, sandbox image, lab stack | `uv run pytest -m "docker or security"` |
| Documentation | the docs toolchain | `uv run --no-project --with-requirements docs/requirements.txt mkdocs build --strict` |

See [Testing and security validation](docs/development/testing.md).

## Security boundaries (summary)

- Every connection to an untrusted host goes through `netguard`: public unicast
  addresses on ports 80/443 only, DNS answers pinned, each redirect re-validated.
- Untrusted images and pages are processed only in rootless-Docker containers: no
  capabilities, read-only root, `no-new-privileges`, memory/CPU/PID/wall-time limits.
  Media containers have no network; browser containers reach the Internet only through
  the validating egress proxy.
- Production runs under a dedicated unprivileged account with its own rootless Docker
  daemon. Every command that opens a store refuses to run as root or without an explicit
  configuration, and opens the production store (named by a root-owned anchor) only for
  that account with the approved configuration; marked copies elsewhere are refused.
  Commands that act on Docker or open a listener refuse root. All of this is installed in
  production since 0.2.1. These are accident controls, so each production command still
  needs the owner's approval: [which commands enforce it](docs/concepts/security.md#which-commands-enforce-it).
- Stored artifacts are inert (content-addressed, mode 0600, never executed). Reports
  escape everything and use a strict CSP.

What these controls do **not** cover is listed in
[Security model](docs/concepts/security.md#limits-and-residual-risks).

## Documentation

- Website sources: [`docs/`](docs/index.md). Build it with the command in the testing table.
- For coding agents and new contributors: [`AGENTS.md`](AGENTS.md).
- Design authority: the [implementation plan](docs/plans/2026-10-08-001-feat-brandsentinel-local-pipeline-plan.md)
  and the [M8 plan](docs/plans/2026-10-30-001-feat-m8-analyst-render-telemetry-plan.md).

## Contributing

Read [`AGENTS.md`](AGENTS.md) first. In short:

- change code with tests;
- keep `uv run ruff check` and the offline suite green;
- run the security and Docker gates for any change under `src/brandsentinel/net/` or
  `src/brandsentinel/sandbox/`, or to shared test infrastructure that the Docker, lab or
  security suites load (see AGENTS.md);
- update the documentation in the same change when public behaviour, configuration,
  architecture, security properties or deployment change
  ([documentation system](docs/development/documentation.md)).

No license file has been chosen yet. Until one is added, the repository is not licensed
for reuse.
