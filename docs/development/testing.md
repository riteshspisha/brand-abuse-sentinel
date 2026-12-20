# Testing and security validation

Tests are pytest suites under `tests/`, selected by markers declared in `pyproject.toml`.

| Marker | Meaning | Needs |
|---|---|---|
| (none) | unit and integration tests | Python only |
| `security` | security-control tests: netguard, fetcher, proxy, quotas, leases, sandbox clients | Linux loopback range `127.77.0.0/24` (the local harness) |
| `docker` | real containers: isolation, limits, sandbox workers | rootless Docker, the sandbox image, `bs_sandbox` and the egress proxy |
| `lab` | the controlled lab sites | the lab Compose stack |
| `installed_layout` | a real installed layout, with root simulated by a user namespace | `uv` and unprivileged user namespaces; skipped without them, unless `REQUIRE_INSTALLED_LAYOUT=1` makes that a failure |
| `models` | Kev or Laya servers | **not available**: no provider is implemented |

## Suites and recorded results

| Command | What it covers | Last recorded result |
|---|---|---|
| `uv run pytest -m "not docker and not lab and not models"` | everything that runs without containers | 4368 passed, 0 failed, 0 errors, 0 skipped, 119 deselected, 203.3 s: developer machine, 2026-12-18, `91d6377` (merged as #40) |
| `uv run pytest -m security` | network policy and fetcher against the adversarial harness | included in the line above |
| `uv run pytest -m "docker or security"` | the standing security gate (SP3) | 630 passed, 0 failed, 0 errors, 0 skipped, 3857 deselected, 286.1 s: isolated scratch rootless daemon on the developer's account, 2026-12-18, `91d6377` (merged as #40) |
| `uv run pytest -m lab` | lab-site expectations (static, media, browser) | 73 passed, 0 failed, 0 errors, 0 skipped, 4414 deselected, 170.0 s: the same daemon, date and commit |
| `uv run ruff check` | lint, including Trojan-Source bidi characters | clean |
| `uv run pytest tests/unit/test_docs.py tests/integration/test_offline_demo.py` | documentation checks and the offline demo | see [Documentation system](documentation.md) |

Results marked *reported* come from milestone records and were not re-run while writing
this page. Re-run them before relying on them.

## Rules

- **Zero skips on the security gate.** For any change under `src/brandsentinel/net/` or
  `src/brandsentinel/sandbox/`, and for any change to shared test infrastructure that the
  Docker, lab or security suites load, `-m "docker or security"` must pass with no skipped
  tests. Shared test infrastructure includes, for example, `tests/conftest.py`,
  `tests/docker_support.py`, `tests/fake_docker.py`, `tests/resolver_tripwire.py`, autouse
  fixtures and the pytest configuration in `pyproject.toml`; the list is not complete, and
  any shared fixture, helper, tripwire or setting that materially affects how those suites
  run counts. A change to a listed file is always inside the gate. A change you decide is
  outside it says in its D5 evidence which suites it can affect and why the gate does not
  apply; that record never replaces running the gate. When in doubt, run it
  ([why](../solutions/2026-11-25-lab-mode-refusal-after-dns-leaks-a-query.md)).
  A skipped Docker test means Docker was unreachable, and that is not a pass. Removing or
  weakening one of these tests needs an explicit review note (SP3).
- **Regression tests fail on the old code.** Several suites are built this way. For
  example, the page-sockets test (`tests/lab/test_browser_sockets.py`) fails on the M7
  image without the fix.
- **Synthetic ≠ field.** Lab and harness results show the controls and rules behave as
  designed on pages written for them. They are not detection-rate measurements.

## Where the security evidence lives

| Control | Tests |
|---|---|
| netguard ranges, literals, rebinding, mixed answers | `tests/security/test_netguard.py` |
| fetcher caps, redirects, TLS modes, decompression bombs | `tests/security/test_fetcher.py` |
| proxy framing, CONNECT rules, Host/target match, exhaustion | `tests/security/test_proxy.py` |
| artifact quotas, lease safety | `tests/security/test_quotas.py`, `tests/security/test_network_lease.py` |
| container isolation: no route out, positive control | `tests/security/test_docker_isolation.py`, `tests/security/test_sp1_isolation.py` |
| runner limits: OOM, PIDs, wall time, output caps, orphans | `tests/security/test_runner_security.py`, `tests/integration/test_runner.py` |
| media and browser worker limits | `tests/security/test_media_limits.py`, `tests/security/test_browser_limits.py` |
| sandbox preflight | `tests/security/test_preflight.py` |
| sandbox image contents: package, bytecode, metadata, dependencies, identity (`image_manifest.py`; Docker faked, the in-image script run for real) | `tests/unit/test_image_manifest.py` |
| dependency export bound to the named project's committed `uv.lock`: no `UV_*` variable, configuration file or ancestor workspace selects another lock (`image_manifest.py`, `scripts/uv-export-locked.sh`; the real uv, offline) | `tests/unit/test_lock_export_boundary.py` |
| no caller setting changes what the build paths install or build: package selection, bytecode, the built project, the backend (`scripts/uv-clean.sh`; the real uv, offline, with small hash-pinned wheels) | `tests/unit/test_uv_ambient_boundary.py` |
| only the pinned uv's built-in download list chooses the installation's Python: no list, configuration file or variable redirects `install.sh`; the uv pin and the checked file run; one 3.12.14 installation; a uv path containing `=`, inherited `SHELLOPTS`/`PS4`/`BASHOPTS`, exported functions and `LD_*` variables cannot steer the step (`install-python.sh`; the real uv offline with synthetic archives, plus a stub uv) | `tests/unit/test_python_install_boundary.py` |
| lab transport refusals | `tests/security/test_lab_transport.py` |
| detection evasion (static extractors) | `tests/unit/test_detection_evasion.py` |

## Adding tests

- **Pure logic** (matcher, extractors, rules): `tests/unit/`.
  `tests/detection_support.py` builds bundles from real HTML without a database.
- **Queue, stages, store:** `tests/integration/`. `tests/integration/test_orchestrator.py`
  has `drain()`.
- **Anything a hostile server could do:** `tests/security/`, using the harness in
  `tests/security/harness.py`. Its DNS stub can map any name to a loopback test address.
- **Real containers:** mark the test `docker`. `tests/docker_support.py` has the helpers.

## CI

[`.github/workflows/checks.yml`](../../.github/workflows/checks.yml) runs on every pull
request. It runs lint, `tests/unit/test_docs.py`, the offline demo test, the CLI
reference check and the strict documentation build. It uses no Docker and no secrets.

The full offline suite is not in CI yet. On GitHub's `ubuntu-24.04` runner (2026-11-06,
commit `5d9bcc7`) it reported 6 failed, 1518 passed, 1 skipped. On the developer machine
the same tests pass:

| Test | Observed on the runner | Likely cause |
|---|---|---|
| `test_media_worker.py::test_ae12_decompression_bomb_is_rejected_quickly` | took 2.5 s, limit 2 s | wall-clock bound; also fails locally with CPU throttled to 30 % |
| `test_cli.py::test_status_reports_sandbox_disabled_with_reasons` | no `FAIL endpoint` line | the runner has a reachable Docker daemon; the test assumes none |
| `test_analysis_pipeline.py::test_unreachable_site_records_failure_after_last_attempt` | job still `running` | diagnosed 2026-11-11: the stop-condition race below; fixed in the test |
| `test_orchestrator.py::test_lease_is_renewed_while_waiting_for_the_domain_lock` | a second attempt ran | not diagnosed (timing) |
| `test_render_requests.py::test_a_round_fetched_without_a_decision_is_skipped_not_stranded`, `::test_a_stale_request_for_a_dead_round_does_not_hide_a_later_one` | request stayed on round 0 | diagnosed 2026-11-11: the stop-condition race below; fixed in the tests |

Fix these as test or code changes of their own, then add the suite to the workflow. Do
not skip them or loosen their bounds to make CI green.

**The stop-condition race (diagnosed 2026-11-11).** These three tests stopped the
orchestrator as soon as the fetch stage's `stage_runs` row existed. That row commits
inside the handler; the orchestrator then waits for the job's lease renewer to stop
before it calls `jobs.complete()`. A stop in that window cancels the worker there, so
the fetch job stays `running`. `request_render` counts a recorded round as live while
its fetch job is `pending` or `running`, so the request binds to round 0 (the values
observed above). A slow runner, or tracing, widens the window. Scope of the fix:

- **Tests only.** They now stop on `fetch_settled()`
  (`tests/integration/test_analysis_pipeline.py`): the fetch is recorded *and* no fetch
  job for the round is `pending` or `running`. Assertions and timeouts are unchanged.
- **Reproduced deterministically.** The two render-request tests run with
  `slow_job_completion`, which delays the renewer's stop by 200 ms: with the old stop
  condition both fail with the values above; with `fetch_settled` they pass.
- **Product behaviour is unchanged.** In production the same window leaves a job
  `running` until its lease expires; the job is then redelivered, and the stage
  handlers write nothing twice (`test_redelivered_*` in
  `tests/integration/test_analysis_pipeline.py`). On a job's final attempt, an
  expired lease marks the job `failed` ("lease expired") even though its work was
  recorded; that is not fixed here.
- `test_orchestrator.py::test_lease_is_renewed_while_waiting_for_the_domain_lock` is a
  different test and stays undiagnosed.

## Name resolution in tests

The offline suite never asks the host's resolver anything. `tests/conftest.py` installs
`tests/resolver_tripwire.py` before collection. A dnspython resolver built from the
host's configuration (`make_dns_resolver` with no nameservers) can still be built, but
any query is refused before a socket opens. Name lookups through Python's `socket`
functions (`getaddrinfo` and `gethostbyname*` for anything but an IP literal,
`getfqdn` and `gethostbyaddr` always, `getnameinfo` unless numeric) are refused too.
A refusal fails the test that made it, or the next test when it happened outside one,
and a refusal after the last test, or a module holding an unwrapped copy of one of
these functions, fails the run. Resolvers with explicit nameservers, such as the
harness stub, are untouched.

It cannot see lookups in subprocesses (the CLI subprocess tests, `uv`, containers), in
native code that does not go through those Python functions, or a query a test sends
itself over a socket (for example `dns.query.udp` to an explicit server), a hostname
passed straight to a socket method such as `connect`, or a process-wide resolver
replacement. `tests/resolver_tripwire.py` lists every gap. Those need a network boundary
or a trace. To give a test DNS
answers, inject a resolver: `StaticResolver` for `NetGuard`, or a double with
dnspython's `resolve()` for `AnalysisStages(resolver=...)`.

## Reproducible wheels

The image wheel (`scripts/build-sandbox-image.sh`) and the installed wheel
(`scripts/service-account/install.sh`) are built separately. Both pass
[`build-constraints.txt`](../../build-constraints.txt) with
`uv build --no-config --wheel --build-constraints build-constraints.txt --require-hashes`.
The image path builds offline and adds exactly `--no-index --find-links docker/dist/wheels`
(the staged, hash-pinned wheels; B7 U13, [Build inputs](../runbooks/sandbox.md#build-inputs)).
`install.sh` also passes `--python` with the CPython 3.12.14 it installed under
`$PREFIX/python`: the wrapper below passes no `UV_PYTHON_*` setting, so uv's own discovery
cannot see that interpreter and, on a host without another supported Python, finds none.
That file pins hatchling and every package in its build environment, exactly and with
hashes. A wrong hash, a build dependency missing from the file, or a cache without the
pinned files fails the build; uv never substitutes another backend.

Build isolation is what makes uv apply the pin: without it, uv builds with whatever
backend the active environment holds and ignores the file. So both scripts run the build
through [`scripts/uv-clean.sh`](../../scripts/uv-clean.sh) and pass `--no-config`. The
wrapper runs uv under `env -i` with an allow-list: `PATH`, `HOME`, `TMPDIR`,
`XDG_DATA_HOME`, `XDG_CACHE_HOME`, `UV_OFFLINE`, `UV_CACHE_DIR`, `UV_LINK_MODE`, and the
proxy and CA variables. Nothing else reaches uv or the backend: not
`UV_NO_BUILD_ISOLATION`, `UV_NO_VERIFY_HASHES` or `UV_PROJECT`, not `PYTHONPATH` (which
reaches the backend and can replace the pinned hatchling), not `VIRTUAL_ENV` or
`CONDA_PREFIX` (which choose the backend's interpreter), not `SOURCE_DATE_EPOCH`. So no
inherited variable, `uv.toml` or `[tool.uv]` table can switch isolation or hash checks
off, build another project, swap the backend, or change the wheel's timestamps.
`install.sh` also creates its venv and installs its requirements and wheel through the
wrapper (B7 U10), so `UV_EXCLUDE` cannot drop a pinned package, `_PYTHON_HOST_PLATFORM`
cannot select another platform's wheels, and `UV_COMPILE_BYTECODE` or a `uv.toml` cannot
add bytecode. Its Python install uses the wrapper's `--python-install` form, through
`scripts/service-account/install-python.sh` (B7 U16), which also checks uv against a pin.
`install.sh` starts that step from the same allow-listed environment, so inherited shell
options, exported functions and loader variables cannot steer it. Only that form passes
`UV_PYTHON_CACHE_DIR` to uv.

The image script prints the commit it built (marked when the tree has uncommitted
changes), the wheel's sha256 and its `Generator` line before it deletes `docker/dist`, and
refuses a wheel whose backend is not the pinned one. Only clean builds of the same commit
are comparable: `install.sh` builds a `git archive` of `HEAD`.
`tests/unit/test_build_backend_pin.py` checks the pin file, the shared command and that
record statically. Accepted limits are in the
[residual findings](../residual-review-findings/fix-b7-build-backend-pin.md).

The scripts do not force `--offline`. The release build runs them with `UV_OFFLINE=1` and
`UV_CACHE_DIR` set to a private copy of the pinned uv cache, inside a boundary with no
network (B7 U3). Use the uv the release pins, by absolute path or first on `PATH`: a
different uv version may use another cache layout and then finds nothing offline.

Evidence of 2026-11-16 (development only, uv 0.12.20, private copies of the pinned cache,
empty network namespace): each script's own build lines gave byte-equal wheels with
`Generator: hatchling 1.32.4`. A changed hash for hatchling or for a build dependency, a
missing entry, a missing pin file and a cache without hatchling 1.32.4 each failed the
build. Without the pin, a cache holding only hatchling 1.33.0 built a different wheel.
Before the review fix, `UV_NO_BUILD_ISOLATION=1` (or a `uv.toml` setting it) with an
active environment holding hatchling 1.33.0 made the pinned command build that backend's
wheel; with the fix, both paths still built the pinned, byte-equal wheel in that
environment.

To change the backend, update every entry of the pin file and the expected closure in
the test together, then repeat that evidence. The acceptance evidence for a release is
taken on its release commit (B7 U3), not here.
