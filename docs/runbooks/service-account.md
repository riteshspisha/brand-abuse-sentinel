# Dedicated service account and sandbox network isolation (SP1)

SP1 closes the M4 prerequisite that blocks M6 and M7 from executing real hostile
content: BrandSentinel's sandboxes run under a dedicated, unprivileged
`brandsentinel` account with its own rootless Docker, and the shared sandbox
network gives sandboxes no gateway into the rootless network namespace and holds
at most one untrusted container at a time.

SP1 is satisfied only when `scripts/service-account/validate.sh` passes under
the account itself. It passed on the development host on 2026-10-11 (Run 2 in
"Acceptance history" below, after Run 1 failed). The hostile-content gate
(control M6) stays in code: sandbox stages refuse real content unless the
account checks pass cleanly, whatever host they run on.

## Controls

### Mandatory (enforced and tested)

| # | Control | Enforcement | Proof |
|---|---|---|---|
| M1 | Dedicated account: not root, not owner of the code (`/opt/brandsentinel` root-owned, read-only to it), not in `docker`, cannot open the rootful socket, config without `allow_developer_account` | `check_account`; `brandsentinel sandbox check --strict` fails on any warning | `validate.sh` section 1 and 3; `tests/unit/test_config.py` (no repository config enables the override) |
| M2 | Its own rootless dockerd in its systemd user manager, cgroup v2 `cpu memory pids` delegated | `check_runtime`; `setup-rootless.sh` refuses without the prerequisites | `validate.sh` sections 2-4 |
| M3 | `bs_sandbox` is internal, IPv6 off, `com.docker.network.bridge.inhibit_ipv4=true` with the gateway `172.31.251.1` only *reserved*: the rootless namespace holds no address on that bridge, so sandboxes have no gateway and no route into it, while the proxy (a peer on the bridge) stays reachable | `docker/compose.yaml`; preflight `gateway_inhibited` (option set and the namespace holds no sandbox address) gates the browser stage | `tests/security/test_sp1_isolation.py`: a deliberate wildcard listener in the namespace is unreachable from `bs_sandbox` and reachable from an ordinary internal network (positive control); the proxy answers while direct egress, `10.0.2.2` and `10.0.2.100` do not; no IPv6 on the sandbox interface |
| M4 | At most one untrusted container on `bs_sandbox` | Runner network lease: exclusive `flock` per network in `$XDG_RUNTIME_DIR/brandsentinel/` across all processes and instances of the account (released by the kernel if a process dies); before create, any member other than the egress proxy (another job, an orphan, a manual container) refuses the run; after start, the job is killed if another untrusted container is attached. Preflight `single_untrusted_container` | `tests/security/test_network_lease.py`; `test_sp1_isolation.py` (manual and orphaned containers on the real network) |
| M5 | Media workers have no network | `SandboxSpec(network="none")` takes no lease and joins nothing | `test_sp1_isolation.py::test_media_style_jobs_have_no_network_at_all` |
| M6 | Hostile-content gate: sandbox stages run only when the account checks pass cleanly (no failure, no override); lab mode is exempt (synthetic content) | `_prepare_sandbox` (`dedicated_account`) | `tests/security/test_preflight.py` |
| M7 | Image identity and provenance | Image built from the installed commit. At build time the image's package, bytecode, metadata and dependency set are checked against the release wheel, the source and the lock. After streaming it to the account, its ID is checked against the build record and its package against the installation. The installed M8 loader is not transactional: a rejected image stays loaded and tagged (open promotion gate, step 6). B7 U13b (in the repository, not promoted) stages the image tag-free through the G1 filter and activates it by ID only after root's approval. B7 U14 (in the repository, not promoted): the runtime preflight resolves `sandbox.image` once and the runner creates every container by that ID; under the account it also requires the root-owned approval record to name that ID and the proxy container to run it. B7 U13c (in the repository, not promoted): Compose starts the proxies only through the wrapper `compose_gate.py`, by the record's ID once it is active, with a post-start check | `scripts/service-account/image_manifest.py`, `load-image.sh`, `src/brandsentinel/sandbox/preflight.py` |

### Defense in depth (not the boundary)

- `rootless_listeners` preflight: anything in the account's rootless namespace
  listening on a non-loopback address fails the network gate. The account reads
  its own `/proc/<rootless child>/net/*`; no privilege needed.
- A full TCP scan (1-65535) of every address the namespace holds, from
  `bs_sandbox` (`test_every_tcp_port_of_every_namespace_address_is_closed_to_sandboxes`).
- The direct-egress probe and the proxy-hardening checks (M4).
- Separate daemons per account: the developer cannot see or launch into the
  service runtime, and vice versa.

### Residual risks (accepted)

- A sandbox can talk to the egress proxy: that is the single intended path; the
  proxy is our hardened code (`docs/runbooks/sandbox.md`).
- The lease cannot stop someone holding the service account's credentials from
  starting a container on `bs_sandbox` *after* a job's post-start check; they
  control that runtime anyway, and the next preflight flags it.
- A future Docker that ignores `inhibit_ipv4`, or `bs_sandbox` recreated without
  it, is detected by `gateway_inhibited`, which then disables the browser stage.
- Validation runs pytest from the production install (`--group dev` in the
  venv); a separate test environment can come later.
- Carried: shared host kernel (rootless limits the blast radius), HTML parsing
  in the orchestrator, egress attributable to the host IP, SP2 (a concurrent
  `sandbox sweep` can remove a running service's containers; the lease is not an
  instance lock).

## Prerequisites

- Linux with cgroup v2 and `user@.service` delegating `cpu memory pids`
  (systemd default on Arch), and lingering enabled so that the account's user
  manager runs without a login.
- `rootlesskit`, `slirp4netns`, `newuidmap`/`newgidmap` (file capabilities or
  setuid), Docker CLI 29.9 with the compose plugin.
- At least 8 GiB free on the filesystem holding `/var/lib` (measured use: image
  ~3.8 GiB in the containerd store, `/opt/brandsentinel` ~0.5 GiB).
- The developer account: the repository at a clean commit, `uv`, its own
  rootless Docker with `brandsentinel-sandbox:local` built from that commit.
- 127.0.0.1:3129 free while `validate.sh` runs (the developer's lab stopped).
- A network with public IPv4 egress while `validate.sh` runs: the proxy tests
  reach public sites through slirp4netns, which is IPv4-only here. On an
  IPv6-only (NAT64) network they time out; `validate.sh` reports this as an
  `environment:` failure first (see the M5 residual findings, 2026-10-10).

## Sequence

`$` lines run as the developer, unprivileged. `#` lines need sudo and are run by
the operator after review. `U` is the service account's UID.

### Running a command as the service account

Every `#` step that runs something as the account uses one launch chain, written
below as `# as-account <command> [arguments]`:

```sh
$ U=$(id -u brandsentinel)          # no privilege needed
# sudo -u brandsentinel -- env -i -C /var/lib/brandsentinel \
    PATH=/usr/local/bin:/usr/bin:/bin HOME=/var/lib/brandsentinel LANG=C.UTF-8 \
    XDG_RUNTIME_DIR=/run/user/$U DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$U/bus \
    DOCKER_HOST=unix:///run/user/$U/docker.sock \
    <command> [arguments]
```

- **It replaces `systemd-run --user -M brandsentinel@`.** That command creates a
  transient unit in the account's user manager on every call. The M8 promotion and
  the isolated-copy trials stopped using it, because those units change the host
  unit inventory that the production snapshot compares.
- **sudo comes first.** sudo keeps its cached credential per terminal and session.
  Anything that changes the session before sudo (`setsid`, a new process group)
  loses it ([operational lessons](../operations/deployment.md#operational-lessons-recorded)).
  If a step needs a new session, create it after sudo, as the account.
- **`env -i` starts from an empty environment.** `BRANDSENTINEL_CONFIG`,
  `BRANDSENTINEL_DATA_DIR`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE` and
  `PYTHONSTARTUP` are therefore unset, as the production-store policy requires.
- **`-C /var/lib/brandsentinel`** gives the command a working directory the account
  owns, not the operator's.
- **The variables reach the account's runtimes.** `XDG_RUNTIME_DIR` and
  `DBUS_SESSION_BUS_ADDRESS` reach its lingering user manager (`systemctl --user`),
  and `DOCKER_HOST` reaches its rootless daemon. `setup-rootless.sh`, `load-image.sh`
  and `validate.sh` refuse to start without `XDG_RUNTIME_DIR`.
- **No user namespace (`unshare`, `bwrap`) around installed code.** Inside one,
  root-owned files appear as the overflow UID, so the production-store checks refuse
  with `anchor_unsafe`.
- **Probe the chain once** with a harmless command, `# as-account id`, before a
  sequence that depends on it.

Verification record: the M8 promotion's acceptance (P5) ran `validate.sh` this way
(*operator-reported*). No other step of this runbook is recorded through this chain yet.

This sequence is a **first installation**. Promoting a new release over an existing
installation and live store follows the gated order in the
[B7 promotion plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md):
anchor, then code, then marker, then validation. It runs in the owner's kit, not by
repeating steps 4-9.

1. Build the image from the commit and record its identity (developer):

   ```sh
   $ UBUNTU_SNAPSHOT_CACHE=<verified cache dir> PYTHON_WHEEL_CACHE=<verified wheel dir> \
       BASE_IMAGE_ARCHIVE=<verified base archive, unless the pinned base is loaded> \
       scripts/build-sandbox-image.sh
   $ uv run python scripts/service-account/image_manifest.py --profile release \
       --docker-host unix://$XDG_RUNTIME_DIR/docker.sock --source . \
       --wheel <release wheel> --expect-wheel-sha256 <image wheel sha256 printed by the build>
   ```

   The image is built with Docker's **legacy builder**, forced by the script
   (`DOCKER_BUILDKIT=0` and an empty client configuration, so no `builder` alias applies;
   B7 decision K18, option A). The script refuses the build unless its log shows the
   legacy builder's step lines, then prints `builder: legacy (observed ...)` and the
   engine version. It ignores the Dockerfile's `# syntax=` front end; a BuildKit builder
   would change the archive shape and needs its own characterization (post-B7). The
   Ubuntu packages come only from the dated, signed archive snapshot the Dockerfile names,
   read from a verified local copy of exactly the locked files, never from a network during
   the build ([Ubuntu package snapshot](sandbox.md#ubuntu-package-snapshot)), so the same
   base and snapshot select the same versions; the image is still not bit-for-bit
   reproducible.
   The build script does not record them: the release build record (U3) must keep the
   installed package list and the apt logs.
   The build script prints `wheel source: <commit>`, the image wheel's sha256 and
   `Generator: hatchling 1.32.4`, the pinned backend
   ([Reproducible wheels](../development/testing.md#reproducible-wheels)), and refuses
   any other backend. The dependency list that the build, `install.sh` and the verifier
   export comes only from the checkout's committed `uv.lock`: no `UV_*` variable or uv
   configuration file changes it, and a `pyproject.toml` in any directory above the
   checkout is refused. The wheel builds and `install.sh`'s venv and installs run with an
   allow-listed environment (`scripts/uv-clean.sh`; of uv's own variables only
   `UV_OFFLINE`, `UV_CACHE_DIR` and `UV_LINK_MODE` pass) and without any `uv.toml`.
   `install.sh` installs Python through `scripts/service-account/install-python.sh`
   (B7 U16): only the archive that the pinned uv's built-in download list names for
   `cpython-3.12.14-linux-x86_64-gnu`. No uv variable, configuration file, mirror or
   other download list can choose it. The step refuses unless `PATH` has only absolute
   entries and the `uv` it finds there resolves to a regular file with the pinned
   sha256 (uv 0.12.20). It then runs that same file and records its path and sha256 on
   `INSTALL`'s `uv:` line. Another uv version is refused; upgrading uv means changing
   the pin. For an offline install, set `UV_OFFLINE=1` and `UV_PYTHON_CACHE_DIR` to a
   private copy of the verified Python archive. That variable reaches only this step.
   Without a cache, uv downloads the built-in entry, checked against the built-in
   checksum. uv 0.12.20 lists it under `releases.astral.sh` and names
   `github.com/astral-sh/python-build-standalone` in its offline error, so any
   authorization for a re-download names both hosts.

   **What this protects, and what it does not.** `install.sh` is the trusted parent, so
   start it itself from a clean environment (the command below). It starts the Python
   step as a separate shell through `/usr/bin/env -i` with an allow-list and `/bin/sh`.

   - **Ambient uv configuration cannot choose the interpreter or the uv that runs.**
     This covers uv variables and `uv.toml` files (working directory, ancestors, user
     or system). It also covers `[tool.uv]` tables and a uv path containing `=`.
   - **The step's shell starts clean.** `SHELLOPTS`, `BASHOPTS`, `PS4`, exported shell
     functions and loader `LD_*` variables do not reach it, so they cannot change its
     decisions. Its record is printed by `/usr/bin/printf`.
   - **The shell that runs `install.sh` is part of the parent, and is not contained.**
     The same shell configuration in that shell acts on `install.sh` itself, before the
     step. It can rewrite the extracted source the step runs from, or forge `INSTALL`'s
     `uv:` line and anything else `install.sh` writes. This is a compromised parent,
     like a compromised `install.sh`, `/bin/sh` or `/usr/bin/env`. It is why
     `install.sh` must be started from a clean environment.
   - **A same-account attacker is not contained.** Someone who can write the `uv` file,
     the source tree or `/opt/brandsentinel` while the install runs is outside this
     protection. File ownership is the boundary there.
   - **Kept residuals.** `uv` could be replaced between the check and the run. An
     installation planted in `/opt/brandsentinel/python` after the check would be kept.
     Both need write access you control.

   Stop unless `wheel source` names the release commit with no
   `+ uncommitted changes` marker: the build continues on a dirty tree, and neither
   script nor verifier checks the commit. Pass the printed sha256 as
   `--expect-wheel-sha256`, not the hash of the `--wheel` file itself. The release
   wheel is the approved build of this commit, made with the same pinned command; the
   image installs its own build, so the two must be byte-identical builds, and a
   different release wheel fails with `wheel_sha256_mismatch`. `install.sh` builds
   with the same pin, so for a clean build of the same commit step 4's `wheel_sha256`
   is expected to equal it too. No tool compares that value or `INSTALL`'s commit
   with this record (the load profile reports `installed_wheel_sha256` and compares
   content); compare them by hand. Expect `"violations": []` and
   `"verdict": "ok"` (exit 0; 1 is a mismatch, 2 an incomplete check). At this point
   `binding.image_id` reads `NOT BOUND`: the result checks and identifies the image,
   it does not approve it. Keep the commit, the exact wheel file, its sha256, `image_id`,
   `manifest_sha256` and the whole result together in sealed build evidence outside
   the repository. That record identifies the artifacts; the owner's approval of
   them is a separate, recorded decision. The image ID is what later steps trust,
   and the manifest digest only identifies this measurement.

2. Create the account (home on the root filesystem, mode 0700, no login shell):

   ```sh
   # useradd --create-home --home-dir /var/lib/brandsentinel --user-group \
       --shell /usr/bin/nologin --comment "BrandSentinel service" brandsentinel
   # id brandsentinel; grep -H '^brandsentinel:' /etc/subuid /etc/subgid
   ```

   Expect a UID >= 1000, groups only `brandsentinel`, and one subordinate range
   per file that does not overlap any other account's (on the development host
   the developer has `100000:65536`; the next range is `165536:65536`).

3. Keep its user manager running without a login, and check its session:

   ```sh
   # loginctl enable-linger brandsentinel
   # U=$(id -u brandsentinel); systemctl is-active user@$U.service; ls -ld /run/user/$U
   # cat /sys/fs/cgroup/user.slice/user-$U.slice/user@$U.service/cgroup.controllers
   ```

   Expect `active`, `drwx------ brandsentinel brandsentinel /run/user/U`, and a
   controller list containing `cpu memory pids`.

4. Install the application root-owned:

   ```sh
   # install -d -o <developer> -g <developer group> -m 0755 /opt/brandsentinel
   $ /usr/bin/env -i PATH="$HOME/.local/bin:/usr/bin:/bin" HOME="$HOME" \
         /bin/sh scripts/service-account/install.sh
   # chown -R root:root /opt/brandsentinel && chmod -R go-w /opt/brandsentinel
   # find /opt/brandsentinel ! -user root | head; cat /opt/brandsentinel/INSTALL
   ```

   The clean start keeps your shell's options, exported functions and loader
   variables out of `install.sh` (see the limits under step 1). Add to the `env -i` line only
   what the install needs, for example `UV_OFFLINE`, `UV_CACHE_DIR`,
   `UV_PYTHON_CACHE_DIR`, `DOCKERD_ROOTLESS_SH` or proxy variables.
   `install.sh` refuses a dirty tree or a non-empty target and prints the commit
   it installed. Expect `find` to print nothing. It hardens the launchers, compiles
   checked-hash bytecode and runs `check_bytecode.py`, and writes `INSTALL` only after
   that passes: a tree with no `INSTALL` is incomplete and must be rebuilt from an empty
   directory. Launcher edits leave wheel `RECORD` hashes stale, which is expected. A
   uv `#!/bin/sh` trampoline, generated for a long prefix or one with spaces, fails the
   check on purpose.

5. Start the account's rootless dockerd (inside its user manager):

   ```sh
   # as-account /opt/brandsentinel/src/scripts/service-account/setup-rootless.sh
   ```

   Expect `ok:` lines for the runtime dir, not in `docker`, no rootful socket,
   subordinate ranges, delegated controllers, root-owned read-only install, and
   finally `rootless daemon: Docker 29.9.0, cgroup v2 (systemd) ...`.

6. Stage, verify, approve and activate the image, each by its ID (B7 U13b; in the
   repository, not installed in production: the installed M8 loader still loads and
   tags in one step).

   ```sh
   $ docker --host unix://$XDG_RUNTIME_DIR/docker.sock save <image_id from step 1> | \
   #   as-account /opt/brandsentinel/src/scripts/service-account/load-image.sh <image_id from step 1>
   # as-account /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/image_gate.py verify \
       --host unix:///run/user/<uid>/docker.sock --expect-id <image_id> --report <new file>
   # /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/image_gate.py approve \
       --id <image_id> --g5a-report <that file>                       # root, G5b
   # as-account /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/image_gate.py activate \
       --host unix:///run/user/<uid>/docker.sock --id <image_id>       # G5c
   ```

   (The first pipeline: the left side as the developer, the right side with sudo.
   Save by ID: a tag in the stream is refused.) The image ID must be taken from the
   sealed, approved build record of step 1; no step can tell where it came from.
   - **Stage (G1).** `load-image.sh` streams through the G1 stream filter, which owns
     `docker load` and refuses any archive that could name an image. The image arrives
     unnamed, so nothing can run it yet. It then checks that the image is present by
     its ID, gained no name, and that `:local` did not move.
   - **Verify (G5a).** The load profile of `image_manifest.py`, by ID, against the
     installed tree. Expect `"id_matches": true` and `"verdict": "ok"`. It compares the
     image's package with the installed source and package; it does not re-derive the
     dependency set, which step 1 checked and the image ID binds. The report is saved
     to a new file.
   - **Approve (G5b, root).** Writes the approval record
     `/etc/brandsentinel/image-approval.yaml` (temporary file, flush, rename, as for the
     anchor) only for an ID whose saved report is a passing load-profile result for that
     ID. Running it is the owner's approval, recorded in the sealed promotion evidence.
     `/etc/brandsentinel` must already exist (step 7 creates it).
     **The report's origin is the operator's to check, not the tool's.** `approve` checks
     the report's structure and its binding to the ID; a well-formed passing report does
     not prove that the verifier ran (the account writes it; trusted-operator model).
     Before approving, the operator confirms against the **sealed G5a evidence** that:
     the sealed transcript shows `verify` run as the account against the installed tree
     with `verdict: pass`; the report file is the one sealed, by comparing its sha256
     with the `report_sha256` that `verify` printed and the sealed manifest; and the ID
     is the one in the sealed, approved build record. After approving, the operator
     records that `approve` printed the same hash as `g5a_report_sha256`. Any difference
     is a STOP.
   - **Activate (G5c).** Only for the ID the record names. The image `:local` named
     before is kept under `brandsentinel-sandbox:held-<its 64 hex digits>`, then `:local`
     is tagged by the ID and both are re-read. Re-running it changes nothing.

   Staging, approval, restore and activation take the image lock
   (`/run/user/<uid>/brandsentinel/image.lock`, created by the account; `image_gate.py
   init-lock` recreates it after a reboot), so they never interleave. Verification works
   by ID and changes nothing eligible, so it takes none. Each prints one JSON line; exit
   0 pass, 3 refused (nothing eligible changed), 4 Docker or the filter failed, 5
   interrupted, 7 the lock was not obtained in time. U14 refuses sandbox stages, and the
   Compose wrapper refuses to start the proxies (`not_activated`), while `:local` and
   the record differ. A Docker call is never cut short by a signal (the tool finishes it,
   then stops), and every Docker CLI dies with the tool; a request already sent when the
   tool is killed may still complete in the daemon, so after a kill re-run the step
   (activation is idempotent) or re-read `:local` before anything else.

   **Every Compose call goes through the wrapper** (B7 U13c), as the account:

   ```sh
   # as-account /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/compose_gate.py \
       --host unix:///run/user/<uid>/docker.sock --stack sandbox \
       --config /opt/brandsentinel/etc/service.yaml up            # or: start, restart, recover
   # as-account /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/compose_gate.py \
       --host unix:///run/user/<uid>/docker.sock --stack lab stop  # or: down, ps, logs
   ```

   `egress-proxy`, `lab-proxy` and `lab-sandbox-proxy` take their image from the
   required variable `BS_SANDBOX_IMAGE`, so a plain `docker compose up` cannot start them.
   A start (`up`, `start`, `restart`) takes the explicit configuration, and as the
   account takes the image lock, reads the record, and requires `:local` and
   `sandbox.image` to resolve to the record's ID; it passes only that ID. Compose only
   creates (`up --no-start`); the wrapper then checks every proxy container against
   the ID and starts exactly the container IDs it checked (`start` and `restart` do not
   run Compose). A proxy container on another ID, or a missing one, refuses `start` and
   `restart` (use `up`, which recreates) and is never started by `up`. Afterwards it
   re-reads the record and removes any sandbox-image container that runs another ID
   (the run then fails: containment, after the fact). The lab's `lab-web` must be present
   and on the image its Compose file pins, or `start`/`restart` refuse. On enforced starts
   and `recover`, every process the wrapper starts holds the image lock until it ends
   (U13 P-1).

   **After an abnormal end** (a killed, interrupted or failed start), the wrapper leaves
   `/run/user/<uid>/brandsentinel/compose-<stack>.intent`. The next start, or
   `recover`, first waits until the stack has been quiet for 2 s (at most 60 s), then
   removes every proxy container not on the record's ID, before its own checks; only a
   clean end removes the marker. A failed start, or one refused by a container check,
   also leaves it, so the next start recovers first. `settle_failed`, `settle_timeout`
   or `recovery_failed` (exit 4) leave the marker: find the cause, then run `recover`
   (it writes a marker first, so a failed `recover` is retried by the next start, and it
   only removes proxy containers not on the record's ID, so it is safe at any time). A
   recovery holds the lock while it settles (at most about 61 s).

   **`recovery_anomaly`** (exit 4): recovery removed a proxy container on another image
   that had run (`recovery.anomaly` names it; `recovery.removed` gives its container ID,
   image ID and start time; `recovery.record` is the record's ID). Nothing was started,
   and every start now refuses with `review_pending` (exit 3). Find out what it ran and
   for how long: the image ID against the approval history (the previous, superseded
   image after an interrupted `up` that followed an activation is the common, benign case;
   a withdrawn or failed image is not), the account's service log for sandbox stages in
   that time (U14 refuses stages while the proxy is not on the record's ID), and whether an
   orphaned Compose process or a manual start explains it. Then run the wrapped `recover`
   for that stack, which clears the review, and start again.
   `marker: clear_failed` in a passing report means the marker stayed: the next start
   recovers again. During a busy `run`
   the sandbox stack may not settle: retry after the run. A marker the wrapper refuses
   (`marker_unsafe`, `marker_corrupt`, exit 3) is never changed by it: inspect it as the
   account. If it is the account's own file, remove it, and wait until no Compose process
   of the account is left. Then run `recover`.

   **A lock timeout** (exit 7) reports `lock_open_by`: the processes that have the lock
   open, with parent PID and command name. A waiting tool appears there too, and an
   empty list means unknown. A Compose process left from a killed wrapper keeps the
   lock, and with it every activation, restore and start, until it ends. Before ending
   anything, check that no `compose_gate.py` or `image_gate.py` of the account is alive
   (`pgrep -u <account> -f 'compose_gate.py|image_gate.py'`): a live wrapper's Compose is
   not an orphan. Then check that the holder is the account's `docker compose` and that
   its parent is no longer a wrapper (`ps -o pid,ppid,pgid,args -p <PID>`), and end its
   process group (`kill -TERM -- -<PGID>`, as the account). If it is still there after
   10 s, use `kill -KILL -- -<PGID>`. Confirm that `lock_open_by` of a retried wrapped
   action no longer lists it, then run `recover` for that stack. `stop`, `down`, `ps` and `logs` need no configuration, no record and no
   lock, so a missing or unsafe record never blocks stopping; they are still refused as
   root, with a `.env` in `docker/`, or with a missing Compose file. After a new
   activation, run the wrapped `up` so the proxy is recreated on the new ID: a proxy
   left running (`restart: unless-stopped` also restarts it with the daemon) keeps its
   creation-time ID, which U14's proxy check then refuses. Exit codes as above, plus 2
   for an unsupported action (`create`, `run`, ...).

   Also open for the real image:
   - startup hooks outside the environment (system site-packages, the standard library,
     later layers) are inventoried and hashed into the manifest but not judged;
   - the image's Entrypoint, Cmd and PATH are reported (`config`), not judged. Every
     variable of its environment is judged (a malformed environment is incomplete; a
     name set twice, any `LD_*` and any unreviewed `PYTHON*` is a mismatch), and the
     report lists the first 200 names with the total.

   Both need inspection and approval in U3.

7. Install the production anchor (B3; root, write-then-rename into a root-only
   directory, so a reader sees the old file or the new one, never part of one):

   ```sh
   # install -d -o root -g root -m 0755 /etc/brandsentinel
   # install -o root -g root -m 0644 /opt/brandsentinel/src/config/production-anchor.yaml \
       /etc/brandsentinel/.production.yaml.new
   # mv /etc/brandsentinel/.production.yaml.new /etc/brandsentinel/production.yaml
   # as-account /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/check_anchor.py /opt/brandsentinel
   ```

   Expect only `PASS` lines. No Docker is needed. From now on every store command on
   this host follows the anchor: an unsafe anchor refuses all of them, the developer's
   included.

8. Mark the production store (B3; as the account, once, before any later reinstall or
   rollback swap). The marker is an accidental-misuse signal that travels with byte
   copies; it is not an identity, and removing it is not an approved procedure:

   ```sh
   # as-account sh -c \
       'printf "brandsentinel_store: 1\nclass: production\n" > /var/lib/brandsentinel/data/.marker.new \
        && chmod 0444 /var/lib/brandsentinel/data/.marker.new \
        && mv /var/lib/brandsentinel/data/.marker.new /var/lib/brandsentinel/data/BRANDSENTINEL-STORE'
   # as-account /opt/brandsentinel/venv/bin/python -I -B \
       /opt/brandsentinel/src/scripts/service-account/check_anchor.py /opt/brandsentinel --marker
   # as-account /opt/brandsentinel/venv/bin/brandsentinel -c /opt/brandsentinel/etc/service.yaml store check
   ```

   Expect only `PASS` lines, then `store class: production (anchor path)` and
   `store check: ok`. `store check` reads metadata only: it does not open the store.

9. Validate SP1 (stop the developer's lab first, restart it after):

   ```sh
   $ uv run python -I -B scripts/service-account/compose_gate.py \
       --host unix://$XDG_RUNTIME_DIR/docker.sock --stack lab stop
   # as-account /opt/brandsentinel/src/scripts/service-account/validate.sh
   $ uv run python -I -B scripts/service-account/compose_gate.py \
       --host unix://$XDG_RUNTIME_DIR/docker.sock --stack lab --config <absolute config> start
   ```

   Expect only `PASS` lines, `sandbox check --strict` without `WARNING` or
   `FAIL`, `pytest: N tests, 0 failed, 0 errors, 0 skipped`, and
   `SP1 VALIDATION: PASS`.

## Effect on the host

Created: one account and group, its home `/var/lib/brandsentinel`, one
subordinate UID/GID range, a lingering user manager running one rootless dockerd
(about 100 MB RAM plus the egress-proxy container), `/opt/brandsentinel`, the
production anchor `/etc/brandsentinel/production.yaml` and the store marker
`/var/lib/brandsentinel/data/BRANDSENTINEL-STORE`.
Unchanged: sudoers, the `docker` group, firewall rules, the rootful daemon and
its containers, the developer's rootless runtime and data, other `/opt` entries.
The developer's lab is stopped and started around step 9 (not removed).

## Rollback

Touches only the `brandsentinel` account, `/var/lib/brandsentinel`,
`/opt/brandsentinel` and `/etc/brandsentinel`:

```sh
# as-account systemctl --user disable --now docker-rootless.service   # its daemon and containers
# loginctl disable-linger brandsentinel
# loginctl terminate-user brandsentinel                      # that user's processes only
# userdel --remove brandsentinel                              # home, mail spool, subuid/subgid lines
# grep -H '^brandsentinel:' /etc/subuid /etc/subgid || echo "subordinate ranges removed"
# test -d /var/lib/brandsentinel && rm -rf --one-file-system /var/lib/brandsentinel
# rm -rf --one-file-system /opt/brandsentinel
# rm -f /etc/brandsentinel/production.yaml && rmdir /etc/brandsentinel
```

Remove the anchor only together with the store. While a production store stays on
the host, keep the anchor: it is what classifies that store as production.

`userdel --remove` cannot always delete image layers owned by subordinate UIDs;
the `rm` after it removes what remains. Partial rollback:

- image only, back to M8 (B7 U13b, not installed in production): root runs
  `image_gate.py restore --id <M8 ID>`, then the account runs `image_gate.py activate
  --id <M8 ID>`. Both take only an ID, never a tag; activation needs the record to name
  it, and restore writes only the ID of the rollback binding
  `/etc/brandsentinel/image-rollback.yaml` (the record's exact two-line format, root's,
  0644, write-then-rename as for the anchor), which root writes from the sealed M8
  promotion record before the first activation of a new image. Without it, restore
  writes nothing. In G8's ordered rollback: stop the lab through the wrapper; restore;
  activate the M8 ID; run the B7 tree's wrapped `recover` for `sandbox` and `lab` (it
  removes every proxy container not on the M8 ID, after the stack is quiet; U13 P-1);
  then recreate the proxy from the **M8 tree's own Compose file**
  (it names `:local` and knows no wrapper), followed by a check that `bs-egress-proxy`
  runs the M8 ID (`docker container inspect --format '{{.Image}}' bs-egress-proxy`).
  That start is the only Compose start allowed outside the wrapper (plan, G8 rollback
  exception), and only after the restore and the activation of the M8 ID;
- image only, removing it: `docker image rm brandsentinel-sandbox:local` in the
  account's daemon (via `as-account docker image rm ...`), then
  `docker image prune --force` there;
- reinstall only: `rm -rf --one-file-system /opt/brandsentinel` and repeat step 4.

The developer's previous image, if replaced in step 1, stays as a dangling image
in the developer's daemon until removed with `docker image prune` there.

## Acceptance history

### Run 1, 2026-10-11: FAILED (namespace resolution defect)

Result directory on the host: `/var/lib/brandsentinel/sp1-validation-20261011T060538Z`.
Account checks and the rootless daemon passed; the environment precheck and
`rootless_listeners` failed (reporting `0.0.0.0:22`, `192.168.122.1:53`); pytest
393 passed, 3 failed.

Root cause: dockerd-rootless.sh starts RootlessKit with `--detach-netns`, which
keeps the bridges in the namespace bind-mounted at `$STATE_DIR/netns`. The SP1
code located the namespace through `child_pid` instead. On the developer's
runtime the child process happened to sit in the bridge namespace; on the
service account it sat in the host namespace (its `/proc/<pid>/net/dev` lists
`wlan0`, `virbr0`, `tailscale0`, the rootful daemon's bridges, and no `tap0`).
So under the service account:

- `rootless_listeners` examined the host's listeners (the reported failure);
- `gateway_inhibited` examined the host's addresses and passed vacuously, without
  examining the bridge namespace;
- the environment precheck and the test listener entered the child's namespace,
  which is the host's and owned by the initial user namespace, so `nsenter`
  was refused before any DNS or TCP attempt (not a network problem).

Correction: the namespace is resolved through the detached netns file (the path
slirp4netns is given), a namespace equal to the host's is refused, tables are
read through `nsenter --net=<file>` when the child is elsewhere (with the entered
namespace's identity checked), and `gateway_inhibited`/`rootless_listeners` fail
unless the examined namespace contains the sandbox network's own bridge. The
egress precheck now measures DNS (through the resolver RootlessKit gives
containers) and IPv4 separately inside that namespace. Regression tests:
`tests/unit/test_netns.py`, `tests/security/test_preflight.py`,
`tests/security/test_sp1_isolation.py` (identity, nsenter/direct agreement,
positive and negative listener controls).

Environment requirement confirmed: the proxy path is DNS through slirp4netns
plus public IPv4; slirp4netns runs without `--ipv6`, so an IPv6-only (NAT64)
network cannot serve it.

### Run 2, 2026-10-11: PASSED

Deployment: `/opt/brandsentinel` installed from commit
`31318f0a9c08577a01954c7191c9d3d3117e0c9c` (`INSTALL`: Python 3.12.14,
`uv_lock_sha256` `36a5c205…4fd4`, `dockerd_rootless_sha256` `20020363…3488`).
Full evidence stays on the host, not in Git:
`/var/lib/brandsentinel/sp1-validation-20261011T071607Z` (account-private),
copied for review to `/tmp/sp1-evidence` (`junit.xml`, `pytest.txt`,
`sandbox-check.txt`, `namespace.json`, `compose.log`, `live.txt`).

Acceptance results (the run, 2026-10-11 12:46 +05:30, as `brandsentinel`):

| Item | Result | Source |
|---|---|---|
| Account checks (not root, not in `docker`, no rootful socket, install root-owned and not writable, no override, not code owner) | all PASS | `validate.sh` output |
| `sandbox check --strict` | account ok, runtime ok, network `bs_sandbox` ok, no warnings; direct-egress probe: every attempt failed | `sandbox-check.txt` |
| Examined namespace | `net:[4026532797]` via the detached netns file of child pid 985273; host is `net:[4026531833]` | `sandbox-check.txt`, `namespace.json` |
| Sandbox bridge in that namespace | `br-275eb3622bb1` = `bs_sandbox` (id `275eb3622bb1…`); also `tap0`; no host interfaces | `namespace.json` |
| Exposed listeners in the namespace | none | `namespace.json` |
| Environment | DNS through `10.0.2.3` ok, IPv4 ok, IPv6 unavailable (slirp4netns without `--ipv6`, expected) | `namespace.json` |
| Security and real-container suites (`-m "security or docker"`) | 400 passed, 0 failed, 0 errors, 0 skipped | `junit.xml`, `pytest.txt` |

The suites include, all passed under the account: the gateway tests
(`test_sandbox_network_declares_inhibit_ipv4_and_holds_no_gateway`, the
namespace listener unreachable from `bs_sandbox` and reachable on the positive
control network, every TCP port of every namespace address closed), proxy
reachable while direct egress is not, no network for media jobs, the
single-untrusted-container tests on the real network (hand-started container and
another instance's orphan both refused) and all network-lease tests, the
namespace identity test, the positive/negative listener controls, and
`test_reading_through_nsenter_agrees_with_reading_directly`. The last one matters
because in this run the child process happened to sit inside the bridge
namespace ("read directly"), unlike Run 1; the nsenter path that Run 1's layout
needs was exercised by that test on the account.

Live configuration snapshot (2026-10-11 12:53 +05:30, after the run; `live.txt`).
This shows the deployed configuration only; it does not by itself prove the
isolation properties, which come from the tests above:

- image `brandsentinel-sandbox:local` = running egress proxy image =
  `sha256:5d908b8e2abc55a5fe3ad372f0cf813930af83139b9c2cc63109214a252eba64`,
  the image built from `31318f0` with every package file matching the commit;
- `bs_sandbox`: internal, IPv6 off, `inhibit_ipv4=true`, gateway `172.31.251.1`
  reserved;
- namespace still `net:[4026532797]` with `br-275eb3622bb1`, no exposed listeners.

Independent check of the installation (developer account, read-only): the
source under `/opt/brandsentinel/src` is byte-identical to `git archive 31318f0`;
no file under `/opt/brandsentinel` is owned by anyone but root, and none is
group- or world-writable. The previous install (`/opt/brandsentinel.prev-4280e42`)
was kept for rollback and can be removed.
