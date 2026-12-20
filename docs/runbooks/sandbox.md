# Sandbox runtime, egress proxy and lab (M4: U23, U18, U11)

This runbook covers the isolation boundary that later browser (M7) and media (M6)
work runs inside, how to set it up on a host, how to verify it, and what it does
not protect against.

## Trust boundaries

```text
 Host, unprivileged account (production: dedicated `brandsentinel`; development: the developer)
 ┌───────────────────────────────────────────────────────────────────────────────┐
 │ brandsentinel process (trusted orchestration)                                  │
 │   netguard + static fetcher ── direct to public IPs only (M3 gate)             │
 │   sandbox runner ── docker CLI ──► rootless dockerd socket ($XDG_RUNTIME_DIR)  │
 │   lab mode: fetcher ──► 127.0.0.1:3129 (lab proxy) only                         │
 └───────────────────────────────────────────────────────────────────────────────┘
        rootless dockerd: its own user + network namespace (rootlesskit, slirp4netns)
 ┌─────────────────────────────── rootless network namespace ─────────────────────┐
 │  bs_sandbox (internal, 172.31.251.0/24)        bs_egress (172.31.252.0/24)     │
 │  ┌────────────────────┐   CONNECT / GET   ┌──────────────────────────────┐     │
 │  │ job container      │ ───────────────►  │ bs-egress-proxy  .251.2:3128 │ ──► slirp4netns ──► Internet
 │  │ (untrusted)        │                    │ netguard, pinned connects    │     (public IPs only)
 │  └────────────────────┘                    └──────────────────────────────┘     │
 │  media jobs: --network none                                                     │
 │                                                                                 │
 │  lab project:  bs_lab (internal, 172.31.250.0/24)    bs_lab_edge                │
 │  bs-lab-web .250.10 ◄── bs-lab-proxy (lab_only) ──► 127.0.0.1:3129 on the host  │
 │             ▲                                                                   │
 │             └── bs-lab-sandbox-proxy (lab_only) .250.3 / .254.2:3128 ◄── lab    │
 │                 bs_lab_sandbox (internal, inhibit_ipv4, 172.31.254.0/24)   jobs │
 └─────────────────────────────────────────────────────────────────────────────────┘
```

| Zone | Trust | Holds |
|---|---|---|
| Orchestrator process | trusted code, but parses untrusted HTML (accepted residual, plan R&D table) | SQLite store, blobs, rootless Docker socket |
| Job containers | untrusted | stdin job, one JSON document out; nothing else |
| Egress proxy container | semi-trusted (our code, untrusted input) | no credentials, no mounts (lab: read-only lab config) |
| Host session, credentials, other users' files, private network | protected | — |
| Lab sites | synthetic, offline | read-only `labsites/` |

## Threat model: how a workload could try to get out

| Route | Control | Where enforced | Proof |
|---|---|---|---|
| Direct TCP/UDP to a public IP, IPv6, STUN | `bs_sandbox` is `internal: true`: no route out | Docker network (outside the workload) | `test_docker_isolation.py::test_no_direct_route_out_of_the_sandbox_network` + positive control |
| Alternate DNS (public resolver, container default resolver) | no route; embedded DNS does not forward from internal networks | Docker network | same test (`udp dns`, `resolve default`) |
| Docker gateway / rootless host address (10.0.2.2) | internal network, `--disable-host-loopback` | Docker + rootlesskit | same test (`tcp gateway:*`, `tcp rootless host`) |
| Proxy to private, loopback, link-local, metadata, NAT64/6to4/mapped forms | netguard on every request | proxy | `test_proxy.py` (in-process, adversarial DNS), `test_docker_isolation.py` (container) |
| DNS rebinding / validate-then-connect mismatch | resolve once, connect only to the validated IP, peer re-check | proxy | `test_proxy.py::test_a_name_that_rebinds_to_private_is_never_connected_to`, `..._peer_mismatch` |
| Mixed public + private answers | refused as `dns_mixed_private` | proxy (netguard) | `test_proxy.py` |
| Redirect to a private address | browser must re-request through the proxy, which re-validates; host fetcher re-validates every hop | proxy / fetcher | `test_proxy.py`, `test_fetcher.py`, `test_lab_transport.py` |
| Host header / target mismatch, request smuggling, oversized headers | strict parsing, Host must match target, no bodies, no folding, header cap | proxy | `test_proxy.py` |
| Proxy misuse (reverse proxy, ports other than 80/443, POST) | origin-form refused, port allowlist, GET/HEAD only for absolute-form | proxy | `test_proxy.py` |
| Proxy exhaustion | connection cap, header timeout, idle and total timeouts, per-connection byte cap, container memory/CPU/PID limits | proxy + runtime | `test_proxy.py`, `test_docker_isolation.py::test_proxy_container_is_hardened` |
| Resource exhaustion by a job | memory (no swap), CPU, PIDs, wall time from outside, stdout/stderr caps | runtime + runner | `tests/integration/test_runner.py` |
| Container escape via configuration | fixed args: no mounts/devices/caps, `--read-only`, noexec tmpfs, `no-new-privileges`, default seccomp, non-root user, private IPC | runner | `test_runner_security.py`, `test_runner.py::test_container_runs_unprivileged_...` |
| Kernel escape | rootless Docker: container root maps to an unprivileged subordinate UID; no rootful socket for the app | host | preflight `rootless`, `no_rootful_docker` |
| Orphans after a crash | named + labelled containers; startup sweep before lease recovery; retry refuses while an earlier container exists | runner + orchestrator | `test_runner.py::test_restart_removes_the_orphaned_container_before_jobs_are_recovered` (AE18) |
| Lab exceptions leaking into production | lab only via `net.lab` (pinned subnet, hostname map), separate proxy instances (`lab_only`), separate data dir; production proxy has no lab hosts; lab sandboxes pinned to `bs_lab_sandbox` and refused elsewhere (M7) | config + proxy | `test_lab_transport.py`, `test_netguard.py`, `tests/lab/test_lab_sites_up.py` |

A browser's proxy setting is not part of the boundary: the network has no route
out, so a page that ignores the proxy simply fails.

## Proxy evaluation: Squid versus our own (KTD10) — decision: our own

Squid 6.14 (`ubuntu/squid:6.6-24.04_edge@sha256:8a3baed4…`) ran on 2026-10-09 in the
same rootless runtime, on `bs_sandbox` + `bs_egress` like the egress proxy, with
an ACL policy mirroring netguard (ports 80/443, GET/HEAD/CONNECT, every netguard
range in `dst` ACLs) and a controlled DNS stub on the sandbox network. A probe
container sent the same requests to Squid and to our proxy:

| Request (from a container on bs_sandbox) | Squid | Ours |
|---|---|---|
| CONNECT metadata, 10/8, 127/8, `[::1]`, `[::ffff:10.0.0.1]`, `[64:ff9b::a00:1]`, `[2002:a00:1::]`, `[::a00:1]`, `2130706433`, `0x7f.1`, port 22 | 403 | 403 |
| CONNECT example.com:443 | 200 | 200 |
| GET http://169.254.169.254/… | 403 | 403 |
| Names answering mixed public+private, private, mapped, NAT64 | 403 | 403 (in-process, `test_proxy.py`) |
| Rebinding name (public, then private on later lookups) | connects to the first answer only; the private listener got no hit | resolves once per request and connects only to the validated IP (`test_proxy.py`) |
| **GET http://example.com/ with `Host: internal.example` / `Host: 169.254.169.254`** | **200, forwarded** (also with `host_verify_strict on`) | 400 `host_mismatch` |
| POST absolute-form | 403 | 405 |
| `GET https://…` absolute-form | Squid itself opens TLS upstream (503 here) | 400 `https_requires_connect` |
| Origin-form (reverse-proxy use) | 400 | 400 |

Other observations:

- Squid silently drops ACL entries that overlap another entry, with only a warning
  in its cache log: listing `::1` together with `::/96` made it ignore `::/96`
  (the IPv4-compatible block). A Squid policy mirroring netguard can lose a range
  without failing, which is exactly the divergence risk the plan names.
- Squid needs writable log and spool paths (it cannot write `/dev/stdout` after
  dropping privileges), and its policy is a second copy of netguard's.

Squid fails the U18 acceptance test "a request whose Host header disagrees with
its target is refused", so under KTD10 the egress proxy is our own
(`src/brandsentinel/net/proxy.py`): it reuses netguard itself, so one test suite
proves the policy for the fetcher and the proxy. No Squid configuration is kept.

## Host setup

### Prerequisites check

```sh
uname -r; stat -fc %T /sys/fs/cgroup                      # cgroup2fs
cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers  # cpu memory pids
grep "^$(id -un):" /etc/subuid /etc/subgid                # a subordinate range
sysctl kernel.unprivileged_userns_clone user.max_user_namespaces
scripts/check-disk-budget.sh                              # image (~4 GiB) + build cache + margin
```

On Arch, `user@.service` already delegates `pids memory cpu` (systemd default).

### Development: rootless Docker for the developer account (completed on the dev host, 2026-10-09)

Privileged step (needs sudo):

```sh
sudo pacman -S --needed rootlesskit slirp4netns passt
# rollback: sudo pacman -Rns rootlesskit slirp4netns passt
```

Unprivileged steps. Arch does not ship `dockerd-rootless.sh`; use moby's script
pinned to the installed Docker version and reviewed before use. Do not run
`dockerd-rootless-setuptool.sh install`: it also switches the default Docker
context, which would redirect every other Docker project of the account.

```sh
mkdir -p ~/.local/bin ~/.config/systemd/user
curl -fsSL -o ~/.local/bin/dockerd-rootless.sh \
  https://raw.githubusercontent.com/moby/moby/docker-v29.9.0/contrib/dockerd-rootless.sh
sha256sum ~/.local/bin/dockerd-rootless.sh   # 200203633806081a401e60aefdf68a8fa73fc7dc80aa854c52a69d47710a3488
chmod 0755 ~/.local/bin/dockerd-rootless.sh
cat > ~/.config/systemd/user/docker-rootless.service <<'EOF'
[Unit]
Description=Rootless Docker for BrandSentinel sandboxes

[Service]
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=%h/.local/bin/dockerd-rootless.sh
ExecReload=/bin/kill -s HUP $MAINPID
TimeoutSec=0
RestartSec=2
Restart=always
StartLimitBurst=3
StartLimitInterval=60s
LimitNOFILE=infinity
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
Delegate=yes
Type=notify
NotifyAccess=all
KillMode=mixed

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now docker-rootless.service
docker --host unix://$XDG_RUNTIME_DIR/docker.sock info --format '{{.SecurityOptions}}'   # includes name=rootless
```

Rollback: `systemctl --user disable --now docker-rootless.service`, then
`rootlesskit rm -rf ~/.local/share/docker`, then remove the unit and the script.
The rootful daemon and its containers are untouched throughout.

Development config needs `runtime.allow_developer_account: true`; `status` then
warns that the account owns the code and can reach the rootful socket (when the
developer is in the `docker` group). This is not the production boundary.

### Production: dedicated account (R50) — performed 2026-10-11 (SP1)

The procedure that was used, with verification and rollback, is
`docs/runbooks/service-account.md`; its acceptance record is there too. The
sketch below is the original M4 outline, kept for context.

```sh
sudo useradd --create-home --user-group --shell /usr/bin/nologin brandsentinel
grep '^brandsentinel:' /etc/subuid /etc/subgid      # useradd allocates a range; else usermod --add-subuids
sudo loginctl enable-linger brandsentinel           # its user manager (and dockerd) runs without a login
# install the checkout or wheel somewhere brandsentinel can read but not write, e.g. /opt/brandsentinel
sudo machinectl shell brandsentinel@ /bin/bash      # then, as brandsentinel, the "Development" steps
```

The account must not be in the `docker` group, own the code, or hold other
credentials. Its data, cache and model paths live in its home. `brandsentinel run`
refuses to start as root, as the owner of the code, or with access to a rootful
socket (without the developer override).

Rollback: `sudo loginctl disable-linger brandsentinel && sudo userdel -r brandsentinel`.

## Operating

```sh
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock     # the rootless endpoint, for manual commands
python3 -I scripts/ubuntu-snapshot-cache.py fetch "$CACHE"  # once: the verified Ubuntu snapshot copy
python3 -I scripts/python-wheel-cache.py fetch "$WHEELS"    # once: the verified Python wheels
UBUNTU_SNAPSHOT_CACHE="$CACHE" PYTHON_WHEEL_CACHE="$WHEELS" \
    scripts/build-sandbox-image.sh                         # offline; refuses a rootful endpoint
CFG=$(mktemp --suffix=.yaml) && printf 'data_dir: %s/data\n' "$PWD" > "$CFG"   # explicit config, absolute data_dir
uv run python -I -B scripts/service-account/compose_gate.py --host "$DOCKER_HOST" \
    --stack sandbox --config "$CFG" up                     # the egress proxy, by image ID
brandsentinel sandbox check                                # account, runtime, network + direct-egress probe
brandsentinel sandbox sweep                                # manual orphan removal (also automatic at startup)

uv run python -I -B scripts/service-account/compose_gate.py --host "$DOCKER_HOST" \
    --stack lab --config "$CFG" up                         # the lab (offline)
brandsentinel -c config/lab.yaml analyze --fetch donate-luminafoundation.test
```

Since B7 U13c, `egress-proxy`, `lab-proxy` and `lab-sandbox-proxy` start only through
the Compose wrapper (`scripts/service-account/compose_gate.py`): their image is the
required variable `BS_SANDBOX_IMAGE`, so a plain `docker compose up` refuses to start
them. The wrapper resolves the image to its ID (on a development host, the configured
`sandbox.image`; under the service account, the approved and activated ID), passes only
that ID, and checks afterwards that each proxy runs it. `stop`, `down`, `ps` and `logs`
need no configuration: `... --stack lab stop`. Its other actions are `start`, `restart`,
`recover` (enforced stacks only) and `up --force-recreate`; anything else is refused.
Since B7 U13 P-1, `up` lets Compose only create (`up --no-start`), and `start` and
`restart` do not run Compose: the wrapper checks the containers and starts exactly those
by container ID ([residual findings](../residual-review-findings/fix-b7-u13-compose-lock-and-start.md)).

Verification:

```sh
uv run pytest -m "security and docker"     # runner, isolation and proxy suites on rootless Docker
uv run pytest tests/integration/test_runner.py
uv run pytest -m lab                       # needs the image; brings the lab up
```

The Docker suites skip (and say why) when the rootless runtime or the sandbox
image is missing; a skipped run is not a verification.

## Build inputs

Since B7 U13 (offline build inputs), `scripts/build-sandbox-image.sh` builds only from
inputs that are verified before Docker runs; nothing is acquired during the build.
Acquisition is a separate, earlier step, run once per input set and repeatable until
complete. Images have been built this way on the developer's host (2026-12-17 and
2026-12-18), not yet from a release commit.

| Input | Supplied as | Acquired by | Checked before the build |
|---|---|---|---|
| Ubuntu packages | `UBUNTU_SNAPSHOT_CACHE` (required) | `scripts/ubuntu-snapshot-cache.py fetch` | [below](#ubuntu-package-snapshot) |
| Python wheels, runtime and build backend | `PYTHON_WHEEL_CACHE` (required) | `scripts/python-wheel-cache.py fetch` | pinned hashes; completeness for the image, by uv offline |
| Base image | already loaded with its pinned ID, or `BASE_IMAGE_ARCHIVE` | `docker pull <name:tag@digest>`, then `docker save <name:tag>` | `scripts/image-archive.py` before loading; the ID after |

**Python wheels.** The pins are the requirements exported from `uv.lock` (as the build
exports them) and `build-constraints.txt`. `python-wheel-cache.py fetch <dir>` takes each
wheel URL from `uv.lock` when the lock lists the pinned hash; for the backend packages
that `uv.lock` does not list, it asks PyPI's JSON simple API for that exact name and
version and keeps only files whose sha256 is pinned (no resolution, no other version). It
skips wheels that can never install on the image (another platform, interpreter or ABI),
downloads over HTTPS only from `files.pythonhosted.org` with no redirect (with a file-size
limit the kernel enforces), keeps a file only
when its bytes have a pinned sha256, never fetches a held file again and never overwrites
a differing one. A backend package whose index entry cannot be read, or holds no pinned file,
is reported missing. `fetch-backend`, `verify-backend` and `stage-backend` do the same for
`build-constraints.txt` alone (no runtime pin is read or requested, and a backend cache holds
nothing else); `fetch` and `fetch-backend` print one record per requested file. Run one fetch at a time; after an interrupted fetch, remove its
`.*.part` files before `verify`. The cache is flat: pinned wheels of other lock versions may stay; links,
partial files, other files, and bytes whose hash is not pinned for their name and version
are refused.

`verify <dir>` and the build's `stage` decide completeness with uv itself, not with a
resolver of our own: `uv pip install --dry-run --offline --no-index --no-cache
--only-binary :all: --require-hashes --python-version 3.12 --python-platform
x86_64-manylinux_2_39`, through `scripts/uv-clean.sh` with `--no-config`, against exactly
the selected files. uv evaluates the markers for the image (a Windows-only requirement is
not required), and refuses a set in which any required package has no compatible wheel:
a hash-valid wheel for another platform, interpreter or ABI does not count. uv and pip trust
the file name, so the name is checked twice. Bytes that `uv.lock` records must carry exactly
the file name it records for them. A staged wheel's own `WHEEL` metadata must carry every tag
its file name claims, with one exception: Playwright publishes one `py3-none-any` build per
platform, renamed by file name only (its metadata still says `py3-none-any`). Such a file is
accepted only when `uv.lock` records exactly this name for exactly these bytes and the name
narrows only the platform. Any other mismatch refuses, and the backend scope makes no
exception. The runtime
requirements must resolve within the pins; the backend set must resolve to exactly the
pins. No index, find-links, cache or uv/pip configuration from the environment takes part.
`stage` copies exactly the selected files into `docker/dist/wheels`, checks the copy
again, and prints the sha256 of the staged list, which the build records.

The project wheel is then built with `uv build --no-index --find-links docker/dist/wheels`
under `UV_OFFLINE=1` and an empty private cache: the same backend pins, constraints and
hash enforcement as `install.sh` (whose build is unchanged), with only that source
selection differing. In the image, pip runs with `--isolated`, `PIP_CONFIG_FILE=/dev/null`,
`--no-index --find-links /tmp/dist/wheels --only-binary=:all: --require-hashes`.

**Base image.** The Dockerfile has exactly one `FROM` (in any spelling), pinned by digest,
and no `COPY`/`ADD --from` or `ONBUILD`. Before building,
the script requires the containerd image store (where an image's ID is its index digest)
and that `docker image inspect <name:tag@digest>` returns the pinned digest. If the image
is not loaded and `BASE_IMAGE_ARCHIVE` is set, `image-archive.py load` opens the archive
once (no link; no write permission), verifies that open file, and streams the same file
to `docker load`; the reference is then checked again. Leave `BASE_IMAGE_ARCHIVE` unset
only when the pinned base is already loaded. The archive must be `docker save
<name:tag>` of the image pulled by digest (a save by digest records no name). The verifier
accepts only the layout the engine writes: `oci-layout`, `index.json`, `manifest.json` and
`blobs/sha256/<hex>` files, each once, within count and size caps (extended tar headers
included), followed only by the end-of-archive marker and at most one record of zero
padding (no appended or concatenated data); every blob hashing to
its name and every descriptor's size matching; `index.json` naming exactly the pinned
digest under the reference's full name; exactly one linux/amd64 image manifest in the
pinned index (no variant, not an attestation), with accepted media types, its config
saying linux/amd64 with one diff ID per layer, and all its blobs present; any saved
attestation complete; no blob the pinned index does not reach; and `manifest.json`
naming that config, those layers and that name only. It shares nothing with the service
account's stream filter, which governs production image loads.

The chain from the pin to what is built: the Dockerfile pin → the archive's index digest
and content (verified) → the loaded image's ID (equal to the pin) → the builder's first
step, whose log line ` ---> <id>` must be the pin's first 12 hex digits.

**Network.** What prevents access, and what only observes it:

| Path | Prevention | Observation |
|---|---|---|
| uv, wheel completeness and project wheel | `--offline`/`UV_OFFLINE=1`, `--no-index`, explicit `--find-links`, `--no-config`, no or an empty private cache: uv has no source to contact | a missing wheel fails the build |
| `RUN` steps | `docker build --network none`: no network interface but loopback | none needed |
| The daemon's registry access | the base is present with its pinned ID before the build, so the legacy builder has nothing to pull; nothing is ever pulled by the script | the daemon's `pull` events during the build must be none (refused if they cannot be read); the log must show no pull or download lines |

The build is tagged with a temporary name; `$TAG` moves to it only after every check above
passed, so a refused build never replaces the tagged image. The daemon replays only its
recent events (a bounded buffer), so on a busy daemon the event check alone is not
conclusive ([residual findings](../residual-review-findings/feat-b7-offline-build-inputs.md)).
The daemon's own network is not removed: a daemon that pulled despite a present image
would be detected through its events, not prevented. Kernel-level isolation of uv (a
network namespace) or of a scratch daemon is not part of this script.

**Integrity at rest.** Inputs are published read-only and checked again whenever they are
used. `load` refuses an archive whose identity (device, inode, size, change and
modification times) differs after verification or after the load. That refuses a
substituted path, and detects an in-place write, which always changes the change time. A
write during the load is detected only afterwards: the build stops, but the engine may
already hold what it read, and is then trusted to have checked each blob's digest on import
(not shown by this repository). The threat model is accidents and path confusion, not the
account that owns the inputs, which can always rewrite its own files.

## Ubuntu package snapshot

The image's Ubuntu packages (`tesseract-ocr`, `tesseract-ocr-eng`, `python3-venv` and
their dependencies) come only from one dated snapshot of the Ubuntu archive
(`ARG UBUNTU_SNAPSHOT` in `docker/Dockerfile.sandbox`; B7 K19 finding 3, option C), read
from a **verified local copy** of exactly the files the build needs (B7 U13, 2026-12-04:
the snapshot service failed builds with HTTP 5xx). The build never fetches Ubuntu packages
from a network.

`docker/ubuntu-snapshot.lock` names those files in `sha256sum` format: each suite's signed
`InRelease`, the `main` and `universe` amd64 `Packages.gz` of `noble`, `noble-updates` and
`noble-security`, and the `.deb` files of the package closure (20 files, about 39 MB). The
Dockerfile pins the lock by its sha256. The operator keeps the files in a cache directory
outside Git and passes it to the build:

1. `python3 -I scripts/ubuntu-snapshot-cache.py fetch <cache dir>` acquires what is
   missing, one bounded HTTPS attempt per source per file. A file is kept only when its
   bytes have the locked sha256; a held file is never fetched again, and a differing one is
   never overwritten. An `InRelease` comes only from the snapshot; a `Packages.gz` from the
   snapshot, then `archive.ubuntu.com` by hash; a `.deb` from the snapshot, then
   `archive.ubuntu.com` or `security.ubuntu.com` at the same pool path. The source does
   not matter because only the locked bytes are accepted. Run it again until it reports
   `missing: 0`.
2. `python3 -I scripts/ubuntu-snapshot-cache.py verify <cache dir> --keyring <keyring>`
   checks the cache offline: exactly the locked files, no link, extra or partial file, and
   the chain from each `InRelease` (a good signature by the Ubuntu Archive Automatic Signing
   Key (2018), fingerprint `F6EC B376 2474 EDA9 D21B 7022 8719 20D1 991B C93C`) to each
   index and package. Without `--keyring`, everything but the signature is checked.
3. `UBUNTU_SNAPSHOT_CACHE=<cache dir> scripts/build-sandbox-image.sh` stages the copy into
   the build context (`docker/dist/apt-snapshot`, removed when the script exits), refusing before
   Docker runs if the cache is not exactly the lock or the chain does not hold.

Inside the build, the APT step:

- refuses a copy that is not exactly the pinned lock: a missing, changed, extra or
  non-regular file;
- refuses a base APT configuration that relaxes verification or sets a proxy;
- removes the base image's own sources and writes a single deb822 source,
  `file:/tmp/dist/apt-snapshot/ubuntu/<ID>/`, suites `noble noble-updates noble-security`,
  components `main universe`, signed by `/usr/share/keyrings/ubuntu-archive-keyring.gpg`.
  Signature and hash checks are APT's defaults: nothing is marked trusted, no check is
  relaxed, and no network repository remains to fall back to;
- refuses any update error (`--error-on=any`), so a suite cannot drop out silently;
- refuses any index set other than exactly this snapshot's three suites (APT names its index
  files after the configured URI);
- refuses an index dated after the snapshot, or (updates, security) more than 7 days before
  it. Ubuntu's Release files carry no `Valid-Until`, so APT alone would accept a replayed
  older signed index; the date check is what refuses one;
- refuses a package URI (from `apt-get install --print-uris`) outside the copy, then
  installs, and removes the lists and the copy.

The copy arrives with `COPY dist/`, before the `ARG`, so the APT step still directly follows
the `ARG` in the image history. Its files stay in that layer (about 39 MB, beside the wheel)
but not in the image's filesystem: the legacy builder has no build-time mount.

What the copy adds: the build no longer depends on the snapshot service being up, and a
partial acquisition is kept. What it does not change: the trust root (the base image's
Ubuntu archive keyring), the pinned snapshot and package versions, and the checks above.

What this gives: the same base image and snapshot ID select the same package versions.
What it does not: bit-for-bit reproducibility (layer timestamps, the base image's own
contents), or any security fix published after the snapshot time.

**Refresh and vulnerability review.** The snapshot is an input like the base image
digest:
- review the installed packages against Ubuntu Security Notices for noble at least once a
  month, and whenever a notice names one of them or their dependencies;
- to refresh, set `UBUNTU_SNAPSHOT` to a recent full timestamp (UTC,
  `YYYYMMDDTHHMMSSZ`, after the fixes needed, and not before the base image's `created`
  time, or the base's own package versions may be unavailable), in its own reviewed commit,
  with a new lock: download that snapshot's three `InRelease` files and its six indexes
  (by hash, as each `InRelease` lists them) over HTTPS into a new cache by hand (`fetch`
  needs the lock), resolve the closure offline (`apt-get install --print-uris` for the
  image's packages in a container of the pinned base with no network, its only source the
  new cache as a `file:` source signed by the archive keyring), run
  `scripts/ubuntu-snapshot-cache.py derive <cache> <name=version>...` with it, write the result
  to `docker/ubuntu-snapshot.lock`, pin its sha256 in the Dockerfile (`LOCK_SHA256`), then
  `fetch` and `verify --keyring`;
- a new snapshot is a material change to the archive-producing environment: build,
  recharacterize the archive and record the installed package list, then re-run the
  checks that depend on the image (U10's verifier, SP3, the filter's representative load)
  before the new image is relied on.

## Verification record (2026-10-09, development host)

Rootless Docker 29.8 (rootlesskit 3.2.0, slirp4netns 1.3.6), cgroup v2 with
`cpu memory pids` delegated (`io` and `cpuset` are not), seccomp builtin profile.
Sandbox image `brandsentinel-sandbox:local`, 3.97 GB.

| Control | Result on rootless Docker |
|---|---|
| Memory limit | 64 MiB hog killed by the kernel OOM killer (exit 137) in ~0.2 s. Docker's `OOMKilled` flag trails the exit status (seen false once in ~30 runs); the runner re-inspects before classifying |
| PID limit | fork loop stopped by `EAGAIN` after 30 children (limit 32) |
| Wall time | killed by name at 3.1 s (limit 3 s); container removed |
| stdout / stderr caps | overflow kills and removes the container in ~0.2 s |
| In-container identity | uid 1001, CapEff/CapBnd 0, NoNewPrivs 1, Seccomp 2, read-only root, noexec /tmp, only `lo` with `--network none`, no Docker socket |
| AE18 | application SIGKILLed mid-job; restart sweep removed the container before lease recovery; other instances untouched |
| Direct egress from bs_sandbox | TCP 1.1.1.1/8.8.8.8/9.9.9.9, IPv6, STUN, UDP DNS, default resolver, 169.254.169.254, 10.0.2.2: all fail. Positive control on an ordinary network: TCP connects, STUN and DNS answer |
| Gateway 172.31.251.1 | TCP refused on 22/53/80/443/2375/2376/3128/8080 (see residual risks) |
| Proxy | blocked destinations 403, Host mismatch 400, public CONNECT 200, decisions logged with the validated address; container non-root, no capabilities, read-only, limited |
| Lab | all 16 sites answer as `expected.yaml` says; cloaking differs by user agent; POST 405; host reaches the lab only via 127.0.0.1:3129; lab proxy refuses non-lab hosts; production sandboxes and proxy cannot reach the lab |

## After the security review (2026-10-10)

- The orphan sweep runs before stages exist and before lease recovery, and also
  when only non-safety checks fail (image missing); never on a non-rootless or
  unreachable endpoint. `remove()` never reports success while the daemon is down.
- Each job command runs under `timeout --signal=KILL <wall + grace + 1>s` inside the
  container, so a container orphaned by a crash ends on its own even before the
  next restart's sweep. Best effort only (a process in the container can kill it);
  verified at argument level, not by a crash-and-wait test.
- Proxy refusals carry `X-BrandSentinel-Proxy: <reason>`; in lab mode the fetcher
  records them (and refused CONNECTs) as transport outcomes, never as the site's
  response. The lab-only proxy and the lab-mode host fetcher (first hop and redirects)
  refuse other names before any DNS query.
- One client address may hold at most `proxy.max_connections_per_client` slots.
- Lab mode refuses to use `bs_sandbox` for sandboxes (its proxy reaches the
  Internet, not the lab). Since M7, lab-mode networked sandboxes (the browser)
  join only `bs_lab_sandbox`, built like `bs_sandbox`, whose only other member
  is the lab-only `bs-lab-sandbox-proxy` (no route out, no published port);
  config validation pins the network, proxy URL and container in lab mode and
  refuses them outside it. Design and proof: `docs/runbooks/browser.md`. The
  isolation suites run for both sandbox networks.

## Residual risks

- **A known dependency conflict in the image (B7 K19 finding 4, retained for B7).** The
  Playwright base image installs `virtualenv` 21.7.8 into the system site-packages
  (`/usr/local/lib/python3.12/dist-packages`) to build its own `/ms-playwright-agent`
  environment. The image's venv is created with `--system-site-packages` (a contract the
  U10 verifier models), so it sees that package, while it installs the hash-pinned
  `filelock` 4.0.12 that `tldextract` needs from `uv.lock`; `virtualenv` declares
  `filelock<4`, and pip reports the conflict at build time. BrandSentinel never imports or
  runs `virtualenv` (a unit test checks the source), and the venv's own site-packages come
  first on its path. The integrated gate checks, inside the built image (passed 2026-12-17 and
  2026-12-18), the installed
  `filelock` version and location, BrandSentinel's import paths, and `pip check`: exactly
  this one conflict is expected, and any other is a STOP. Removing
  `--system-site-packages` is post-B7 hardening (it changes the verifier's contract).
- The orchestrator parses untrusted HTML with a C-backed parser outside the
  sandbox (accepted in the plan; moving parsing into the sandbox is deferred).
- Containers share the host kernel; rootless mode limits the blast radius of an
  escape to the service account. VM isolation (gVisor/Kata) is deferred.
- The proxy reaches every public address, including the host's own public IP if
  the host has one directly attached. Behind NAT (the normal case) this is moot;
  on a host with a public address add it to a host firewall rule.
- No per-destination rate limiting; egress is attributable to the host's IP.
- The `io` cgroup controller is not delegated on the development host, so there is
  no disk-I/O throttling; the tmpfs size cap and read-only root bound disk use.
- ~~The bridge address of `bs_sandbox` (172.31.251.1) is routable from
  sandboxes into the rootless namespace.~~ Addressed by SP1, accepted under the
  service account on 2026-10-11 (`docs/runbooks/service-account.md`): `bs_sandbox` uses
  `inhibit_ipv4` with the gateway only reserved, so the namespace holds no
  address on that bridge and a wildcard listener there is unreachable (proved
  against a positive control); see `docs/runbooks/service-account.md`.
- On the development host the developer account owns the code and is in the
  `docker` group (rootful access). Only the dedicated-account setup meets R50;
  sandbox stages refuse to run hostile content under the developer override
  (lab mode excepted).
- Sandboxes on `bs_sandbox` could reach each other (inter-container traffic must
  stay on for the proxy). SP1 bounds this to one untrusted container per
  network with the runner's network lease (`docs/runbooks/service-account.md`),
  instead of relying on `stages.render: 1`.
- Tunnels go only to port 443 and their first six bytes must look like a TLS
  ClientHello (M7 review, 2026-10-29): a plain tunnel would carry a page's
  `ws://` WebSocket or a TURN relay past the GET/HEAD rule. Inside the tunnel
  the bytes are opaque (KTD10): the destination is validated, the content is not.
  This is a TLS-prefix filter, not TLS enforcement: only the first six bytes are
  checked, so a client that writes raw tunnel bytes can forge them and send
  plaintext after them (`test_proxy.py::test_the_tls_check_is_a_prefix_filter_...`).
  Chromium writes its own first bytes (a real ClientHello, `GET` for `ws://`, a
  STUN header for TURN), which a page cannot choose; forging them takes code
  execution in the container or a compromised renderer, and such code can already
  speak real TLS to an attacker's server on 443. Accepted residual (PR #12
  follow-up, low).
- A tunnel whose client half-closed stays open until the idle timeout (30 s);
  its decision is logged when it ends.
- In lab mode a lab site could forge the refusal header on a forwarded response;
  only lab sites are reachable there.
- Any local process can use the lab proxy on 127.0.0.1:3129; it reaches only lab
  hostnames.
- With a hung Docker daemon one `run` can take several minutes beyond its wall time
  (each Docker call has its own timeout); stage leases are renewed meanwhile.
