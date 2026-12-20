---
title: Offline sandbox image build from verified inputs - Plan
type: feat
date: 2026-12-14
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
---

# Offline sandbox image build from verified inputs - Plan

**Base:** the B7 U13 candidate branch. It adds `scripts/ubuntu-snapshot-cache.py`, `docker/ubuntu-snapshot.lock` and the offline APT step, which this plan extends.

**Status:** the owner approved this plan on 2026-12-14 with corrections F1-F4 (folded into KTD3, KTD6, KTD8, KTD10 and KTD11 below) and authorized offline implementation of U1-U5. U1-U5 were implemented, with corrections F6 and F7, and accepted by the owner at the development checkpoint on 2026-12-16. The backend wheels were acquired and the two backend build commands gave the same wheel offline. Runtime and image acquisition, real-daemon work (U6), SP3 and the acceptance run remain on HOLD; see Owner Decisions.

---

## Goal Capsule

- **Objective:** the sandbox image builds with no network.
  - Every external input is acquired beforehand by a separate, bounded step: the base image, the Python wheels (including the build backend) and the Ubuntu packages.
  - Each input is verified against a pin already in the repository when acquired, and verified again, offline, when the build uses it.
- **Authority:** AGENTS.md (sections 3, 6 and 7) overrides this plan.
  - The repository's pins are the only sources of identity: the Dockerfile `FROM` digest, `uv.lock`, `build-constraints.txt` and `docker/ubuntu-snapshot.lock`.
  - This plan adds no new pin for an artifact that is already pinned.
- **Stop conditions:** stop and return to the owner if
  - an input cannot be shown to equal its pin;
  - the offline build needs a file the pins do not list;
  - the project wheel's bytes change;
  - any runtime, security or dependency-version change turns out to be necessary;
  - a guard test would have to be relaxed beyond what Owner Decision 4 approves.

  Never relax a check to proceed.
- **Execution profile:** development only. Each of these is a separately authorized action (AGENTS.md section 6): acquiring inputs, building on a real daemon, and running the security gate.
- **Tail ownership:** no push, PR or merge without owner approval. Promoting a new image is a separate gated decision.

---

## Product Contract

### Summary

Today the sandbox image build fetches three things live while it builds:
- the pinned Playwright base image, from its registry;
- the pinned Python dependency set, from PyPI, inside the Dockerfile's `pip install` step;
- the pinned build backend, implicitly, through `uv build`, whenever the developer's ambient uv cache lacks it.

The Ubuntu packages already come from a verified local snapshot copy. This plan applies the same separation to the remaining inputs:
- acquisition becomes its own bounded, retryable step;
- the build consumes only verified local inputs;
- the build is checked to make no registry or index contact.

### Problem Frame

- **Failures.** Two consecutive integrated acceptance attempts of B7 U13 stopped in the build phase because of acquisition, not because of any product or security defect:
  - a PyPI read timeout while downloading a pinned wheel;
  - a DNS failure for the base-image registry's regional blob host.

  A readiness probe of one source did not cover the others.
- **Coupling.** A live build ties acceptance, and every future release build, to three external services being available at the same moment.
  - Retrying is possible.
  - But the build is not a function of local, verified inputs, so neither acceptance nor a release can show what it consumed without the network.
- **B7's release path.** The release build (B7 plan, U3) already assumes "offline, from the pinned cache". In practice it relies on the developer daemon's build cache and an ambient uv cache, which a fresh or pruned daemon does not have.

### Requirements

**Acquisition**
- R1. Each external input has an acquisition step that is separate from the build and can be re-run.
  - The wheel cache and the snapshot cache have tools. They are bounded per run and never publish bytes that do not match the pin.
  - The images are acquired by a documented operator procedure using the bound Docker engine. No repository tool is added for them. Their integrity rests on R7 verification when they are used.
- R2. The pins are the repository's existing ones:
  - the Dockerfile `FROM` index digest;
  - the `uv.lock` wheel hashes (sandbox extra, no dev);
  - the `build-constraints.txt` hashes;
  - `docker/ubuntu-snapshot.lock`.

  No dependency version changes.

**Verification at use**
- R3. The build re-verifies every input offline before Docker runs. Storage and caches are not trusted.
- R4. A missing, changed, partial or linked input refuses the build with a named message, before any image layer is built. The staged set holds exactly the required files. Extra files in a cache are ignored, never staged.

**Offline construction**
- R5. The build never pulls an image, never contacts a package index, and runs its `RUN` steps with no network. The build is checked for any sign of registry activity, and that check fails closed.
- R6. The image's runtime filesystem, configuration and security behaviour are unchanged:
  - the installed distributions are the same wheel files as an online build would install;
  - the project wheel stays byte-equal to the `install.sh` wheel.

  The image's layer bytes grow, because the dependency wheels are added in the `COPY` layer (U4).

**Image identity**
- R7. The base image the builder consumes is shown to be the pinned registry index:
  - before load, the archive's index blob hashes to the pinned digest, and its linux/amd64 manifest, config and layers hash to the digests that index names (U2);
  - after load, the `FROM` reference resolves to an image whose ID equals the pinned digest (KTD6).
- R8. The same verifier accepts the lab's pinned web image (`docker/lab.compose.yaml`), so acceptance and lab use one identity rule. The runbook verifies the lab-web archive before it is loaded.

**Operations**
- R9. Runbooks document acquisition, storage, refresh after a pin change, and cleanup. Release builds (B7 U3) use the same inputs.

### Scope Boundaries

- **In:**
  - the image build path: `docker/Dockerfile.sandbox` and `scripts/build-sandbox-image.sh`;
  - two small input tools beside `scripts/ubuntu-snapshot-cache.py`;
  - their tests and documentation.
- **Out:**
  - dependency upgrades;
  - BuildKit, which remains post-B7 work;
  - changes to `src/brandsentinel/`, the runtime image configuration, the G1 stream filter's accepted layout, the production load path, or `scripts/service-account/install.sh`;
  - a registry client, mirror, proxy or artifact service in the repository.
- **Outside the repository:** the B7 acceptance kit's changes are tracked with the kit, not here. They are its acquisition phase, its input bindings and the authorization-form semantics.

#### Deferred to Follow-Up Work

- **Base-image refresh tooling.** Automating the refresh of the base-image digest and archive is deferred. Today the refresh happens with any Playwright bump. U5 documents the manual procedure.
- **BuildKit.** A BuildKit-based build, if it ever replaces the legacy builder, changes how `FROM` resolution and the network flag behave. Its offline story needs its own review.
- **Offline `install.sh` build.** Building the production wheel in `install.sh` offline from staged backend wheels is a production-path change, so it is deferred to a later promotion.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Product change, not acceptance-kit-only.** Four alternatives were weighed.
  - **Retry inside the build** (pip retries, a pull loop) makes failure less likely. It leaves the build dependent on the network.
  - **Kit retries the build phase before acceptance starts.** This keeps acquisition failures from consuming acceptance runs. It leaves both the build and every release build network-dependent, and the kit cannot show what the build consumed.
  - **Pre-phase pull on the build daemon** removes the image download from the build. But both the acceptance scratch daemon and a fresh or pruned release daemon are created after their inputs are fixed. They must receive the image from a verified local copy, not from a registry, so this does not remove the archive path.
  - **Kit-only image pre-loading** cannot stop the Dockerfile's `pip install` from reaching PyPI. The legacy builder passes no host environment, and the Dockerfile reads no index setting.

  The decision therefore rests on two properties:
  - a build that is a function of verified local inputs, with no network;
  - a release build (B7 U3) that does not depend on a warm daemon or uv cache.

  The product change is small:
  - one Dockerfile line;
  - staging and checks in the build script;
  - two tools, one modelled on an existing tool.
- KTD2. **Lock-driven wheel cache, no resolver.**
  - **Runtime set.** For the exported sandbox requirements, `uv.lock` already records each wheel's URL, sha256 and size. The new `scripts/python-wheel-cache.py` (fetch / verify / stage) downloads exactly those URLs.
  - **Build backend.** Only two of the six packages in `build-constraints.txt` (packaging and pluggy) appear in `uv.lock`. The other four have versions and hashes but no URL. For these, fetch asks the PyPI JSON simple API (PEP 691) for exactly `name==version`, and keeps a file only when its sha256 is one of the pinned hashes.
    - This is the tool's only index contact. It happens at acquisition, never during a build.
    - It is a lookup by exact version, not a resolution.
  - **Transport.** Reuse the snapshot tool's curl invocation and its tests' transport replacement: HTTPS only, no redirects, time and speed limits, no proxy environment.
  - Neither pip's resolver nor an index is used for selection, so acquisition cannot pick anything the pins did not name.
- KTD3. **Fetch a superset; completeness is decided by uv, offline, for the image (F2).**
  - **Fetch** keeps a superset: every pinned wheel that could install on CPython 3.12, linux x86_64 glibc. It skips only wheels that can never install there (another OS or architecture, `musllinux`, PyPy, a CPython or abi3 floor above 3.12). This is a download filter, not a completeness rule.
  - **Completeness** is not "at least one pinned file per package": a hash-valid wheel for another platform, interpreter or ABI must not satisfy it. `verify` and `stage` therefore ask uv itself, offline, whether exactly the selected files install for the image: `uv pip install --dry-run --offline --no-index --no-cache --only-binary :all: --require-hashes --python-version 3.12 --python-platform x86_64-manylinux_2_39`, through `scripts/uv-clean.sh` with `--no-config`, `--find-links` over the selected files only. No resolver of our own.
    - **Markers** are evaluated by uv for the target (a Windows-only requirement is not required).
    - **ABI and platform** compatibility is uv's tag logic for that target.
    - **Runtime versus backend:** the runtime requirements must resolve within the pins; the backend set (`build-constraints.txt`) must resolve to exactly the pins.
    - **Direct URL requirements**, editable lines and any option line are refused when the pins are read; only exact, hash-pinned `name==version` requirements are accepted.
    - **Installer configuration and ambient caches** take no part: `--no-config`, `uv-clean.sh`'s environment allow-list, `--no-cache` and `--no-index`. A test offers the missing wheel through `UV_FIND_LINKS`, `PIP_FIND_LINKS`, index variables and a `uv.toml`, and the check still refuses.
    - The image's glibc (2.39, Ubuntu noble) is the platform bound; a `manylinux_2_40` wheel is refused.
  - Any required package with no compatible wheel is a refusal naming it: no sdist builds and no compilers. In the image, pip then installs offline from the same staged set with `--only-binary=:all: --require-hashes`.
- KTD4. **pip installs only staged files.**
  - The flags are `--no-index --find-links <staged dir> --require-hashes --only-binary=:all:`, with the same exported requirements file.
  - The hash set stays the lock's.
  - A missing file fails the build closed.
- KTD5. **Offline wheel build.**
  - The build script's `uv build` keeps `--build-constraints build-constraints.txt --require-hashes`. It adds `--no-index --find-links` over the staged backend wheels, with `UV_OFFLINE=1`. This is the form `tests/unit/test_uv_ambient_boundary.py` already exercises.
  - uv itself rejects a staged backend wheel that is not in the pin, which matters because the backend runs code on the host.
  - The backend pin, and so the wheel's bytes, do not change.
  - `tests/unit/test_build_backend_pin.py` requires the image path and the `install.sh` path to run the same command apart from `--python`. This change needs that guard redefined (Owner Decision 4).
- KTD6. **The builder never pulls the base image, and the build checks it did not.**
  - **Store check.** The script refuses unless the daemon reports the containerd image store, where an image ID is its index digest.
  - **Pre-check.** Before `docker build`, the `FROM` reference must resolve locally to an image whose ID equals its pinned digest.
    - If it does not resolve and `BASE_IMAGE_ARCHIVE` is given, the script verifies that archive (U2), loads it, and checks the reference again.
    - Otherwise it refuses.
  - **Consumed-ID check.** The legacy builder's first step must log ` ---> <id>` equal to the pin's first 12 hex digits: the image the builder actually took.
  - **Daemon events.** `docker events --since <build start> --until <now> --filter type=image --filter event=pull` must return nothing; if the events cannot be read, the build is refused.
  - **Log text.** The build log must show no pull or download lines (`Pulling from`, `Pulling fs layer`, `Download complete`, `Status: Downloaded`, pip `Downloading`). This is the weakest signal (F1): absence of recognized messages is not proof of no egress, so it only complements the checks above.
  - The pin stays in one place, the Dockerfile; the script reads it from there.
- KTD7. **`RUN` steps run with `--network none`.** The APT step already reads `file:` URIs, and pip reads a staged directory, so no step needs a network. The flag turns "no acquisition in `RUN` steps" from an observation into a property.
- KTD8. **Archive verification is content addressing from the pin, with its own schema.**
  - **New tool.** `scripts/image-archive.py verify <archive> <name:tag@digest>`, offline.
  - **No coupling (F4).** It imports nothing from `scripts/service-account/stream_filter.py`, the production load policy. It streams the archive once with the standard library's `tarfile`, so neither schema constrains the other, and the production policy is not duplicated.
  - **Checks:**
    - members are only `oci-layout`, `index.json`, `manifest.json`, the `blobs` and `blobs/sha256` directories, and `blobs/sha256/<64 hex>` regular files; each once (no links, devices, sparse files, other paths);
    - resource limits: member count, JSON size, total retained metadata, and archive size are capped;
    - every blob hashes to its name, and every descriptor's `size` equals its blob's length;
    - `index.json` holds exactly one descriptor:
      - its digest is the pinned one;
      - its media type is an OCI image index or a Docker manifest list;
      - its `io.containerd.image.name` annotation equals the reference's normalized name (default registry `docker.io`, `library/` for single-component names); the only other accepted annotations are `org.opencontainers.image.ref.name` (the tag) and `containerd.io/distribution.source.<registry>` (the repository), as the engine writes them;
    - the pinned index selects exactly one linux/amd64 image manifest with no variant and no attestation reference type; none or two is ambiguous and refused. Its manifest, config and layers are present, with allow-listed OCI or Docker v2 media types (no foreign or URL layers), and the config's `os`/`architecture` (no variant) and `diff_ids` count agree with that selection;
    - a saved attestation manifest must reference a manifest of the pinned index, have the empty config and in-toto layers, and be complete; another platform's manifest present in the archive is refused;
    - malformed input (truncated tar, non-JSON, duplicate keys, `NaN`, wrong layout version) is refused with a named reason;
    - `manifest.json`, if present, names exactly that config, those layers in order, and the reference;
    - the archive holds nothing beyond `oci-layout`, `index.json`, `manifest.json` and the blobs these reach.
  - **What the pre-load check adds.** The post-load ID check (KTD6) remains the final identity gate. The pre-load check adds three things:
    - it refuses before the daemon's state changes;
    - it makes a published input set verifiable without a daemon, at acquisition and at preflight;
    - it does not depend on the daemon's own digest checking during load.
  - **Same bytes, and its limit (F4).** Verify and load read the same open file descriptor (opened without following links; a regular file with no write permission): the tool verifies, rewinds and streams that descriptor to `docker load`, and compares the file's identity (device, inode, size, modification and change times) after verification and after the load. This defeats pathname substitution and detects an in-place write (any write changes the change time). It does not make the file immutable: a write during the load is detected only afterwards, when the engine may already hold what it read, and the engine's own blob-digest check on import is then relied on (an assumption, not shown here). Threat model: accidents and path confusion by a non-adversarial writer; the account owning the inputs is out of scope. A copy-then-verify alternative doubles about 1 GB of disk per use, so it is rejected.
  - **Archive sha256.** It is recorded only as integrity at rest; it proves nothing about the registry.
  - **Acquisition.** It stays an operator step with the bound Docker engine: pull by digest, tag, then save by tag. A save by `name@digest` on this engine writes no name, so a later `FROM name:tag@digest` would not resolve. The repository gains no registry client.
- KTD9. **Bounded, atomic, content-addressed caches.**
  - **Bounds.** fetch makes one attempt per file per run, with a per-file timeout and a size cap: the locked size, or the index's reported size for backend wheels. It aborts and deletes the partial file as soon as the cap is exceeded.
  - **Atomic write.**
    - Each partial file is created exclusively (`O_EXCL|O_NOFOLLOW`) under a unique `.part` name on the cache's own filesystem.
    - The hash is computed over the stream as written.
    - The file is renamed only after the hash matches.
  - **Names.** A cache filename is the URL's basename. It must match the wheel filename grammar, with no separators.
  - **Refusals.**
    - verify refuses while any `.part` exists.
    - A held file is never re-fetched or overwritten.
  - **Retry.** Retrying means running fetch again, outside any build. This is the snapshot cache's existing behaviour.
  - **Staging.** A cache may hold files from several locks. stage copies exactly the current set into a fresh private directory (0700, refusing links) and re-hashes each copy.

- KTD10. **Network guarantees, by path (F1).** Prevention, observed absence and absence of recognized messages are distinguished:

  | Path | Prevention | Observed absence | Log text only |
  |---|---|---|---|
  | Host uv: completeness check and project wheel build | `--offline`/`UV_OFFLINE=1`, `--no-index`, explicit `--find-links`, `--no-config`, no or an empty private cache: uv has no source to contact | a missing wheel fails closed | - |
  | `RUN` containers | `docker build --network none` (kernel: loopback only) | - | pip `Downloading` lines refused |
  | Daemon registry access | the base present with its pinned ID before the build; the script never pulls | consumed-ID check; no `pull` event in the daemon's events for the build window | pull lines refused |

  Not prevented: the daemon itself keeps its network, so a daemon pull despite a present image is detected, not prevented. Stronger options exist but change the host or the acceptance kit, and so are returned for approval rather than adopted: running host uv in an unprivileged user and network namespace (`unshare -rn`), and, for the acceptance scratch daemon, an unreachable registry proxy in the daemon's environment or a daemon network namespace without egress. No firewall rule, sudo, new privilege or host network change is part of this plan.
- KTD11. **Sequencing of evidence (F3).** The tools are developed and tested against synthetic fixtures (tiny wheels, synthetic OCI archives) with real uv, offline. Those tests are not wheel-equality evidence. Genuine offline wheel equality needs the six backend wheels as files; the account's uv cache holds them only as unpacked cache entries, not as wheels, so no independently verified local backend set exists. A separate, bounded acquisition GO (the six backend wheels by exact-version lookup, about 1 MB) is required before the equality evidence; the full input acquisition and U6 are separate GOs again.

### High-Level Technical Design

```mermaid
flowchart LR
  subgraph acq["Acquisition (network; separately authorized; bounded; re-runnable)"]
    A1["ubuntu-snapshot-cache.py fetch"]
    A2["python-wheel-cache.py fetch"]
    A3["docker pull by digest, tag, save by tag; image-archive.py verify"]
  end
  subgraph store["Local verified inputs (content-addressed; read-only once complete)"]
    S1[(snapshot cache)]
    S2[(wheel cache)]
    S3[(base / lab-web archives)]
  end
  subgraph build["build-sandbox-image.sh (no network)"]
    V1["verify + stage snapshot"]
    V2["verify + stage wheels"]
    V3["containerd store? FROM resolves to pinned ID? else verify archive, load, re-check"]
    B["uv build --no-index, hash-pinned backend"]
    D["docker build --network none (legacy builder)"]
    L["log check: no registry activity"]
  end
  A1 --> S1 --> V1 --> D
  A2 --> S2 --> V2 --> B --> D
  V2 --> D
  A3 --> S3 --> V3 --> D --> L
  P1["Dockerfile FROM digest"] -. pin .-> V3
  P2["uv.lock + build-constraints.txt"] -. pin .-> A2
  P2 -. pin .-> V2
  P3["ubuntu-snapshot.lock"] -. pin .-> V1
```

**Trust boundary.**
- Everything left of the local store is untrusted until verified.
- Nothing in the store is trusted at use: each verify step re-derives identity from a repository pin.

Image identity chain (R7):

```text
pinned digest (Dockerfile FROM)
  = sha256(index blob)               -- archive check (U2)
  -> linux/amd64 manifest digest     = sha256(manifest blob)
     -> config digest, layer digests = sha256(each blob)
after load: image ID of the FROM reference == pinned digest (containerd store; KTD6)
build: FROM resolves locally; step 1 logs " ---> <pin[0:12]>" (what the builder consumed);
       no daemon pull event; no pull lines in the log (KTD6, KTD10)
```

### Assumptions

- **Saved archives load by name.** The bound Docker engine uses the containerd image store. A saved-by-tag archive, loaded on another daemon, resolves `name:tag@digest` to the pinned ID; this has been shown for the lab-web image.
- **No registry contact during the build (not yet shown).** The legacy builder is assumed to resolve `FROM name:tag@digest` from a loaded archive without contacting the registry. U6 shows it. If it is wrong, KTD6's event and log checks refuse the build (detection, not prevention; KTD10).
- **Daemon events report pulls.** A registry pull by the daemon is assumed to emit an image `pull` event. U6 should confirm it on the bound engine, for example by the event of the acquisition pull itself.
- **`--network none` is honoured.** The legacy builder is assumed to honour `docker build --network none` for `RUN` steps under rootless Docker. U6 confirms it.

---

## Implementation Units

### U1. Python wheel cache tool

- **Goal:** acquire, verify and stage the pinned wheel set.
- **Requirements:** R1, R2, R3, R4.
- **Dependencies:** none.
- **Files:**
  - `scripts/python-wheel-cache.py` (new);
  - `tests/unit/test_python_wheel_cache.py` (new).
- **Approach:**
  - **Inputs:** a project directory and a cache directory. From the project it uses `uv.lock`, the exported sandbox requirements (via `scripts/uv-export-locked.sh`, markers evaluated for the image) and `build-constraints.txt`.
  - **fetch** downloads the runtime set from `uv.lock` URLs and the backend set by exact-version lookup (KTD2), filtered as KTD3 describes and written as KTD9 describes.
  - **verify** checks that:
    - every file of a pinned name and version has a pinned sha256;
    - uv, offline, finds the selected files complete for the image and the backend (KTD3);
    - no `.part` exists;
    - every entry is a regular file with a valid wheel name.
  - **stage** copies exactly the required files (runtime plus backend) into a new private directory and re-hashes each copy.
- **Patterns to follow:**
  - `scripts/ubuntu-snapshot-cache.py`: subcommands, curl transport, bounded fetch, refusal wording;
  - `tests/unit/test_ubuntu_snapshot_cache.py`: transport replacement in tests;
  - `scripts/uv-export-locked.sh`: the export.
- **Test scenarios:**
  - **Happy paths:**
    - a complete cache verifies, and stage produces exactly the required files with matching hashes;
    - several candidate files of one package are all staged;
    - a backend package absent from `uv.lock` is fetched by exact-version lookup and kept only on a pinned hash.
  - **Edge cases:**
    - a cache holding extra files from an older lock still verifies, and stage leaves them out;
    - a package whose only pinned artefact is an sdist is refused, naming the package;
    - a `musllinux`, `aarch64`, `win_amd64` or `macosx` wheel is not fetched;
    - a requirement whose marker excludes linux is not required.
  - **Error paths:** each of the following is refused with its own message:
    - a byte-changed file;
    - a missing package;
    - a symlink;
    - a leftover `.part`;
    - a file whose name matches but whose hash is not pinned;
    - a lock URL whose basename is not a wheel name or contains `..`;
    - staging into an existing directory.
  - **fetch** (transport replaced):
    - a body with the wrong hash is not kept;
    - a redirect is not followed;
    - a body larger than the cap is aborted and its `.part` deleted;
    - a timeout leaves no published file;
    - a second run skips held files.
- **Verification:** the unit tests pass offline. Verify accepting the current pins on a cache built from a complete fetch needs the acquisition GO (KTD11).

### U2. Image archive verifier

- **Goal:** prove an image archive is the pinned registry artifact.
- **Requirements:** R3, R4, R7, R8.
- **Dependencies:** none.
- **Files:**
  - `scripts/image-archive.py` (new);
  - `tests/unit/test_image_archive.py` (new).
- **Approach:**
  - Implement KTD8.
  - Standard-library streaming only; no import from `scripts/service-account/stream_filter.py` (KTD8, F4).
  - Output is a JSON report and exit 0/1.
  - A `load` subcommand verifies, then streams the same descriptor to `docker load`. The script uses it; operators verify and load lab-web with it.
- **Patterns to follow:**
  - `scripts/service-account/stream_filter.py`: strict JSON and tar members;
  - `scripts/service-account/image_common.py`: reporting.
- **Test scenarios:**
  - **Happy paths:**
    - a synthetic OCI archive whose index digest is the pinned one, with a name annotation and amd64 content, passes;
    - the same with Docker v2 manifest-list and manifest media types passes;
    - an archive for a Docker Hub short-name reference (the lab-web form) passes against a fully qualified annotation.
  - **Error paths:** each of the following is refused:
    - a blob whose bytes do not hash to its name;
    - an index digest other than the pin;
    - two descriptors in `index.json`;
    - a missing or different name annotation;
    - a missing amd64 manifest, config or layer;
    - a `manifest.json` whose config, layers or name differ;
    - an extra unreferenced blob;
    - a symlink, hardlink, absolute or `..` member;
    - duplicate JSON keys;
    - a truncated archive;
    - a writable archive given to `load`.
  - **Edge case:** platform manifests that are listed in the pinned image index blob but absent from the archive are accepted, because only amd64 is required.
- **Verification:** the unit tests pass.

### U3. Build script consumes only verified inputs

- **Goal:** `scripts/build-sandbox-image.sh` stages wheels, secures the base image without pulling, builds the project wheel offline, builds with no network and checks that it did.
- **Requirements:** R3, R4, R5, R6.
- **Dependencies:** U1, U2.
- **Files:**
  - `scripts/build-sandbox-image.sh`;
  - `tests/unit/test_builder_binding.py` (extend);
  - `tests/unit/test_build_backend_pin.py` (extend; guard per Owner Decision 4).
- **Approach:**
  - **Wheels:** require `PYTHON_WHEEL_CACHE` beside `UBUNTU_SNAPSHOT_CACHE`, and stage into `docker/dist/wheels`.
  - **Project wheel:** run `uv build` as KTD5 describes.
  - **Base image:** apply KTD6's store check and pre-check, using `BASE_IMAGE_ARCHIVE` through `image-archive.py load`.
  - **Build:** pass `--network none` to `docker build`, then apply KTD6's log check.
  - **Inputs record:** print one inputs-record line naming:
    - the base digest;
    - the snapshot lock sha256;
    - the sha256 of the staged wheel list.

    The existing legacy-builder observation, empty client config and wheel record stay unchanged.
  - **Cleanup:** extend the EXIT trap so it removes `docker/dist` as well as the build temporary directory on every exit path.
- **Test scenarios** (stub `docker` and `uv`, as the existing tests do):
  - **Happy path:** with valid caches and a resolving base:
    - the build is invoked once with `--network none`;
    - no `pull` call is made;
    - uv receives `--no-index`, the hash-pinned constraints and `UV_OFFLINE=1`.
  - **Refusals:**
    - no `PYTHON_WHEEL_CACHE`: refused before Docker runs;
    - a non-containerd store: refused;
    - base absent and no archive: refused, with no `pull` call;
    - base resolves to a different ID: refused;
    - the archive fails verification: refused, with no `load` call;
    - a build log containing a pull line: refused;
    - a tampered staged backend wheel: the stubbed uv is asked to enforce hashes, and the refusal propagates.
  - **Archive path:** the base is absent and a valid archive is given. The script loads it, re-checks, then builds.
  - **Cleanup:** a refusal after staging leaves no `docker/dist`.
- **Verification:**
  - the unit tests pass;
  - offline wheel equality holds: the image path and the `install.sh` path give the same sha256 from the same commit, equal to the previous commit's. This is recorded in `docs/development/testing.md` as the existing backend-pin evidence is, not as a stubbed test.

### U4. Dockerfile installs from the staged wheels

- **Goal:** the `pip install` step reads only `docker/dist/wheels`.
- **Requirements:** R5, R6.
- **Dependencies:** U3.
- **Files:**
  - `docker/Dockerfile.sandbox`;
  - `tests/unit/test_offline_build_inputs.py` (new; shared with U3).
- **Approach:**
  - add `--no-index --find-links /tmp/dist/wheels --only-binary=:all:` to the existing `--require-hashes` install;
  - keep the project wheel install `--no-deps`;
  - update the header comment;
  - leave the APT step, `USER`, `ENV` and `WORKDIR` unchanged.
- **Layer size:** the staged wheels enter the existing `COPY dist/` layer and stay in the image's layers after `/tmp/dist` is removed, the same as the snapshot copy. The expected growth is the staged wheel set's size, about 130 MB. U6 records the actual size difference, and the disk-budget check covers it.
- **Test scenarios** (static checks):
  - the install line carries `--no-index`, `--find-links`, `--require-hashes` and `--only-binary=:all:`;
  - no `--index-url`, `--extra-index-url` or `--trusted-host` appears anywhere;
  - the `FROM` line is still digest-pinned;
  - the runtime instructions are byte-identical to the previous revision.
- **Verification:** the unit tests pass.

### U5. Documentation

- **Goal:** operators can acquire, verify, refresh and clean the inputs; release builds use them.
- **Requirements:** R8, R9.
- **Dependencies:** U1-U4.
- **Files:**
  - `docs/runbooks/sandbox.md`: extend "Ubuntu package snapshot" into a "Build inputs" section;
  - `docs/runbooks/service-account.md`: the release build command (`docs/operations/deployment.md` names no build command);
  - `docs/development/testing.md`: offline wheel-equality evidence;
  - `docs/project/status.md`, if maturity changes;
  - `mkdocs.yml`, only if a page is added.
- **Approach:**
  - **Acquisition:** fetch for the wheel and snapshot caches. For the images: pull by digest, tag, save by tag, then `image-archive.py verify`.
  - **Lab-web:** `image-archive.py load` before the lab stack uses the image.
  - **Retry:** re-run the same command; it keeps what it already holds.
  - **Storage:** about 1.5 GB of persistent inputs (wheels about 0.2 GB, base archive about 1.1 GB, lab-web archive about 26 MB, plus the snapshot). Acquiring the base image also needs about 3.5 GB of transient room, for the unpacked image while it is saved. Neither goes inside the repository.
  - **Refresh:** after any change to `uv.lock`, `build-constraints.txt`, the `FROM` digest or the lab-web pin. This is the manual base-image refresh procedure.
  - **Cleanup:** caches can be deleted and re-acquired; nothing in the build depends on them after staging.
  - **Text:** no host paths or personal data.
- **Test expectation:** `tests/unit/test_docs.py` and the strict site build pass. No behavioural test, since this unit is documentation.

### U6. Real-daemon evidence

- **Goal:** show the assumptions on a real rootless daemon, and one complete offline build.
- **Requirements:** R5, R6, R7.
- **Dependencies:** U1-U4, plus separate owner authorization for:
  - acquisition network access;
  - a scratch daemon;
  - the build.
- **Files:** none in the repository; the evidence stays outside it (AGENTS.md section 8).
- **Approach:**
  - Acquire the inputs.
  - On a daemon without the base image, run the build script with `BASE_IMAGE_ARCHIVE`, and record:
    - no registry activity in the log;
    - the `FROM` step resolving to the pinned ID;
    - `RUN` steps under `--network none`;
    - no `Downloading` lines from pip;
    - the project wheel sha256;
    - the wheel file names pip installed, compared with the most recent online build's;
    - the image size difference.
  - For B7 U13, the acceptance run's build phase supplies this evidence; it is not repeated separately.
- **Test expectation:** none in the repository. This is runtime evidence collected under authorization.
- **Verification:** the build log and records show each listed property. Any pull or download is a STOP.

---

## Verification Contract

| Gate | When | Required |
|---|---|---|
| `uv run ruff check` | every unit | clean |
| `uv run pytest -m "not docker and not lab and not models"` | every unit | 0 failed; new tests included, run sequentially |
| `uv run pytest tests/unit/test_python_wheel_cache.py tests/unit/test_image_archive.py tests/unit/test_builder_binding.py tests/unit/test_build_backend_pin.py tests/unit/test_apt_snapshot.py tests/unit/test_uv_ambient_boundary.py tests/unit/test_offline_build_inputs.py` | U1-U4 | all pass, 0 skipped |
| `uv run pytest tests/unit/test_docs.py` and `uv run --no-project --with-requirements docs/requirements.txt mkdocs build --strict` | U5 | pass |
| Offline wheel equality: two builds, the image path and the `install.sh` path | U3, after the backend acquisition GO (KTD11) | equal sha256, also equal to the previous commit's wheel (src unchanged); stubbed tests do not count |
| `-m "docker or security"` (SP3) | before merge | 0 skipped. No `src/brandsentinel/net/` or `sandbox/` change, but SP3 exercises the image. For B7 it runs in the acceptance run's SP3 phase |
| Real-daemon evidence | U6 | as listed; owner-authorized |

## Definition of Done

- U1-U5 are complete, with their tests passing offline.
- `ce-code-review` has run at full depth, because this is a D2 change (build inputs, image identity). Findings are fixed or recorded in `docs/residual-review-findings/`.
- The SP3 gate (`-m "docker or security"`) passes with 0 skipped before merge.
- U6's properties are shown on a real daemon, or the owner records that the acceptance run's build phase stands in for them.
- No dependency version, runtime configuration or security control has changed. The project wheel's bytes are unchanged. The only guard-test change is the one Owner Decision 4 approves.
- Abandoned attempts are removed from the diff, and no input or evidence is committed.
- D9 promotion item: a new image built this way still needs the separate, gated promotion. No production action is part of this plan.

## Risks & Dependencies

| Risk | Mitigation |
|---|---|
| The legacy builder contacts the registry on `FROM` despite a local image | KTD6 log check refuses the result; U6 shows the behaviour; a pull is a STOP |
| A wheel the filter drops is one pip would prefer | The KTD3 filter drops only provably incompatible platforms; U6 compares installed wheel file names with an online build |
| A required package has no candidate wheel after a future lock update | verify refuses, naming the package; the update returns to review |
| The backend lookup's index response is wrong or hostile | Only files whose sha256 is in `build-constraints.txt` are kept; size cap; acquisition-only |
| Archive changed between verify and load | Verify and load read one descriptor; the archive has no write bits; post-load ID check (KTD8, KTD6) |
| Disk pressure during image acquisition | About 3.5 GB unpacked plus about 1.1 GB archive, transient; documented in U5; not on a tight filesystem |
| Image layers grow by the wheel set | Recorded in U6; the disk-budget check covers it |
| A cache is tampered with at rest | Every use re-verifies from the repository pins (R3); read-only publication is defence in depth only |

## Owner Decisions

Recorded 2026-12-14:

1. **Product change (KTD1): approved.**
2. **Sequencing:** stacked on the U13 candidate, so one acceptance run validates both.
3. **Acquisition network scope** (PyPI files and the backend lookup, the base-image registry, Docker Hub for lab-web): approved in principle; each execution needs its own authorization.
4. **Same-command guard redefined:** identical backend pins, constraints and hash enforcement; only `--python` (install.sh) and `--no-index --find-links docker/dist/wheels` (image path) may differ. `install.sh` unchanged.
5. **Backend exact-version lookup (KTD2): approved.** No resolution, no version change.
6. **Pre-load archive verifier (U2): kept.**
7. Acceptance-kit offline-input additions: direction approved, subject to F1 (KTD10); implemented later, in separately scoped kit work, with the kit's single-GO enforcement for non-teardown phases (teardown exempt). A fresh run starts from a new authorization template with no inherited decisions; no separate preflight authorization mechanism.

Recorded 2026-12-14 (after the first review):

8. **F6, acquisition scope:** a backend-only mode, from `build-constraints.txt` alone, so an authorization for the build backend cannot acquire runtime wheels.
9. **F7, archive end:** after the members, only the end-of-archive marker and bounded zero padding; extended tar headers are capped.

Recorded 2026-12-16: F6 and F7 accepted at the development checkpoint, with the residuals as split in `docs/residual-review-findings/feat-b7-offline-build-inputs.md` (accepted development residuals, and those open for U6 and integrated acceptance).

## Sources

- `scripts/ubuntu-snapshot-cache.py`, `docker/ubuntu-snapshot.lock` and the APT step of `docker/Dockerfile.sandbox`: the existing verified-local-input pattern and its curl transport.
- `scripts/build-sandbox-image.sh`: the legacy builder, the wheel record, the EXIT trap, and the export through `scripts/uv-export-locked.sh`.
- `uv.lock`: the URL, sha256 and size of every runtime wheel. `build-constraints.txt`: the backend pin. Four of its packages are not in `uv.lock`.
- `tests/unit/test_build_backend_pin.py`: the same-command guard between the image and `install.sh` builds.
- `scripts/service-account/stream_filter.py`: generic strict archive and JSON primitives. Its schema is specific to the locally built image.
- `tests/unit/test_uv_ambient_boundary.py`: `uv build --no-index --find-links` with hash-pinned build constraints.
- `docs/plans/2026-11-10-002-chore-b7-production-promotion-plan.md`: U3 (offline release build, pinned inputs), "Image loading and activation", I-IMG.
