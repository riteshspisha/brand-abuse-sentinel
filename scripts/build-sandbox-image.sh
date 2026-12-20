#!/bin/sh
# Build brandsentinel-sandbox:local on the account's rootless Docker.
# Refuses a rootful endpoint: the sandbox runtime must be rootless (R50).
set -eu
cd "$(dirname "$0")/.."

DOCKER_HOST=${DOCKER_HOST:-unix://${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/docker.sock}
export DOCKER_HOST
TAG=${TAG:-brandsentinel-sandbox:local}
# The release builder for B7 is Docker's legacy builder (K18 option A): it ignores the
# Dockerfile's `# syntax=` front end and produced the characterized archive shape. Forced
# here, so installing buildx never switches builders silently. BuildKit is post-B7 work.
export DOCKER_BUILDKIT=0

if ! docker info --format '{{json .SecurityOptions}}' | grep -q 'name=rootless'; then
    echo "refusing to build: $DOCKER_HOST is not a rootless Docker endpoint" >&2
    exit 1
fi
# Offline construction (B7 U13, docs/runbooks/sandbox.md "Build inputs"): the build consumes only
# verified local inputs. The base image must already be loaded, or come from a verified archive;
# an image ID is the index digest only on the containerd image store, so any other store is refused.
if ! docker info --format '{{json .DriverStatus}}' | grep -q 'io.containerd.snapshotter.v1'; then
    echo "refusing to build: $DOCKER_HOST does not use the containerd image store" >&2
    exit 1
fi
scripts/check-disk-budget.sh

# docker/dist and the temporary directory are removed on every exit, refusals and signals
# included, and so is the unverified build's temporary tag (below): only a build that passes
# every check below is tagged $TAG.
BUILD_TMP=$(mktemp -d)
CANDIDATE=
cleanup() {
    if [ -n "$CANDIDATE" ]; then
        DOCKER_CONFIG=$BUILD_TMP docker image rm "$CANDIDATE" >/dev/null 2>&1 || true
    fi
    rm -rf "$BUILD_TMP" docker/dist
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
rm -rf docker/dist
mkdir -p docker/dist
chmod 0755 docker/dist   # COPY keeps it: readable in the image whatever the umask
# The image's Ubuntu packages come from a verified local copy of the snapshot files
# (docker/ubuntu-snapshot.lock; B7 U13), never from a network during the build. The cache is
# the operator's, filled once with `scripts/ubuntu-snapshot-cache.py fetch <dir>`. Staging
# refuses a cache that is not exactly the lock or whose chain to the InRelease files does not
# hold, before Docker runs; the Dockerfile checks the staged copy again and APT verifies the
# signatures and hashes.
if [ -z "${UBUNTU_SNAPSHOT_CACHE:-}" ]; then
    echo "refusing to build: UBUNTU_SNAPSHOT_CACHE (the verified Ubuntu snapshot cache) is not set" >&2
    exit 1
fi
python3 -I scripts/ubuntu-snapshot-cache.py stage "$UBUNTU_SNAPSHOT_CACHE" docker/dist/apt-snapshot
# Only this checkout's committed uv.lock decides the image's dependencies: no uv variable,
# configuration file or ancestor workspace can select another lock (B7 U10). No header:
# it would copy the checkout's absolute path into an image layer.
sh scripts/uv-export-locked.sh . --no-dev --extra sandbox --no-emit-project --no-header \
    --format requirements-txt --output-file docker/dist/requirements.txt >/dev/null
# The Python wheels, the build backend's included, come from a verified local cache (filled once
# with `scripts/python-wheel-cache.py fetch <dir>`), never from an index during the build.
# Staging copies exactly the pinned files and refuses unless uv, offline, finds the copy complete
# for the image's interpreter and platform and for the backend pin.
if [ -z "${PYTHON_WHEEL_CACHE:-}" ]; then
    echo "refusing to build: PYTHON_WHEEL_CACHE (the verified Python wheel cache) is not set" >&2
    exit 1
fi
WHEELS=$(python3 -I scripts/python-wheel-cache.py stage "$PYTHON_WHEEL_CACHE" docker/dist/wheels \
    docker/dist/requirements.txt)
echo "$WHEELS"
# The same pinned, hash-checked build backend as install.sh (B7 U11), so the image
# wheel and the installed wheel are byte-equal. A missing or mismatched backend fails.
# uv-clean.sh runs uv without the caller's uv, Python or backend settings (B7 U10): none
# may switch off build isolation (which would ignore the pin) or hash checks, build
# another project, put another backend on the import path, or change the timestamps.
# Offline (B7 U13): the backend comes only from the staged, hash-pinned wheels; an empty private
# cache, so nothing the account's uv cache holds can stand in.
UV_OFFLINE=1 UV_CACHE_DIR="$BUILD_TMP/uv-cache" sh scripts/uv-clean.sh build --no-config --wheel \
    --no-index --find-links docker/dist/wheels --build-constraints build-constraints.txt \
    --require-hashes --out-dir docker/dist
# The wheel equals install.sh's only when built from the same commit with no local changes.
echo "wheel source: $(git rev-parse HEAD 2>/dev/null || echo unknown)$(
    [ -z "$(git status --porcelain 2>/dev/null)" ] || echo ' + uncommitted changes (not reproducible)')"
# Record the image-path wheel before docker/dist is removed: its sha256 is the value
# image_manifest.py binds with --expect-wheel-sha256. Its backend must be the pinned one.
python3 -I -S - docker/dist build-constraints.txt <<'EOF'
import hashlib, pathlib, re, sys, zipfile
wheels = sorted(pathlib.Path(sys.argv[1]).glob("*.whl"))
if len(wheels) != 1:
    sys.exit(f"refusing: expected one wheel in {sys.argv[1]}, found {len(wheels)}")
pin = re.search(r"^hatchling==(\S+)", pathlib.Path(sys.argv[2]).read_text(), re.M)
with zipfile.ZipFile(wheels[0]) as whl:
    names = [n for n in whl.namelist() if re.fullmatch(r"[^/]+\.dist-info/WHEEL", n)]
    lines = whl.read(names[0]).decode().splitlines() if len(names) == 1 else []
generator = next((x.split(":", 1)[1].strip() for x in lines if x.startswith("Generator:")), "")
print(f"wheel {wheels[0].name} sha256 {hashlib.sha256(wheels[0].read_bytes()).hexdigest()}")
print(f"wheel Generator: {generator or '(missing)'}")
if pin is None or generator != f"hatchling {pin.group(1)}":
    sys.exit("refusing: the wheel was not built by the pinned backend")
EOF
ENGINE=$(docker version --format '{{.Server.Version}}')
if [ -z "$ENGINE" ]; then
    echo "refusing to build: the engine version is unknown" >&2
    exit 1
fi
# An empty client configuration: no `builder` alias (docker buildx install) can redirect
# `docker build` to BuildKit, and no credential helper or proxy setting applies. The base
# images are public. The log is checked for the legacy builder's own step lines, so the
# record states the builder that ran, not the one requested.
printf '{}\n' > "$BUILD_TMP/config.json"
# The base image: the Dockerfile's one FROM reference must resolve to its pinned digest before the
# build, so the builder has nothing to pull. When it is not loaded, BASE_IMAGE_ARCHIVE (a
# `docker save` of it, published read-only) is verified offline and loaded from the same open
# file (scripts/image-archive.py), then the reference is checked again. Nothing is ever pulled.
BASE=$(sed -n 's/^FROM //p' docker/Dockerfile.sandbox)
# Exactly one stage, from exactly one image: no other FROM in any spelling, and no instruction
# that names another image (COPY/ADD --from, ONBUILD).
if [ "$(grep -Eic '^[[:space:]]*from[[:space:]]' docker/Dockerfile.sandbox)" != 1 ] \
        || grep -Eiq -- '--from[= ]|^[[:space:]]*onbuild[[:space:]]' docker/Dockerfile.sandbox; then
    BASE=
fi
PIN=${BASE##*@}
case "$BASE" in
    *[!A-Za-z0-9._/:@-]* | *' '* | '' | *@sha256:*@*) BASE= ;;
esac
if [ -z "$BASE" ] || [ "$(grep -c '^FROM ' docker/Dockerfile.sandbox)" != 1 ] \
        || ! printf '%s\n' "$PIN" | grep -Eqx 'sha256:[0-9a-f]{64}'; then
    echo "refusing to build: the Dockerfile does not have exactly one digest-pinned FROM" >&2
    exit 1
fi
base_id() { DOCKER_CONFIG=$BUILD_TMP docker image inspect --format '{{.Id}}' "$BASE" 2>/dev/null || true; }
ID=$(base_id)
if [ -z "$ID" ] && [ -n "${BASE_IMAGE_ARCHIVE:-}" ]; then
    DOCKER_CONFIG=$BUILD_TMP python3 -I scripts/image-archive.py load "$BASE_IMAGE_ARCHIVE" "$BASE"
    ID=$(base_id)
fi
if [ "$ID" != "$PIN" ]; then
    echo "refusing to build: $BASE is not loaded as $PIN (got '${ID:-nothing}'); set BASE_IMAGE_ARCHIVE" >&2
    exit 1
fi
echo "build inputs: base $PIN; apt lock sha256 $(sha256sum < docker/ubuntu-snapshot.lock | cut -d' ' -f1);" \
    "python wheel list sha256 $(printf '%s\n' "$WHEELS" | sed -n 's/.*list sha256 \([0-9a-f]*\).*/\1/p')"
# RUN steps have no network (--network none): the APT step reads file: URIs and pip the staged
# wheels. The daemon's own registry access is outside that flag, so after the build the log must
# show the builder took the pinned base unchanged and no download, and the daemon must report no
# image pull since the build began.
SINCE=$(date +%s)
CANDIDATE="brandsentinel-build-unverified:$$-$SINCE"
if ! DOCKER_CONFIG=$BUILD_TMP docker build --network none --file docker/Dockerfile.sandbox --tag "$CANDIDATE" docker \
        > "$BUILD_TMP/build.log" 2>&1; then
    cat "$BUILD_TMP/build.log"
    exit 1
fi
cat "$BUILD_TMP/build.log"
# Legacy: "Step 1/N : ..." lines. BuildKit: "#N [..." progress lines. (The legacy builder's
# own deprecation notice names BuildKit, so the word itself is no signal.)
if ! grep -q '^Step 1/' "$BUILD_TMP/build.log" || grep -Eq '^#[0-9]+ \[' "$BUILD_TMP/build.log"; then
    echo "refusing the build: the log does not show the legacy builder" >&2
    exit 1
fi
echo "builder: legacy (observed; DOCKER_BUILDKIT=0, empty client configuration), engine $ENGINE"
CONSUMED=$(sed -n '/^Step 1\//{n;p;q;}' "$BUILD_TMP/build.log")
if [ "$CONSUMED" != " ---> $(printf '%s' "$PIN" | cut -c8-19)" ]; then
    echo "refusing the build: its first step did not take the pinned base image ($CONSUMED)" >&2
    exit 1
fi
if grep -Eq 'Pulling from |Pulling fs layer|Download complete|Status: Downloaded|^ *Downloading ' "$BUILD_TMP/build.log"; then
    echo "refusing the build: the log shows an image pull or a package download" >&2
    exit 1
fi
if ! PULLS=$(DOCKER_CONFIG=$BUILD_TMP docker events --since "$SINCE" --until "$(($(date +%s) + 1))" \
        --filter type=image --filter event=pull --format '{{.Actor.ID}}'); then
    echo "refusing the build: the daemon's events could not be read" >&2
    exit 1
fi
if [ -n "$PULLS" ]; then
    echo "refusing the build: the daemon pulled an image during the build: $PULLS" >&2
    exit 1
fi
echo "network: RUN steps --network none; no pull or download in the log; no daemon pull event"
# Every check passed: only now does $TAG name the new image (the EXIT trap drops the
# temporary tag).
DOCKER_CONFIG=$BUILD_TMP docker tag "$CANDIDATE" "$TAG"
rm -rf docker/dist
docker image inspect --format 'built {{.Id}} ({{.Size}} bytes)' "$TAG"
