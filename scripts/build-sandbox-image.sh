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
scripts/check-disk-budget.sh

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
# The same pinned, hash-checked build backend as install.sh (B7 U11), so the image
# wheel and the installed wheel are byte-equal. A missing or mismatched backend fails.
# uv-clean.sh runs uv without the caller's uv, Python or backend settings (B7 U10): none
# may switch off build isolation (which would ignore the pin) or hash checks, build
# another project, put another backend on the import path, or change the timestamps.
sh scripts/uv-clean.sh build --no-config --wheel --build-constraints build-constraints.txt \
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
# Only this checkout's committed uv.lock decides the image's dependencies: no uv variable,
# configuration file or ancestor workspace can select another lock (B7 U10). No header:
# it would copy the checkout's absolute path into an image layer.
sh scripts/uv-export-locked.sh . --no-dev --extra sandbox --no-emit-project --no-header \
    --format requirements-txt --output-file docker/dist/requirements.txt >/dev/null
ENGINE=$(docker version --format '{{.Server.Version}}')
if [ -z "$ENGINE" ]; then
    echo "refusing to build: the engine version is unknown" >&2
    exit 1
fi
# An empty client configuration: no `builder` alias (docker buildx install) can redirect
# `docker build` to BuildKit, and no credential helper or proxy setting applies. The base
# images are public. The log is checked for the legacy builder's own step lines, so the
# record states the builder that ran, not the one requested.
BUILD_TMP=$(mktemp -d)
trap 'rm -rf "$BUILD_TMP"' EXIT
printf '{}\n' > "$BUILD_TMP/config.json"
if ! DOCKER_CONFIG=$BUILD_TMP docker build --file docker/Dockerfile.sandbox --tag "$TAG" docker \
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
rm -rf docker/dist
docker image inspect --format 'built {{.Id}} ({{.Size}} bytes)' "$TAG"
