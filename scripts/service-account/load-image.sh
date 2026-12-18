#!/bin/sh
# Stage the sandbox image in the service account's daemon from a stream, tag-free (G1;
# B7 U13b). The stream goes through the G1 stream filter, which owns `docker load` and
# refuses any archive that could name an image, so the staged image is unnamed and
# ineligible: nothing runs it until it is verified (G5a), approved by root (G5b) and
# activated by ID (G5c). See image_gate.py beside this script.
#
#   docker --host unix://$XDG_RUNTIME_DIR/docker.sock save <image ID> | \
#     as-account /opt/brandsentinel/src/scripts/service-account/load-image.sh sha256:<expected id>
#
# Save by ID, never by tag: a tag in the stream is refused. The expected ID must come
# from the sealed, approved build record. No temporary copy of the image is written.
# Refuses to start with less than MIN_FREE_GIB (default 8) free on the daemon's
# filesystem. (as-account: the launch chain in docs/runbooks/service-account.md)
set -eu

PREFIX=${PREFIX:-/opt/brandsentinel}
EXPECTED=${1:?usage: load-image.sh sha256:<expected image id>}
SOCK=unix://${XDG_RUNTIME_DIR:?run inside the user manager}/docker.sock
if [ ! -x "$PREFIX/venv/bin/python" ]; then
    echo "load-image: FAIL: no interpreter at $PREFIX/venv/bin/python" >&2
    exit 1
fi

exec "$PREFIX/venv/bin/python" -I -B "$(dirname "$0")/image_gate.py" stage \
    --host "$SOCK" --expect-id "$EXPECTED" --min-free-gib "${MIN_FREE_GIB:-8}"
