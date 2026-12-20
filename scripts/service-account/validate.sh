#!/bin/sh
# SP1 acceptance under the dedicated service account.
#
#   # as-account /opt/brandsentinel/src/scripts/service-account/validate.sh
#
# (the launch chain in docs/runbooks/service-account.md, "Running a command as the
# service account": sudo first, an empty environment plus XDG_RUNTIME_DIR, the D-Bus
# address and DOCKER_HOST)
#
# 0. the install completed, and its bytecode and launchers verify (check_bytecode.py);
#    the production anchor and the store marker verify (check_anchor.py, B3);
# 1. account: not root, not in `docker`, no rootful socket, cannot modify the
#    installed application, config without the developer override;
# 2. the production sandbox stack on the account's own rootless daemon, started through
#    the Compose wrapper by the approval record's image ID (compose_gate.py, B7 U13c);
# 3. `brandsentinel sandbox check --strict` (no failures, no warnings);
# 4. every security and real-container suite (`-m "security or docker"`), with
#    any skipped test counted as a failure.
#
# Needs 127.0.0.1:3129 free (the lab proxy's published port): stop any other
# account's lab first. Needs public IPv4 egress (checked first). The account's lab is
# stopped again at the end, through the wrapper (a failed stop is a FAIL); its sandbox
# stack keeps running. Every Compose call goes through the wrapper, including the test
# suites' (tests/docker_support.py). Results: stdout and ~/sp1-validation-<time>/.
set -u

PREFIX=${PREFIX:-/opt/brandsentinel}
ACCOUNT=${SP1_ACCOUNT:-brandsentinel}
SOCK=unix://${XDG_RUNTIME_DIR:?run inside the user manager}/docker.sock
OUT=$HOME/sp1-validation-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT"
FAILED=0
GATE=$PREFIX/src/scripts/service-account/compose_gate.py
compose_gate() { "$PREFIX/venv/bin/python" -I -B "$GATE" --host "$SOCK" "$@"; }
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILED=1; }
check() { desc=$1; shift; if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi; }
not() { ! "$@"; }

echo "== SP1 validation as $(id -un) (uid $(id -u)), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "== install: $(tr '\n' ' ' < "$PREFIX/INSTALL")"

echo "== 0. installation completeness, bytecode and launchers"
check "install record present (the install completed)" test -f "$PREFIX/INSTALL"
"$PREFIX/venv/bin/python" -I -B -S "$PREFIX/src/scripts/service-account/check_bytecode.py" "$PREFIX" \
    >"$OUT/bytecode.txt" 2>&1
BYTECODE_STATUS=$?
cat "$OUT/bytecode.txt"
if [ "$BYTECODE_STATUS" -eq 0 ]; then
    pass "bytecode and launchers verified"
else
    fail "bytecode and launchers (check_bytecode.py exit $BYTECODE_STATUS, report in $OUT/bytecode.txt)"
fi

echo "== 0b. production anchor and store marker (B3)"
"$PREFIX/venv/bin/python" -I -B "$PREFIX/src/scripts/service-account/check_anchor.py" "$PREFIX" --marker \
    >"$OUT/anchor.txt" 2>&1
ANCHOR_STATUS=$?
cat "$OUT/anchor.txt"
if [ "$ANCHOR_STATUS" -eq 0 ]; then
    pass "production anchor and store marker verified"
else
    fail "production anchor and store marker (check_anchor.py exit $ANCHOR_STATUS, report in $OUT/anchor.txt)"
fi

echo "== 1. account"
check "running as $ACCOUNT" test "$(id -un)" = "$ACCOUNT"
check "not root" test "$(id -u)" -ne 0
check "not in the docker group ($(id -nG))" not sh -c 'id -nG | tr " " "\n" | grep -qx docker'
for s in /run/docker.sock /var/run/docker.sock; do
    check "cannot open rootful socket $s" not sh -c "test -r $s && test -w $s"
done
check "rootful daemon refuses this account" not docker --host unix:///run/docker.sock info
check "$PREFIX owned by root" test "$(stat -c %U "$PREFIX")" = root
WRITABLE=$(find "$PREFIX" -writable 2>/dev/null | head -5)
check "nothing under $PREFIX is writable (${WRITABLE:-none})" test -z "$WRITABLE"
check "cannot create files in $PREFIX/src" not touch "$PREFIX/src/.sp1-write-test"
check "service config has no developer override" "$PREFIX/venv/bin/python" -c "
import sys, yaml
data = yaml.safe_load(open('$PREFIX/etc/service.yaml')) or {}
sys.exit(1 if (data.get('runtime') or {}).get('allow_developer_account') else 0)"
check "code owner is not this account" \
    test "$(stat -c %u "$("$PREFIX/venv/bin/python" -c 'import brandsentinel,os;print(os.path.dirname(brandsentinel.__file__))')")" != "$(id -u)"

echo "== 2. sandbox stack on $SOCK"
check "daemon is rootless" sh -c "docker --host $SOCK info --format '{{json .SecurityOptions}}' | grep -q name=rootless"
# Environment, not security: the egress proxy needs DNS (through the resolver
# RootlessKit gives containers) and public IPv4 from the rootless bridge
# namespace; slirp4netns is IPv4-only here, so an IPv6-only (NAT64) network
# fails both (M5 residual findings, 2026-10-10). Measured inside the namespace
# the preflight resolves (RootlessKit's detached netns file), never the host's.
"$PREFIX/venv/bin/python" -m brandsentinel.sandbox.netns --egress >"$OUT/namespace.json" 2>&1
cat "$OUT/namespace.json"
check "rootless bridge namespace resolved (not the host's)" \
    "$PREFIX/venv/bin/python" -c "import json,sys; sys.exit('error' in json.load(open('$OUT/namespace.json')))"
check "environment: DNS through the containers' resolver" \
    "$PREFIX/venv/bin/python" -c "import json,sys; sys.exit(json.load(open('$OUT/namespace.json')).get('egress',{}).get('dns')!='ok')"
check "environment: IPv4 egress from the bridge namespace" \
    "$PREFIX/venv/bin/python" -c "import json,sys; sys.exit(json.load(open('$OUT/namespace.json')).get('egress',{}).get('tcp4')!='ok')"
cd "$PREFIX/src" || exit 2
if compose_gate --stack sandbox --config "$PREFIX/etc/service.yaml" up >"$OUT/compose.log" 2>&1; then
    pass "sandbox stack up through the wrapper, by the approved ID ($(tail -1 "$OUT/compose.log"))"
else
    fail "sandbox stack up through the wrapper (see $OUT/compose.log)"
fi
docker --host "$SOCK" network inspect bs_sandbox \
    --format 'bs_sandbox: internal={{.Internal}} options={{json .Options}} ipam={{json .IPAM.Config}}'
if ss -ltnH 'sport = :3129' | grep -q .; then
    fail "127.0.0.1:3129 is in use (stop the other account's lab: compose_gate.py --stack lab stop)"
fi

echo "== 3. sandbox check --strict"
"$PREFIX/venv/bin/brandsentinel" -c "$PREFIX/etc/service.yaml" sandbox check --strict \
    2>&1 | tee "$OUT/sandbox-check.txt"
check "sandbox check --strict" sh -c \
    "'$PREFIX/venv/bin/brandsentinel' -c '$PREFIX/etc/service.yaml' sandbox check --strict"

echo "== 4. security and real-container suites"
PYTHONDONTWRITEBYTECODE=1 DOCKER_HOST=$SOCK "$PREFIX/venv/bin/python" -m pytest \
    -p no:cacheprovider -m "security or docker" -rs -q \
    --junitxml="$OUT/junit.xml" tests 2>&1 | tee "$OUT/pytest.txt" | tail -25
"$PREFIX/venv/bin/python" - "$OUT/junit.xml" <<'EOF' || FAILED=1
import sys, xml.etree.ElementTree as ET
s = ET.parse(sys.argv[1]).getroot()
s = s if s.tag == "testsuite" else s.find("testsuite")
n, f, e, k = (int(s.get(a, 0)) for a in ("tests", "failures", "errors", "skipped"))
print(f"{'PASS' if f + e + k == 0 and n else 'FAIL'}  pytest: {n} tests, {f} failed, {e} errors, {k} skipped")
sys.exit(0 if f + e + k == 0 and n else 1)
EOF

if compose_gate --stack lab stop >"$OUT/lab-stop.log" 2>&1; then
    pass "lab stopped through the wrapper"
else
    fail "lab stop through the wrapper (see $OUT/lab-stop.log)"
fi

echo "== results in $OUT"
if [ "$FAILED" -eq 0 ]; then echo "SP1 VALIDATION: PASS"; else echo "SP1 VALIDATION: FAIL"; fi
exit "$FAILED"
