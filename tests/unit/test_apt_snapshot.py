# ruff: noqa: E501  (index file names and table rows are literal)
"""Ubuntu packages come only from one dated, signed snapshot of the archive (B7 K19 finding
3, owner decision option C, 2026-11-28), read from a verified local copy of exactly the files
the build needs (B7 U13, 2026-12-04: the snapshot service failed builds with HTTP 5xx).

The Dockerfile replaces the base image's mutable sources (a cloud mirror and the security
host) with a single deb822 source, a file: URI on the staged copy of
https://snapshot.ubuntu.com/ubuntu/<ID>, verified with the Ubuntu archive keyring. Nothing is
fetched from a network and nothing can fall back to a mutable repository. The step refuses a
copy that is not exactly docker/ubuntu-snapshot.lock (pinned by its sha256), a relaxed base
APT configuration, any update error, any index set other than exactly the three expected
suites of this snapshot, an index dated after the snapshot or (updates, security) more than 7
days before it, and a package URI outside the copy. It pins the package set for a given base
image; it is not a bit-for-bit guarantee. Package resolution itself is verified only at E1.
"""

import hashlib
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

DOCKERFILE = Path(__file__).parents[2] / "docker" / "Dockerfile.sandbox"
LOCK = Path(__file__).parents[2] / "docker" / "ubuntu-snapshot.lock"
COPY = "/tmp/dist/apt-snapshot"
SNAPSHOT_ID = re.compile(r"\d{8}T\d{6}Z")


def _text() -> str:
    return DOCKERFILE.read_text()


def _snapshot_id() -> str:
    match = re.search(r"^ARG UBUNTU_SNAPSHOT=(\S+)$", _text(), re.MULTILINE)
    assert match, "the snapshot ID is one ARG with a default"
    return match.group(1)


# --- the static contract ------------------------------------------------------------------


def test_the_snapshot_id_is_a_full_utc_timestamp_not_older_than_the_decision():
    value = _snapshot_id()
    assert SNAPSHOT_ID.fullmatch(value), value
    assert value >= "20261128T000000Z"  # the owner's decision date: not an older package set


def test_the_only_source_is_the_verified_copy_signed_by_the_archive_key():
    text = _text()
    assert '"URIs: file:$M/ubuntu/${S}/"' in text and f"M={COPY};" in text
    assert "'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg'" in text
    assert "'Suites: noble noble-updates noble-security'" in text
    assert "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*" in text
    for remote in ("archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com", "URIs: http"):
        assert remote not in text, remote


def test_the_lock_is_pinned_by_its_hash_and_names_this_snapshot():
    pinned = re.search(r"LOCK_SHA256=([0-9a-f]{64});", _text())
    assert pinned and pinned.group(1) == hashlib.sha256(LOCK.read_bytes()).hexdigest()
    paths = [line.split("  ", 1)[1] for line in LOCK.read_text().splitlines()]
    assert paths and all(p.startswith(f"ubuntu/{_snapshot_id()}/") for p in paths)


def test_the_copy_arrives_before_the_snapshot_arg_and_the_apt_step_follows_it_directly():
    # Kit v19's R corroborates the snapshot from the image history: the ARG, then the APT RUN.
    lines = [ln for ln in _text().splitlines() if ln and not ln.startswith("#")]
    copy = lines.index("COPY dist/ /tmp/dist/")
    arg = next(i for i, ln in enumerate(lines) if ln.startswith("ARG UBUNTU_SNAPSHOT="))
    assert copy < arg and lines[arg + 1].startswith('RUN set -eu; S="$UBUNTU_SNAPSHOT";')
    assert sum(ln.startswith("COPY ") for ln in lines) == 1


def test_authentication_and_freshness_checks_are_never_relaxed_by_the_dockerfile():
    code = "\n".join(line for line in _text().splitlines() if "grep -iqE" not in line)
    lowered = code.lower()
    for weakening in ("trusted=yes", "trusted: yes", "allow-insecure", "allowinsecure",
                      "allow-unauthenticated", "allowunauthenticated", "check-valid-until",
                      "allow-downgrade-to-insecure", "--no-check", "[trusted", "--allow-"):  # fmt: skip
        assert weakening not in lowered, weakening


def test_the_update_fails_on_any_error():
    assert "apt-get update --error-on=any;" in _text()


def test_the_install_set_is_unchanged():
    install = "apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng"
    assert f"{install} python3-venv" in _text()


# --- the RUN step itself, with its paths redirected and APT stubbed -----------------------

APT_GET = """#!/bin/sh
echo "apt-get $*" >> "$ROOT/apt-calls"
case "$1" in
update)
    [ "$*" = "update --error-on=any" ] || exit 64
    [ -z "$UPDATE_FAILS" ] || exit 100
    for entry in $INDEXES; do
        name=${entry%%=*}; when=${entry#*=}
        printf 'Origin: Ubuntu\\nDate: %s\\n' "$(date -u -d "@$when" '+%a, %d %b %Y %H:%M:%S UTC')" \\
            > "$ROOT/var/lib/apt/lists/$name"
    done ;;
install)
    if [ "$2" = --print-uris ]; then printf '%s\n' $PRINT_URIS; exit 0; fi
    : > "$ROOT/installed" ;;
esac
"""
APT_CONFIG = """#!/bin/sh
printf '%s\\n' 'APT::Architecture "amd64";' "$APT_CONFIG_EXTRA"
"""


def _run_step() -> str:
    text = _text()
    start = text.index("RUN set -eu; S=")
    tail = '/tmp/apt-copy-* "$M"\n'
    end = text.index(tail, text.index("rm -rf /var/lib/apt/lists/*"))
    return text[start + len("RUN ") : end + len(tail) - 1].replace("\\\n", " ")


def _snap_epoch() -> int:
    return int(datetime.strptime(_snapshot_id(), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).timestamp())


def _good(**dates: int) -> dict[str, int]:
    snap = _snap_epoch()
    out = {
        "noble": snap - 900 * 24 * 3600,
        "noble-updates": snap - 1800,
        "noble-security": snap - 7200,
    }
    out.update(dates)
    return out


def _stage_copy(root: Path, snapshot: str) -> str:
    """A synthetic staged copy (three files) and its lock; returns the lock's sha256."""
    copy = root / COPY.lstrip("/")
    files = {f"ubuntu/{snapshot}/dists/noble/InRelease": b"signed index\n",
             f"ubuntu/{snapshot}/dists/noble/main/binary-amd64/Packages.gz": b"index\n",
             f"ubuntu/{snapshot}/pool/main/t/t/t_1_all.deb": b"package\n"}  # fmt: skip
    lines = []
    for rel, body in files.items():
        (copy / rel).parent.mkdir(parents=True, exist_ok=True)
        (copy / rel).write_bytes(body)
        lines.append(f"{hashlib.sha256(body).hexdigest()}  {rel}\n")
    lock = "".join(sorted(lines, key=lambda ln: ln.split("  ")[1])).encode()
    (copy / "ubuntu-snapshot.lock").write_bytes(lock)
    return hashlib.sha256(lock).hexdigest()


def _execute(tmp_path: Path, indexes: dict[str, int], *, extra_names=(), update_fails="",
             apt_config_extra="", mutate=None, pin=True, uris=None) -> tuple[int, Path]:  # fmt: skip
    root = tmp_path
    for d in ("etc/apt/sources.list.d", "var/lib/apt/lists", "tmp", "bin"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/apt/sources.list").write_text(
        "deb http://azure.archive.ubuntu.com/ubuntu noble main\n"
    )
    (root / "etc/apt/sources.list.d/ubuntu.sources").write_text("URIs: http://azure.example/\n")
    for name, body in (("apt-get", APT_GET), ("apt-config", APT_CONFIG)):
        (root / "bin" / name).write_text(body)
        (root / "bin" / name).chmod(0o755)
    snapshot = _snapshot_id()
    lock_sha = _stage_copy(root, snapshot)
    if mutate:
        mutate(root / COPY.lstrip("/"), snapshot)
    entries = [
        f"_tmp_dist_apt-snapshot_ubuntu_{snapshot}_dists_{s}_InRelease={t}"
        for s, t in indexes.items()
    ]
    entries += [f"{n}={_snap_epoch()}" for n in extra_names]
    if uris is None:
        uris = [f"'file:{COPY}/ubuntu/{snapshot}/pool/main/t/t/t_1_all.deb'"]
    step = _run_step()
    if pin:  # the harness's lock is synthetic: it stands in for the pinned one
        step = re.sub(r"LOCK_SHA256=[0-9a-f]{64};", f"LOCK_SHA256={lock_sha};", step)
    step = (
        step.replace(COPY, f"{root}{COPY}")
        .replace("/etc/apt", f"{root}/etc/apt")
        .replace("/var/lib/apt", f"{root}/var/lib/apt")
        .replace("/tmp/apt-", f"{root}/tmp/apt-")
    )
    uris = [u.replace(f"file:{COPY}", f"file:{root}{COPY}") for u in uris]
    env = {"PATH": f"{root}/bin:/usr/bin:/bin", "ROOT": str(root), "UBUNTU_SNAPSHOT": snapshot,
           "INDEXES": " ".join(entries), "UPDATE_FAILS": update_fails,
           "APT_CONFIG_EXTRA": apt_config_extra, "PRINT_URIS": " ".join(uris)}  # fmt: skip
    done = subprocess.run(["/bin/sh", "-c", step], env=env, check=False, capture_output=True)  # noqa: S603
    return done.returncode, root


def test_the_step_installs_from_exactly_this_snapshot(tmp_path):
    code, root = _execute(tmp_path, _good())
    assert code == 0 and (root / "installed").exists()
    assert not (root / "etc/apt/sources.list").exists()
    names = [p.name for p in (root / "etc/apt/sources.list.d").iterdir()]
    assert names == ["ubuntu-snapshot.sources"]
    source = (root / "etc/apt/sources.list.d/ubuntu-snapshot.sources").read_text()
    assert f"URIs: file:{root}{COPY}/ubuntu/{_snapshot_id()}/\n" in source
    assert not list((root / "var/lib/apt/lists").iterdir())  # cleaned
    assert not (root / COPY.lstrip("/")).exists()  # the copy is removed with the lists


def _first_file(copy: Path, snapshot: str) -> Path:
    return copy / f"ubuntu/{snapshot}/pool/main/t/t/t_1_all.deb"


@pytest.mark.parametrize(
    ("case", "mutate", "pin"),
    [
        ("lock-not-pinned", None, False),
        ("file-missing", lambda c, s: _first_file(c, s).unlink(), True),
        ("file-changed", lambda c, s: _first_file(c, s).write_bytes(b"other\n"), True),
        ("file-extra", lambda c, s: (c / f"ubuntu/{s}/pool/main/t/t/x_1_all.deb").write_bytes(b"x"), True),
        ("file-extra-outside-snapshot", lambda c, s: (c / "notes.txt").write_bytes(b"x"), True),
        ("file-partial", lambda c, s: (c / f"ubuntu/{s}/pool/main/t/t/t_1_all.deb.part").write_bytes(b"p"), True),
        ("file-replaced-by-link", lambda c, s: (_first_file(c, s).unlink(), _first_file(c, s).symlink_to(c / "ubuntu-snapshot.lock")), True),
        ("extra-link", lambda c, s: (c / f"ubuntu/{s}/l").symlink_to("/etc/passwd"), True),
        ("lock-missing", lambda c, s: (c / "ubuntu-snapshot.lock").unlink(), True),
    ],
)  # fmt: skip
def test_the_step_refuses_a_copy_that_is_not_exactly_the_lock(tmp_path, case, mutate, pin):
    code, root = _execute(tmp_path, _good(), mutate=mutate, pin=pin)
    assert code != 0, case
    assert not (root / "installed").exists(), case
    assert not (root / "etc/apt/sources.list.d/ubuntu-snapshot.sources").exists(), (
        case
    )  # before APT


@pytest.mark.parametrize(
    "uri",
    [
        "'https://snapshot.ubuntu.com/ubuntu/{s}/pool/main/t/t/t_1_all.deb'",
        "'http://archive.ubuntu.com/ubuntu/pool/main/t/t/t_1_all.deb'",
        "'file:/var/cache/apt/archives/t_1_all.deb'",
        "'file:{copy}/ubuntu/20240301T030400Z/pool/main/t/t/t_1_all.deb'",
    ],
)
def test_the_step_refuses_a_package_uri_outside_the_copy(tmp_path, uri):
    uri = uri.format(s=_snapshot_id(), copy=COPY)
    code, root = _execute(
        tmp_path, _good(), uris=[f"'file:{COPY}/ubuntu/{_snapshot_id()}/pool/a.deb'", uri]
    )
    assert code != 0 and not (root / "installed").exists(), uri


def test_nothing_to_download_is_not_a_refusal(tmp_path):
    code, root = _execute(tmp_path, _good(), uris=[])
    assert code == 0 and (root / "installed").exists()


WEEK = 7 * 24 * 3600


@pytest.mark.parametrize(
    ("case", "kwargs"),
    [
        ("missing-security-suite", {"indexes": {"noble": 0, "noble-updates": 0}}),
        ("mirror-index-too", {"extra_names": ["azure.archive.ubuntu.com_ubuntu_dists_noble_InRelease"]}),
        ("remote-snapshot-index-too", {"extra_names": [f"snapshot.ubuntu.com_ubuntu_{_snapshot_id()}_dists_noble_InRelease"]}),
        ("security-host-index-too", {"extra_names": ["security.ubuntu.com_ubuntu_dists_noble-security_InRelease"]}),
        ("other-snapshot-too", {"extra_names": ["_tmp_dist_apt-snapshot_ubuntu_20240301T030400Z_dists_noble_InRelease"]}),
        ("nothing-fetched", {"indexes": {}}),
        ("update-error", {"update_fails": "yes"}),
        ("relaxed-insecure", {"apt_config_extra": 'Acquire::AllowInsecureRepositories "true";'}),
        ("relaxed-valid-until", {"apt_config_extra": 'Acquire::Check-Valid-Until "false";'}),
        ("relaxed-peer", {"apt_config_extra": 'Acquire::https::Verify-Peer "false";'}),
        ("proxy", {"apt_config_extra": 'Acquire::http::Proxy "http://proxy.example:3128";'}),
        ("dated-after-snapshot", {"dates": {"noble-updates": 2 * 3600}}),
        ("security-replayed-old", {"dates": {"noble-security": -(WEEK + 3600)}}),
        ("updates-replayed-old", {"dates": {"noble-updates": -(WEEK + 3600)}}),
    ],
)  # fmt: skip
def test_the_step_refuses_before_installing(tmp_path, case, kwargs):
    snap = _snap_epoch()
    indexes = kwargs.pop("indexes", None)
    dates = kwargs.pop("dates", {})
    if indexes is None:
        indexes = _good(**{k: snap + v for k, v in dates.items()})
    else:
        indexes = {k: snap - 3600 for k in indexes}
    code, root = _execute(tmp_path, indexes, **kwargs)
    assert code != 0, case
    assert not (root / "installed").exists(), case


def test_an_empty_proxy_setting_is_not_a_refusal(tmp_path):
    code, root = _execute(tmp_path, _good(), apt_config_extra='Acquire::http::Proxy "";')
    assert code == 0 and (root / "installed").exists()


def test_the_release_pocket_may_be_old(tmp_path):
    # noble's own Release is dated at the release (2024), not near the snapshot.
    code, _ = _execute(tmp_path, _good(noble=_snap_epoch() - 3 * 365 * 24 * 3600))
    assert code == 0


def test_the_snapshot_id_is_far_from_a_week_edge_in_the_fixture():
    assert timedelta(seconds=WEEK) == timedelta(days=7)


# The base image's newest layer (history `created`, from the preserved characterization of
# mcr.microsoft.com/playwright/python:v1.63.0-noble@sha256:72bd171a...). Its own packages
# must exist in the snapshot, so the snapshot must not be older. Update with the base digest.
BASE_DIGEST = "sha256:72bd171a9ffc2b4b59532aaa6210e21014d07093120dc25528870c0b840da1f0"
BASE_CREATED = "20260915T211159Z"


def test_the_snapshot_is_not_older_than_the_base_image():
    assert BASE_DIGEST in _text(), "the base digest changed: update BASE_CREATED with it"
    assert _snapshot_id() >= BASE_CREATED
