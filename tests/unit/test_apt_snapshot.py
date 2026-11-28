"""Ubuntu packages come only from one dated, signed snapshot of the archive (B7 K19 finding
3, owner decision option C, 2026-11-28).

The Dockerfile replaces the base image's mutable sources (a cloud mirror and the security
host) with a single deb822 source on https://snapshot.ubuntu.com/ubuntu/<ID>, verified
with the Ubuntu archive keyring. There is no other source, so nothing can fall back to a
mutable repository; a missing snapshot, a bad signature or expired metadata fails the
build. After `apt-get update` the build proves every index came from that snapshot.
This pins the package set for a given base image; it is not a bit-for-bit guarantee."""

import re
from pathlib import Path

DOCKERFILE = Path(__file__).parents[2] / "docker" / "Dockerfile.sandbox"
SNAPSHOT_ID = re.compile(r"\d{8}T\d{6}Z")


def _text() -> str:
    return DOCKERFILE.read_text()


def _snapshot_id() -> str:
    match = re.search(r"^ARG UBUNTU_SNAPSHOT=(\S+)$", _text(), re.MULTILINE)
    assert match, "the snapshot ID is one ARG with a default"
    return match.group(1)


def test_the_snapshot_id_is_a_full_utc_timestamp_not_older_than_the_decision():
    value = _snapshot_id()
    assert SNAPSHOT_ID.fullmatch(value), value
    assert value >= "20261128T000000Z"  # the owner's decision date: not an older package set


def test_the_only_source_is_the_snapshot_over_https_signed_by_the_archive_key():
    text = _text()
    assert "URIs: https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/" in text
    assert "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg" in text
    assert "Suites: noble noble-updates noble-security" in text
    # every base-image source is removed before the update
    assert "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*" in text
    for mutable in ("archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com"):
        assert mutable not in text, mutable


def test_authentication_and_freshness_checks_are_never_relaxed():
    lowered = _text().lower()
    for weakening in ("trusted=yes", "trusted: yes", "allow-insecure", "allowinsecure",
                      "allow-unauthenticated", "allowunauthenticated", "check-valid-until",
                      "allow-downgrade-to-insecure", "--no-check", "[trusted"):  # fmt: skip
        assert weakening not in lowered, weakening


def test_the_build_proves_every_index_came_from_the_snapshot():
    text = _text()
    assert "apt-get update" in text
    guard = 'grep -v "^snapshot.ubuntu.com_ubuntu_${UBUNTU_SNAPSHOT}_dists_"'
    assert guard in text
    # the guard runs between the update and the install
    assert text.index("apt-get update") < text.index(guard) < text.index("apt-get install")


def test_the_install_set_is_unchanged():
    assert (
        "apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng python3-venv"
        in _text()
    )


# --- the RUN step itself, with its paths redirected and apt-get stubbed ------------------

import subprocess  # noqa: E402

import pytest  # noqa: E402

STUB = """#!/bin/sh
echo "$*" >> "$ROOT/apt-calls"
case "$1" in
update) for f in $INDEXES; do : > "$ROOT/var/lib/apt/lists/$f"; done ;;
install) : > "$ROOT/installed" ;;
esac
"""


def _run_step() -> str:
    """The apt RUN instruction, joined, as /bin/sh -c would get it."""
    text = _text()
    start = text.index("RUN rm -f /etc/apt/sources.list")
    end = text.index("/tmp/apt-indexes\n", text.index("rm -rf /var/lib/apt/lists/*")) + len(
        "/tmp/apt-indexes"
    )
    return text[start + len("RUN ") : end].replace("\\\n", " ")


def _execute(tmp_path: Path, indexes: list[str]) -> tuple[int, Path]:
    root = tmp_path
    for d in ("etc/apt/sources.list.d", "var/lib/apt/lists", "tmp", "bin"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/apt/sources.list").write_text(
        "deb http://azure.archive.ubuntu.com/ubuntu noble main\n"
    )
    (root / "etc/apt/sources.list.d/ubuntu.sources").write_text(
        "URIs: http://azure.archive.ubuntu.com/ubuntu/\n"
    )
    stub = root / "bin" / "apt-get"
    stub.write_text(STUB)
    stub.chmod(0o755)
    step = (
        _run_step()
        .replace("/etc/apt", f"{root}/etc/apt")
        .replace("/var/lib/apt", f"{root}/var/lib/apt")
        .replace("/tmp/apt-indexes", f"{root}/tmp/apt-indexes")
    )
    snapshot = _snapshot_id()
    env = {"PATH": f"{root}/bin:/usr/bin:/bin", "ROOT": str(root), "UBUNTU_SNAPSHOT": snapshot,
           "INDEXES": " ".join(i.replace("ID", snapshot) for i in indexes)}  # fmt: skip
    done = subprocess.run(["/bin/sh", "-c", step], env=env, check=False)  # noqa: S603
    return done.returncode, root


SNAP = "snapshot.ubuntu.com_ubuntu_ID_dists_{}_InRelease"
GOOD = [SNAP.format(s) for s in ("noble", "noble-updates", "noble-security")]


def test_the_step_installs_from_the_snapshot_and_removes_the_base_sources(tmp_path):
    code, root = _execute(tmp_path, GOOD)
    assert code == 0 and (root / "installed").exists()
    assert not (root / "etc/apt/sources.list").exists()
    assert [p.name for p in (root / "etc/apt/sources.list.d").iterdir()] == [
        "ubuntu-snapshot.sources"
    ]
    source = (root / "etc/apt/sources.list.d/ubuntu-snapshot.sources").read_text()
    assert f"URIs: https://snapshot.ubuntu.com/ubuntu/{_snapshot_id()}/\n" in source
    assert not list((root / "var/lib/apt/lists").iterdir())  # cleaned


@pytest.mark.parametrize(
    "indexes",
    [
        [*GOOD, "azure.archive.ubuntu.com_ubuntu_dists_noble_InRelease"],
        [*GOOD, "security.ubuntu.com_ubuntu_dists_noble-security_InRelease"],
        [SNAP.replace("ID", "20240301T030400Z").format("noble")],  # another snapshot
        [],  # nothing fetched
    ],
    ids=["mirror-index", "security-host-index", "other-snapshot", "empty"],
)
def test_the_step_refuses_any_index_not_from_this_snapshot(tmp_path, indexes):
    code, root = _execute(tmp_path, indexes)
    assert code != 0 and not (root / "installed").exists()
