"""The release builder is bound to Docker's legacy builder for B7 (K18 option A, owner
decision 2026-11-28). It ignores the Dockerfile's `# syntax=` front end (finding 6 is
inapplicable to it) and produced the characterized archive shape (mixed OCI and Docker
gzip layer media types). The binding must not depend on buildx being absent: a later
buildx install would otherwise switch builders silently."""

import re
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "build-sandbox-image.sh"


def _code() -> list[str]:
    return [line for line in SCRIPT.read_text().splitlines() if not line.lstrip().startswith("#")]


def test_the_build_forces_the_legacy_builder_before_building():
    code = _code()
    forced = re.compile(r"export DOCKER_BUILDKIT=0")
    force = next(i for i, line in enumerate(code) if forced.fullmatch(line))
    build = next(i for i, line in enumerate(code) if " docker build " in f" {line}")
    assert force < build


def test_the_build_never_uses_buildx_or_bake():
    text = "\n".join(_code())
    assert "buildx" not in text and "bake" not in text and "DOCKER_BUILDKIT=1" not in text


def test_the_build_records_the_builder_and_engine():
    text = "\n".join(_code())
    assert "builder: legacy" in text and "{{.Server.Version}}" in text


def _log_check_line() -> str:
    return next(line for line in _code() if "grep -q '^Step 1/'" in line)


LEGACY_LOG = """DEPRECATED: The legacy builder is deprecated and will be removed.
            Install the buildx component to build images with BuildKit:
Sending build context to Docker daemon  369.2kB
Step 1/7 : FROM mcr.microsoft.com/playwright/python:v1.63.0-noble@sha256:72bd
Successfully built d4a43226158e
"""
BUILDKIT_LOG = """#0 building with "default" instance using docker driver
#1 [internal] load build definition from Dockerfile.sandbox
#1 DONE 0.0s
Step 1/7 : this line alone must not make a BuildKit log pass
"""


def _verdict(tmp_path, log: str) -> int:
    """Runs the script's own log check: 0 when it would accept the build, 1 when not."""
    import subprocess

    (tmp_path / "build.log").write_text(log)
    condition = _log_check_line().removeprefix("if ").removesuffix("; then")
    script = f"BUILD_TMP={tmp_path}\nif {condition}; then exit 1; fi\nexit 0\n"
    return subprocess.run(["/bin/sh", "-c", script], check=False).returncode  # noqa: S603


def test_the_observed_builder_check_accepts_a_legacy_log(tmp_path):
    assert _verdict(tmp_path, LEGACY_LOG) == 0


def test_the_observed_builder_check_refuses_a_buildkit_log(tmp_path):
    assert _verdict(tmp_path, BUILDKIT_LOG) == 1


def test_the_build_uses_an_empty_client_configuration_and_a_known_engine():
    text = "\n".join(_code())
    assert "DOCKER_CONFIG=$BUILD_TMP docker build" in text
    assert '[ -z "$ENGINE" ]' in text


# B7 U13 (2026-12-04): the APT step reads a verified local copy of the snapshot files, staged
# here from the operator's cache before Docker runs; the build never fetches Ubuntu packages.


def test_the_verified_snapshot_copy_is_staged_before_the_build():
    code = _code()
    stage = next(i for i, ln in enumerate(code) if "ubuntu-snapshot-cache.py stage" in ln)
    build = next(i for i, ln in enumerate(code) if " docker build " in f" {ln}")
    assert stage < build
    assert code[stage].split() == [
        "python3", "-I", "scripts/ubuntu-snapshot-cache.py", "stage",
        '"$UBUNTU_SNAPSHOT_CACHE"', "docker/dist/apt-snapshot",
    ]  # fmt: skip


def test_the_build_refuses_without_a_snapshot_cache(tmp_path):
    import subprocess

    text = SCRIPT.read_text()
    start = text.index('if [ -z "${UBUNTU_SNAPSHOT_CACHE:-}" ]; then')
    check = text[start : text.index("\nfi\n", start) + 4] + "exit 0\n"
    for value in (None, "", str(tmp_path)):
        env = {"PATH": "/usr/bin:/bin"} | (
            {} if value is None else {"UBUNTU_SNAPSHOT_CACHE": value}
        )
        done = subprocess.run(["/bin/sh", "-c", check], env=env, capture_output=True, text=True)  # noqa: S603
        if value:
            assert done.returncode == 0
        else:
            assert done.returncode == 1 and "UBUNTU_SNAPSHOT_CACHE" in done.stderr
