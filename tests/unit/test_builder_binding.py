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
    build = next(i for i, line in enumerate(code) if line.startswith("docker build "))
    assert force < build


def test_the_build_never_uses_buildx_or_bake():
    text = "\n".join(_code())
    assert "buildx" not in text and "bake" not in text and "DOCKER_BUILDKIT=1" not in text


def test_the_build_records_the_builder_and_engine():
    text = "\n".join(_code())
    assert "builder: legacy" in text and "{{.Server.Version}}" in text
