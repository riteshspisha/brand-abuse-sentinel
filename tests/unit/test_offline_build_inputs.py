"""The sandbox image builds only from verified local inputs (B7 U13).

scripts/build-sandbox-image.sh requires the verified Python wheel cache, stages exactly the
pinned wheels, builds the project wheel offline from them, takes the base image only when it is
already loaded with its pinned ID (or loads a verified archive of it), runs every RUN step with
no network, and afterwards refuses a build whose log or the daemon's events show a pull. The
Dockerfile's pip reads only the staged wheels. The script fragments run here against a stub
`docker`; no engine and no network is used.
"""

import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
SCRIPT = REPO / "scripts" / "build-sandbox-image.sh"
DOCKERFILE = REPO / "docker" / "Dockerfile.sandbox"
PIN = "sha256:" + "ab" * 32
BASE = f"mcr.microsoft.com/playwright/python:v1.63.0-noble@{PIN}"


def _text() -> str:
    return SCRIPT.read_text()


def _logical(text: str) -> list[str]:
    return [ln.strip() for ln in text.replace("\\\n", " ").splitlines() if ln.strip()]


def _index(fragment: str) -> int:
    code = _logical(_text())
    return next(i for i, ln in enumerate(code) if fragment in ln and not ln.startswith("#"))


def _between(start: str, end: str) -> str:
    text = _text()
    a = text.index(start)
    return text[a : text.index(end, a)]


def _stub_docker(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "docker"
    stub.write_text(f'#!/bin/sh\necho "$*" >> "{tmp_path}/calls"\n{body}\n')
    stub.chmod(0o755)
    return bin_dir


def _run(tmp_path, fragment, env=None, cwd=None):
    script = f"set -eu\nBUILD_TMP={tmp_path}\n{fragment}\nexit 0\n"
    environ = {"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", **(env or {})}
    return subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", script], env=environ, cwd=cwd, capture_output=True, text=True
    )


# -- order and shape --------------------------------------------------------------------------


def test_inputs_are_staged_and_checked_before_anything_is_built():
    export = _index("uv-export-locked.sh")
    required = _index('if [ -z "${PYTHON_WHEEL_CACHE:-}" ]; then')
    stage = _index("python-wheel-cache.py stage")
    wheel = _index("uv-clean.sh build")
    base = _index('if [ "$ID" != "$PIN" ]; then')
    build = _index("docker build")
    assert export < required < stage < wheel < base < build
    assert _logical(_text())[stage].split()[-3:] == [
        '"$PYTHON_WHEEL_CACHE"',
        "docker/dist/wheels",
        "docker/dist/requirements.txt)",
    ]


def test_the_build_refuses_without_a_wheel_cache(tmp_path):
    check = _between('if [ -z "${PYTHON_WHEEL_CACHE:-}" ]; then', "WHEELS=")
    for value in (None, ""):
        env = {} if value is None else {"PYTHON_WHEEL_CACHE": value}
        done = _run(tmp_path, check, env)
        assert done.returncode == 1 and "PYTHON_WHEEL_CACHE" in done.stderr
    assert _run(tmp_path, check, {"PYTHON_WHEEL_CACHE": str(tmp_path)}).returncode == 0


def test_cleanup_is_installed_for_exit_and_signals_before_staging():
    code = _logical(_text())
    traps = [ln for ln in code if ln.startswith("trap ")]
    assert traps == ["trap cleanup EXIT", "trap 'exit 129' HUP", "trap 'exit 130' INT",
                     "trap 'exit 143' TERM"]  # fmt: skip
    assert _index("trap cleanup EXIT") < _index("mkdir -p docker/dist")
    assert _text().rindex("rm -rf docker/dist") > _text().index("docker build ")


def _cleanup(tmp_path, candidate):
    _stub_docker(tmp_path, "exit 0")
    (tmp_path / "work" / "docker" / "dist").mkdir(parents=True)
    build_tmp = tmp_path / "work" / "bt"
    build_tmp.mkdir()
    fragment = _between("cleanup() {", "trap cleanup EXIT")
    script = f"BUILD_TMP={build_tmp}\nCANDIDATE={candidate}\n{fragment}\ncleanup\n"
    environ = {"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin"}
    subprocess.run(["/bin/sh", "-c", script], env=environ, cwd=tmp_path / "work", check=True)  # noqa: S603
    assert not (tmp_path / "work" / "docker" / "dist").exists() and not build_tmp.exists()
    return (tmp_path / "calls").read_text() if (tmp_path / "calls").exists() else ""


def test_cleanup_drops_the_unverified_tag_and_the_staged_inputs(tmp_path):
    assert _cleanup(tmp_path, "brandsentinel-build-unverified:1-2") == (
        "image rm brandsentinel-build-unverified:1-2\n"
    )


def test_cleanup_before_any_build_touches_no_image(tmp_path):
    assert _cleanup(tmp_path, "") == ""


def test_only_a_build_that_passed_every_check_is_tagged():
    text = _text()
    (build,) = [ln for ln in _logical(text) if "docker build " in ln and not ln.startswith("#")]
    assert '--tag "$CANDIDATE"' in build and '"$TAG"' not in build
    tag = text.index('docker tag "$CANDIDATE" "$TAG"')
    last_refusal = text.rindex("refusing the build")
    assert tag > last_refusal and text.count('docker tag "$CANDIDATE" "$TAG"') == 1


def test_every_run_step_has_no_network():
    (line,) = [ln for ln in _logical(_text()) if "docker build " in ln and not ln.startswith("#")]
    assert " --network none " in line
    assert "--pull" not in line and "--build-arg" not in line


def test_the_build_requires_the_containerd_image_store():
    assert "io.containerd.snapshotter.v1" in _between(
        "if ! docker info --format '{{json .Driver", "fi"
    )


def test_the_inputs_are_recorded():
    line = _logical(_text())[_index('echo "build inputs:')]
    assert "base $PIN" in line and "apt lock sha256" in line and "python wheel list sha256" in line


# -- the base image ---------------------------------------------------------------------------


def _base_fixture(tmp_path, dockerfile: str, inspect: str, archive_ok=True):
    """A directory with the script's relative paths and a stub engine.

    `inspect` is the ID the stub reports before a load; after a load it reports the pin."""
    (tmp_path / "docker").mkdir()
    (tmp_path / "docker" / "Dockerfile.sandbox").write_text(dockerfile)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "image-archive.py").write_text(
        "import sys, pathlib\n"
        f"pathlib.Path('{tmp_path}/loaded').write_text(' '.join(sys.argv[1:]))\n"
        f"sys.exit({0 if archive_ok else 1})\n"
    )
    _stub_docker(
        tmp_path,
        f'[ "$1 $2" = "image inspect" ] || exit 9\n'
        f'if [ -e "{tmp_path}/loaded" ]; then echo "{PIN}"; exit 0; fi\n'
        f'[ -n "{inspect}" ] && echo "{inspect}" && exit 0\n'
        "echo 'No such image' >&2; exit 1",
    )
    return _between("BASE=$(sed -n", 'echo "build inputs:')


def test_an_already_loaded_pinned_base_is_used_without_loading(tmp_path):
    fragment = _base_fixture(tmp_path, f"# x\nFROM {BASE}\nRUN true\n", PIN)
    done = _run(tmp_path, fragment, {"BASE_IMAGE_ARCHIVE": "/nonexistent"}, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "loaded").exists()


def test_a_missing_base_is_loaded_from_the_verified_archive(tmp_path):
    fragment = _base_fixture(tmp_path, f"FROM {BASE}\n", "")
    done = _run(tmp_path, fragment, {"BASE_IMAGE_ARCHIVE": "/srv/base.tar"}, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "loaded").read_text() == f"load /srv/base.tar {BASE}"


def test_a_missing_base_without_an_archive_is_refused_and_never_pulled(tmp_path):
    fragment = _base_fixture(tmp_path, f"FROM {BASE}\n", "")
    done = _run(tmp_path, fragment, cwd=tmp_path)
    assert done.returncode == 1 and "BASE_IMAGE_ARCHIVE" in done.stderr
    assert "pull" not in (tmp_path / "calls").read_text()


def test_a_refused_archive_stops_the_build(tmp_path):
    fragment = _base_fixture(tmp_path, f"FROM {BASE}\n", "", archive_ok=False)
    (tmp_path / "loaded").unlink(missing_ok=True)
    done = _run(tmp_path, fragment, {"BASE_IMAGE_ARCHIVE": "/srv/base.tar"}, cwd=tmp_path)
    assert done.returncode != 0
    assert (tmp_path / "loaded").exists()  # the verifier ran, and its refusal stopped the build
    assert "is not loaded as" not in done.stderr


def test_a_base_loaded_under_another_id_is_refused(tmp_path):
    fragment = _base_fixture(tmp_path, f"FROM {BASE}\n", "sha256:" + "cd" * 32)
    done = _run(tmp_path, fragment, cwd=tmp_path)
    assert done.returncode == 1 and "is not loaded as" in done.stderr


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM mcr.microsoft.com/playwright/python:v1.63.0-noble\n",
        f"FROM {BASE}\nFROM {BASE}\n",
        f"FROM {BASE} AS build\n",
        f"FROM {BASE[:-2]}\n",
        f"FROM --platform=linux/arm64 {BASE}\n",
        f"FROM $(touch /tmp/x)@{PIN}\n",
        "RUN true\n",
        f"FROM {BASE}\nfrom busybox\n",
        f"FROM {BASE}\n  FROM busybox\n",
        f"FROM {BASE}\nCOPY --from=busybox /bin/sh /x\n",
        f"FROM {BASE}\nADD --from busybox /x /x\n",
        f"FROM {BASE}\nONBUILD RUN true\n",
    ],
    ids=[
        "no-digest",
        "two",
        "stage-name",
        "short-digest",
        "flag",
        "substitution",
        "none",
        "lowercase",
        "indented",
        "copy-from",
        "add-from",
        "onbuild",
    ],
)
def test_the_dockerfile_must_have_exactly_one_digest_pinned_from(tmp_path, dockerfile):
    fragment = _base_fixture(tmp_path, dockerfile, PIN)
    done = _run(tmp_path, fragment, cwd=tmp_path)
    assert done.returncode == 1
    assert "exactly one digest-pinned FROM" in done.stderr
    assert not (tmp_path / "calls").exists()  # refused before the engine was asked anything


def test_the_repository_dockerfile_has_one_pinned_from():
    froms = re.findall(r"^FROM (.*)$", DOCKERFILE.read_text(), re.M)
    assert len(froms) == 1 and re.fullmatch(r"[^\s@]+:[^\s@]+@sha256:[0-9a-f]{64}", froms[0])


# -- after the build: what the builder consumed, and no pull ----------------------------------

GOOD_LOG = f"""Sending build context to Docker daemon  369.2kB
Step 1/8 : FROM {BASE}
 ---> {PIN[7:19]}
Step 2/8 : RUN true
Processing /tmp/dist/wheels/a-1-py3-none-any.whl
Successfully built d4a43226158e
"""


def _after(tmp_path, log: str, events: str = "", events_rc: int = 0):
    _stub_docker(tmp_path, f'[ "$1" = events ] || exit 9\nprintf "%s" "{events}"\nexit {events_rc}')
    (tmp_path / "build.log").write_text(log)
    fragment = _between("CONSUMED=$(sed", 'echo "network:')
    return _run(tmp_path, fragment, {"PIN": PIN, "SINCE": "1700000000"})


def test_a_build_that_took_the_pinned_base_and_pulled_nothing_passes(tmp_path):
    done = _after(tmp_path, GOOD_LOG)
    assert done.returncode == 0, done.stderr
    call = (tmp_path / "calls").read_text()
    assert "--filter type=image --filter event=pull" in call and "--since 1700000000" in call


def test_a_build_whose_first_step_took_another_image_is_refused(tmp_path):
    done = _after(tmp_path, GOOD_LOG.replace(f" ---> {PIN[7:19]}", " ---> 0123456789ab"))
    assert done.returncode == 1 and "did not take the pinned base" in done.stderr


@pytest.mark.parametrize(
    "line",
    [
        "v1.63.0-noble: Pulling from playwright/python",
        "Status: Downloaded newer image for mcr.microsoft.com/playwright/python",
        "  Downloading hatchling-1.32.4-py3-none-any.whl (76 kB)",
        "abc123: Pulling fs layer",
    ],
)
def test_a_log_showing_a_pull_or_download_is_refused(tmp_path, line):
    done = _after(tmp_path, GOOD_LOG.replace("Step 2/8", f"{line}\nStep 2/8"))
    assert done.returncode == 1 and "pull or a package download" in done.stderr


def test_a_daemon_pull_event_during_the_build_is_refused(tmp_path):
    done = _after(tmp_path, GOOD_LOG, events="sha256:feed")
    assert done.returncode == 1 and "pulled an image" in done.stderr


def test_unreadable_daemon_events_are_refused(tmp_path):
    done = _after(tmp_path, GOOD_LOG, events_rc=1)
    assert done.returncode == 1 and "could not be read" in done.stderr


# -- the Dockerfile's pip ---------------------------------------------------------------------


def _pip_commands() -> list[str]:
    text = DOCKERFILE.read_text().replace("\\\n", " ")
    return [c.strip() for c in re.split(r"&&|\n", text) if "pip" in c and "install" in c]


def test_pip_installs_only_from_the_staged_wheels():
    commands = _pip_commands()
    assert len(commands) == 2
    for c in commands:
        words = c.split()
        assert words[0] == "PIP_CONFIG_FILE=/dev/null"
        assert words[1:4] == ["/opt/brandsentinel/bin/pip", "--isolated", "install"]
        assert "--no-index" in words and "--no-cache-dir" in words
        assert not any(
            w.startswith(("--index-url", "--extra-index-url", "-i", "--trusted-host"))
            for w in words
        )
    requirements, project = commands
    assert "--find-links /tmp/dist/wheels" in requirements
    assert "--only-binary=:all:" in requirements and "--require-hashes" in requirements
    assert "--no-deps" in project and "--find-links" not in project
