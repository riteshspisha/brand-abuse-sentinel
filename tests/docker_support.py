"""Helpers for tests that need the rootless sandbox runtime (marker `docker`).

Tests use instance `test`, so they never touch containers of a real instance.
The runtime is the default rootless endpoint of the account running pytest;
if the preflight runtime checks fail, the tests are skipped (and reported as
skipped, never as passed).
"""

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest

from brandsentinel.config import Config, SandboxLimits, SandboxSettings
from brandsentinel.sandbox import preflight
from brandsentinel.sandbox.runner import DockerCli, SandboxRunner, SandboxSpec

REPO = Path(__file__).parents[1]
COMPOSE_GATE = REPO / "scripts" / "service-account" / "compose_gate.py"
PROBE = (Path(__file__).parent / "probe.py").read_text()
INSTANCE = "test"
PROXY_IP = "172.31.251.2"
LAB_WEB_IP = "172.31.250.10"
LAB_PROXY_IP = "172.31.250.2"  # bs-lab-proxy on bs_lab (the host's lab transport)
LAB_SANDBOX_PROXY_IP = "172.31.254.2"


@dataclass(frozen=True)
class SandboxNet:
    """One sandbox network and its proxy, as a sandbox sees them. The isolation
    suites run once per network: production (bs_sandbox) and lab (bs_lab_sandbox)."""

    name: str
    proxy_ip: str
    proxy_container: str
    gateway: str  # reserved only (inhibit_ipv4): no container or namespace holds it
    proxy_networks: frozenset[str]
    stack: str  # compose_gate.py --stack: "sandbox" (docker/compose.yaml) or "lab"

    @property
    def settings(self) -> dict:
        return {
            "network": self.name,
            "proxy_url": f"http://{self.proxy_ip}:3128",
            "proxy_container": self.proxy_container,
        }

    def up(self, docker: "DockerCli") -> None:
        compose(docker, self.stack, "up")
        wait_running(docker, self.proxy_container)


PRODUCTION_NET = SandboxNet(
    "bs_sandbox", PROXY_IP, "bs-egress-proxy", "172.31.251.1",
    frozenset({"bs_sandbox", "bs_egress"}), "sandbox",
)  # fmt: skip
LAB_SANDBOX_NET = SandboxNet(
    "bs_lab_sandbox", LAB_SANDBOX_PROXY_IP, "bs-lab-sandbox-proxy", "172.31.254.1",
    frozenset({"bs_lab_sandbox", "bs_lab"}), "lab",
)  # fmt: skip
SANDBOX_NETS = (PRODUCTION_NET, LAB_SANDBOX_NET)


# The sandbox image ID each endpoint's preflight resolved, once per session (B7 U14):
# every test container is created by this ID, never by the tag.
_IMAGE_IDS: dict[str, str] = {}


_IMAGE_CHECKS = ("image_selection", "image_approval", "image_approved")


def _preflight(docker: DockerCli) -> preflight.Report:
    """The runtime preflight as a developer: the anchor and the approval record are
    pointed at an empty root here, because module-scoped fixtures call this before
    conftest's function-scoped isolation applies. The store path does not exist."""
    from tests.conftest import isolate_host_anchor

    scratch = Path(tempfile.mkdtemp(prefix="bs-docker-tests-"))
    root = scratch / "no-anchor-root"
    root.mkdir(mode=0o755)
    with pytest.MonkeyPatch.context() as mp:
        isolate_host_anchor(mp, root)
        report = asyncio.run(preflight.check_runtime(docker, Config(data_dir=scratch / "data")))
    if report.ok:
        _IMAGE_IDS[docker.host] = report.image_id
    return report


def runtime_or_skip() -> DockerCli:
    docker = DockerCli()
    report = _preflight(docker)
    image = [c for c in report.failures if c.name in _IMAGE_CHECKS]
    if image:  # never a reason to skip: the isolated developer selection must pass
        pytest.fail("image identity preflight failed: " + "; ".join(report.reasons()))
    if not report.ok:
        pytest.skip("rootless sandbox runtime unavailable: " + "; ".join(report.reasons()))
    return docker


def sandbox_image_id(docker: DockerCli) -> str:
    """The configured sandbox image's ID, as the runtime preflight resolved it. Every
    direct test start (`docker run`) uses it, never a tag (B7 U13c, F6'). Once the
    Compose wrapper has started a stack on this endpoint, the two must agree: the
    wrapper selects by U14's rule from the host's own anchor and record, so under the
    service account (G8) this also checks that the tests run the approved ID."""
    if docker.host not in _IMAGE_IDS:
        report = _preflight(docker)
        assert report.ok, report.reasons()
    image = _IMAGE_IDS[docker.host]
    wrapped = _WRAPPER_IDS.get(docker.host)
    assert wrapped in (None, image), f"the Compose wrapper started {wrapped}, tests use {image}"
    return image


def make_runner(
    docker: DockerCli,
    networks=(),
    *,
    net: SandboxNet = PRODUCTION_NET,
    image_id: str | None = None,
    **limits,
) -> SandboxRunner:
    """A test-instance runner whose own sandbox network (exclusive lease,
    untrusted-member checks) is `net`, creating containers by the resolved image ID."""
    return SandboxRunner(
        net_settings(net, **limits),
        docker,
        networks=networks,
        image_id=image_id or sandbox_image_id(docker),
    )


def net_settings(net: SandboxNet = PRODUCTION_NET, **limits) -> SandboxSettings:
    return SandboxSettings(
        instance=INSTANCE,
        limits=SandboxLimits(**{"wall_seconds": 60, **limits}),
        **net.settings,
    )


def job_id(prefix: str = "t") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def probe(runner: SandboxRunner, network: str, checks: list[dict]) -> dict:
    spec = SandboxSpec(role="probe", command=("python3", "-c", PROBE), network=network)
    result = asyncio.run(
        runner.run(spec, job=job_id("probe"), attempt=0, stdin=json.dumps(checks).encode())
    )
    assert result.status == "ok", result.summary() | {"stderr": result.stderr[-2000:]}
    return result.output


def docker_json(docker: DockerCli, *args: str):
    r = docker.call_sync(*args)
    assert r.ok, r.stderr
    return json.loads(r.stdout)


def labelled(docker: DockerCli, instance: str = INSTANCE) -> list[str]:
    r = docker.call_sync(
        "ps",
        "--all",
        "--format",
        "{{.Names}}",
        "--filter",
        f"label=brandsentinel.instance={instance}",
    )
    assert r.ok, r.stderr
    return [n for n in r.stdout.split() if n]


# The ID the Compose wrapper started each endpoint's stacks on (B7 U13c).
_WRAPPER_IDS: dict[str, str] = {}
_SCRATCH_CONFIG: list[Path] = []


def scratch_config() -> Path:
    """An explicit configuration for the wrapper's starts (D4): an absolute path with an
    absolute, never-created scratch data_dir and the default sandbox image reference."""
    if not _SCRATCH_CONFIG:
        scratch = Path(tempfile.mkdtemp(prefix="bs-compose-config-"))
        path = scratch / "config.yaml"
        path.write_text(f"data_dir: {json.dumps(str(scratch / 'data'))}\n")
        _SCRATCH_CONFIG.append(path)
    return _SCRATCH_CONFIG[0]


def compose_argv(docker: DockerCli, stack: str, action: str) -> list[str]:
    binary = docker.binary if os.path.isabs(docker.binary) else shutil.which(docker.binary)
    assert binary, f"no {docker.binary} on PATH"
    return [
        sys.executable, "-I", "-B", str(COMPOSE_GATE), "--docker", binary,
        "--host", docker.host, "--stack", stack, "--config", str(scratch_config()), action,
    ]  # fmt: skip


def compose(docker: DockerCli, stack: str, action: str, timeout: float = 900) -> dict:
    """Compose only through scripts/service-account/compose_gate.py, by image ID. The
    wrapper gets a fixed environment: nothing of the test process's own reaches it."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    r = subprocess.run(  # noqa: S603 - fixed argv
        compose_argv(docker, stack, action), capture_output=True, text=True,
        timeout=timeout, env=env, check=False,
    )  # fmt: skip
    lines = r.stdout.splitlines()
    assert r.returncode == 0 and lines, (r.returncode, r.stdout[-3000:], r.stderr[-3000:])
    report = json.loads(lines[-1])
    if report.get("image_id"):
        previous = _WRAPPER_IDS.setdefault(docker.host, report["image_id"])
        assert previous == report["image_id"], "the wrapper started two different IDs"
    return report


def wait_running(docker: DockerCli, name: str, timeout: float = 60) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = docker.call_sync("container", "inspect", "--format", "{{.State.Running}}", name)
        if r.ok and r.stdout.strip() == "true":
            return
        time.sleep(0.5)
    raise AssertionError(f"{name} is not running")


LISTENER = """
import socket, sys, time
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", int(sys.argv[1])))
s.listen(64)
s.settimeout(1)
deadline = time.time() + float(sys.argv[2])
while time.time() < deadline:
    try:
        c, _ = s.accept()
        c.close()
    except OSError:
        pass
"""


class namespace_listener:
    """A deliberately careless service: a TCP listener on every address (`::`,
    dual-stack) inside the account's rootless network namespace, as a future
    service bound to all addresses would be. Tests use it to prove what sandboxes
    can and cannot reach."""

    def __init__(self, docker: DockerCli, port: int = 18765, seconds: float = 120) -> None:
        from brandsentinel.sandbox.netns import RootlessNamespace

        self.ns = RootlessNamespace.for_endpoint(docker.host)
        self.port, self.seconds = port, seconds

    def __enter__(self) -> int:
        self.proc = subprocess.Popen(  # noqa: S603 - fixed argv
            [
                *self.ns.nsenter_prefix(),
                sys.executable,
                "-c",
                LISTENER,
                str(self.port),
                str(self.seconds),
            ]
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if any(li.port == self.port for li in self.ns.listeners()):
                return self.port
            time.sleep(0.1)
        self.proc.kill()
        raise RuntimeError("namespace listener did not start")

    def __exit__(self, *exc) -> None:
        self.proc.kill()
        self.proc.wait()
