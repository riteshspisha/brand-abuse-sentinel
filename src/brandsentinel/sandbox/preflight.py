"""Startup checks for the sandbox runtime (U23, R50) and its network (U18, R41).

Account checks (`check_account`), run before `brandsentinel run` starts. The
application handles untrusted content, so it must not run as root, as the owner
of its own code, or with access to a rootful Docker socket. Root is always
refused; the other two are allowed only under `runtime.allow_developer_account`,
and then reported as warnings.

Runtime checks (`check_runtime`) decide whether sandbox stages may run: the
endpoint answers, it is rootless, cgroup v2 enforces memory, PID and CPU limits,
seccomp is available, and the sandbox image exists. Any failure disables sandbox
stages, and `status` says why.

Image identity (B7 U14, KTD12 option C) is part of the runtime checks. Once per run,
before any Docker call, `store.image_selection` decides whether identity is enforced
(the anchor's account, either user ID, or a production-class store). The configured
`sandbox.image` is then resolved to its full ID exactly once, and the runner
`prepare_runtime` returns creates every container by that ID, so a tag moved later is
never used. When enforcing, the root-owned approval record (`store.approval`) must
exist, be safe and well formed, and name that same ID; the network check then also
requires the proxy container to run it. A refused selection, a missing, unsafe or
malformed record, or a mismatch is a named failure (`image_selection`,
`image_approval`, `image_approved`, `proxy_image`) that disables sandbox stages, so
`needs_media` and `needs_render` stay visible. Nothing here turns an error into "not
enforced". A record changed during a run is not seen until the next preflight.

Network checks (`check_network`) gate the browser stage: the sandbox network is
internal, the egress proxy is the only long-running container on it and is
hardened, at most one untrusted job container is attached, a throwaway
container on it cannot reach the Internet directly, and (SP1) the bridge holds
no gateway address in the rootless namespace (`inhibit_ipv4`). As defense in
depth, nothing in that namespace may listen on a non-loopback address.
"""

import ipaddress
import json
import os
import re
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import brandsentinel
from brandsentinel.config import Config, SandboxSettings
from brandsentinel.sandbox.netns import NamespaceUnavailable, RootlessNamespace
from brandsentinel.sandbox.runner import (
    IMAGE_ID,
    DockerCli,
    SandboxError,
    SandboxRunner,
    SandboxSpec,
)
from brandsentinel.store import approval, image_selection

ROOTFUL_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock")
INHIBIT_IPV4 = "com.docker.network.bridge.inhibit_ipv4"
_JOB_NAME = re.compile(r"^bs-[a-z0-9]{1,16}-[a-z]{1,16}-[a-z0-9][a-z0-9-]*-[0-9]+$")

# Runs inside a container on the sandbox network; every attempt must fail.
EGRESS_PROBE = r"""
import json, socket
res = {}
for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 80)):
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect((host, port))
        res[f"tcp {host}:{port}"] = "connected"
    except OSError as e:
        res[f"tcp {host}:{port}"] = type(e).__name__
    finally:
        s.close()
try:
    socket.getaddrinfo("example.com", 443)
    res["dns example.com"] = "resolved"
except OSError as e:
    res["dns example.com"] = type(e).__name__
print(json.dumps(res))
"""


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str = ""
    warning: bool = False  # passed only because of the developer override


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    docker: DockerCli | None = None  # the endpoint checked, for runtime reports
    # Image identity (runtime reports): set only when every runtime check passed.
    image_id: str | None = None  # the ID `sandbox.image` resolved to, once
    image_enforced: bool | None = None  # None: the selection was refused
    image_reason: str = ""  # the selection's reason, or the refusal's check name

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]

    @property
    def warnings(self) -> list[Check]:
        return [c for c in self.checks if c.ok and c.warning]

    def add(self, name: str, ok: bool, detail: str = "", *, warning: bool = False) -> None:
        self.checks.append(Check(name, ok, detail, warning))

    def reasons(self) -> list[str]:
        return [f"{c.name}: {c.detail}" for c in self.failures]


def code_paths() -> list[Path]:
    """The application's package directory and, for a source checkout, its root."""
    package = Path(brandsentinel.__file__).resolve().parent
    paths = [package]
    root = package.parents[1]
    if (root / "pyproject.toml").is_file():
        paths.append(root)
    return paths


def _overridable(report: Report, name: str, ok: bool, detail: str, override: bool) -> None:
    if ok:
        report.add(name, True)
    elif override:
        report.add(
            name, True, f"{detail} (allowed by runtime.allow_developer_account)", warning=True
        )
    else:
        report.add(name, False, detail)


def check_account(
    config: Config,
    *,
    uid: int | None = None,
    paths: Sequence[Path] | None = None,
    sockets: Sequence[str] = ROOTFUL_SOCKETS,
    access: Callable[[str, int], bool] = os.access,
) -> Report:
    uid = os.getuid() if uid is None else uid
    override = config.runtime.allow_developer_account
    report = Report()
    report.add("not_root", uid != 0, "refusing to run as UID 0" if uid == 0 else "")
    owned = [str(p) for p in (paths if paths is not None else code_paths()) if _owner(p) == uid]
    _overridable(
        report,
        "not_code_owner",
        not owned,
        f"UID {uid} owns the application code ({', '.join(owned)})",
        override,
    )
    unique = dict.fromkeys(os.path.realpath(s) for s in sockets)  # /var/run -> /run
    reachable = [s for s in unique if os.path.exists(s) and access(s, os.R_OK | os.W_OK)]
    _overridable(
        report,
        "no_rootful_docker",
        not reachable,
        f"a rootful Docker socket is accessible ({', '.join(reachable)})",
        override,
    )
    return report


def _owner(path: Path) -> int | None:
    try:
        return path.stat().st_uid
    except OSError:
        return None


@dataclass(frozen=True)
class _ImagePolicy:
    enforce: bool
    approved: str | None  # the record's ID when enforcing


def _image_policy(config: Config, report: Report) -> _ImagePolicy | None:
    """Select once, and read the approval record when enforcing. Every failure is a
    named check and returns None; none of them means "not enforced". Details carry
    only stable check names (and, for an unexpected error, its type name): no path,
    account or exception text."""
    try:
        selection = image_selection.select(config.data_dir)
    except image_selection.SelectionRefused as e:
        report.image_reason = e.check
        report.add("image_selection", False, e.check)
        return None
    except Exception as e:  # any other error fails closed, named, never "development"
        report.image_reason = "selection_error"
        report.add("image_selection", False, f"selection_error ({type(e).__name__})")
        return None
    report.image_enforced = selection.enforce
    report.image_reason = selection.reason
    if not selection.enforce:
        report.add("image_selection", True, f"not enforced ({selection.reason})")
        return _ImagePolicy(False, None)
    report.add("image_selection", True, f"enforced ({selection.reason})")
    try:
        record = approval.load_approval()
    except approval.ApprovalRefused as e:
        report.add("image_approval", False, e.check)
        return None
    except Exception as e:  # as above
        report.add("image_approval", False, f"approval_error ({type(e).__name__})")
        return None
    if record is None:
        report.add("image_approval", False, "approval_missing")
        return None
    report.add("image_approval", True, short_id(record.image_id))
    return _ImagePolicy(True, record.image_id)


# The reference that activation (U13b, G5c) moves to the approved ID. When enforcing it
# must agree with the record and the configured sandbox.image.
ACTIVE_REFERENCE = SandboxSettings().image


def short_id(image: str) -> str:
    """An image ID shortened for display: `sha256:` and 12 hex digits."""
    return image[:19]


async def check_runtime(docker: DockerCli, config: Config) -> Report:
    report = Report()
    policy = _image_policy(config, report)  # before any Docker call
    settings = config.sandbox
    info_call = await docker.call("info", "--format", "{{json .}}", timeout=20)
    if not info_call.ok:
        report.add("endpoint", False, f"{docker.host}: {info_call.stderr.strip()[:300]}")
        return report
    try:
        info = json.loads(info_call.stdout)
    except ValueError:
        report.add("endpoint", False, "docker info returned invalid JSON")
        return report
    report.add("endpoint", True, docker.host)
    options = [str(o) for o in info.get("SecurityOptions") or []]
    report.add(
        "rootless",
        any(o.startswith("name=rootless") for o in options),
        "the Docker endpoint is not rootless",
    )
    report.add(
        "seccomp",
        any(o.startswith("name=seccomp") for o in options),
        "seccomp is not available",
    )
    report.add(
        "cgroup_v2",
        str(info.get("CgroupVersion")) == "2",
        f"cgroup version {info.get('CgroupVersion')!r}, need 2",
    )
    missing = [
        name
        for name, key in (("memory", "MemoryLimit"), ("pids", "PidsLimit"), ("cpu", "CpuCfsQuota"))
        if not info.get(key)
    ]
    report.add(
        "cgroup_controllers",
        not missing,
        f"controller(s) not delegated: {', '.join(missing)}",
    )
    # The one resolution of the tag for this run: everything after uses the ID.
    image = await docker.call("image", "inspect", "--format", "{{.Id}}", "--", settings.image)
    resolved = image.stdout.strip() if image.ok else ""
    if not image.ok:
        report.add("sandbox_image", False, f"image {settings.image} not found; build it first")
        return report
    if not IMAGE_ID.fullmatch(resolved):
        report.add("sandbox_image", False, f"image {settings.image} did not resolve to a full ID")
        return report
    report.add("sandbox_image", True, short_id(resolved))
    if policy is not None and policy.enforce:
        approved = policy.approved or ""
        ok = resolved == approved
        detail = (
            f"{settings.image} resolves to {short_id(resolved)}, not the approved"
            f" {short_id(approved)}"
        )
        if ok and settings.image != ACTIVE_REFERENCE:
            # Complete eligibility (B7 A7): the record and the active reference together.
            # A configuration naming the approved ID itself must not stand in for the
            # activation (G5c), which moves only ACTIVE_REFERENCE.
            active = await docker.call(
                "image", "inspect", "--format", "{{.Id}}", "--", ACTIVE_REFERENCE
            )
            active_id = active.stdout.strip() if active.ok else ""
            ok = active_id == approved
            detail = (
                f"{ACTIVE_REFERENCE} resolves to {short_id(active_id) or 'nothing'}, not the"
                f" approved {short_id(approved)}: not activated"
            )
        report.add("image_approved", ok, detail)
    if report.ok:
        report.image_id = resolved
    return report


async def prepare_runtime(config: Config) -> tuple[SandboxRunner | None, Report]:
    """A runner when every runtime check passes, else None and the reasons. The runner
    creates every container by the image ID resolved here (B7 U14)."""
    try:
        docker = DockerCli(config.runtime.docker_host, config.runtime.docker_binary)
    except SandboxError as e:
        report = Report()
        report.add("endpoint", False, str(e))
        return None, report
    report = await check_runtime(docker, config)
    report.docker = docker
    if report.ok and report.image_id is None:
        report.add("sandbox_image", False, "the sandbox image was not resolved to an ID")
    if not report.ok:
        return None, report
    runner = SandboxRunner(
        config.sandbox,
        docker,
        image_id=report.image_id,
        image_enforced=report.image_enforced is True,
    )
    return runner, report


def gate_hostile_content(
    config: Config, runner: SandboxRunner | None, report: Report
) -> SandboxRunner | None:
    """The hostile-content gate (SP1, R50): untrusted content (pages, images)
    runs in sandboxes only under the dedicated service account. Outside lab mode
    (synthetic content), the runner is withheld unless the account checks pass
    cleanly: no failure and nothing allowed only by the developer override.
    Every entry point that hands real content to a sandbox goes through this."""
    if runner is None or config.net.lab.enabled:
        return runner
    account = check_account(config)
    if account.ok and not account.warnings:
        return runner
    names = [c.name for c in account.failures + account.warnings]
    report.add(
        "dedicated_account",
        False,
        "sandbox stages run untrusted content only under the dedicated service"
        " account; account checks did not pass cleanly (" + ", ".join(names) + ")",
    )
    return None


async def hostile_content_runtime(config: Config) -> tuple[SandboxRunner | None, Report]:
    """`prepare_runtime` followed by the hostile-content gate."""
    runner, report = await prepare_runtime(config)
    return gate_hostile_content(config, runner, report), report


async def check_network(
    docker: DockerCli,
    settings: SandboxSettings,
    runner: SandboxRunner,
    *,
    network: str | None = None,
    probe: bool = True,
    namespace: RootlessNamespace | None = None,
) -> Report:
    report = Report()
    network = network or settings.network
    net_call = await docker.call("network", "inspect", "--format", "{{json .}}", network)
    if not net_call.ok:
        report.add("network_exists", False, f"network {network} not found")
        return report
    net = json.loads(net_call.stdout)
    report.add("network_internal", net.get("Internal") is True, f"{network} is not internal")
    attached = sorted(c.get("Name", "") for c in (net.get("Containers") or {}).values())
    # Job containers of any instance (`bs-<instance>-<role>-...`) are expected.
    others = [n for n in attached if n != settings.proxy_container and not _JOB_NAME.match(n)]
    report.add(
        "network_members",
        not others,
        f"unexpected container(s) on {network}: {', '.join(others)}",
    )
    jobs = [n for n in attached if _JOB_NAME.match(n)]
    report.add(
        "single_untrusted_container",
        len(jobs) <= 1,
        f"{len(jobs)} job containers share {network}: {', '.join(jobs)}",
    )
    _check_gateway(report, net, docker, namespace)
    report.add(
        "proxy_attached",
        settings.proxy_container in attached,
        f"{settings.proxy_container} is not on {network}",
    )
    proxy = await docker.call(
        "container", "inspect", "--format", "{{json .}}", settings.proxy_container
    )
    if proxy.ok:
        inspected = json.loads(proxy.stdout)
        problems = proxy_hardening_problems(inspected)
        report.add("proxy_hardened", not problems, "; ".join(problems))
    else:
        inspected = None
        report.add("proxy_hardened", False, f"{settings.proxy_container} not found")
    if runner.image_enforced:
        # B7 U14: the proxy is created outside the runner (Compose), so its image is
        # checked on the container itself, never through the tag.
        running = inspected.get("Image") if isinstance(inspected, dict) else None
        report.add(
            "proxy_image",
            running == runner.image_id,
            f"{settings.proxy_container} does not run the approved image",
        )
    if probe and report.ok:
        report.checks.append(await _egress_probe(runner, network))
    return report


def bridge_name(net: dict) -> str:
    """The Linux bridge Docker created for a network."""
    opts = net.get("Options") or {}
    return opts.get("com.docker.network.bridge.name") or "br-" + str(net.get("Id", ""))[:12]


def _check_gateway(
    report: Report, net: dict, docker: DockerCli, namespace: RootlessNamespace | None
) -> None:
    """SP1: the sandbox bridge must hold no address in the rootless namespace, so
    sandboxes have no gateway into it (mandatory). The inspected namespace must
    contain that bridge, so the check can never pass on another namespace's
    addresses. Defense in depth: nothing in it listens on a non-loopback address."""
    name = net.get("Name", "")
    inhibited = (net.get("Options") or {}).get(INHIBIT_IPV4) == "true"
    try:
        ns = namespace or RootlessNamespace.for_endpoint(docker.host)
        interfaces = ns.interfaces()
        local = ns.local_ipv4()
        exposed = ns.exposed_listeners()
    except NamespaceUnavailable as e:
        report.add("gateway_inhibited", False, f"cannot inspect the rootless namespace: {e}")
        report.add("rootless_listeners", False, f"cannot inspect the rootless namespace: {e}")
        return
    where = ns.describe()
    bridge = bridge_name(net)
    if bridge not in interfaces:
        detail = f"the inspected namespace {where} does not contain {name}'s bridge {bridge}"
        report.add("gateway_inhibited", False, detail)
        report.add("rootless_listeners", False, detail)
        return
    subnets = []
    for cfg in (net.get("IPAM") or {}).get("Config") or []:
        try:
            subnets.append(ipaddress.ip_network(cfg.get("Subnet", ""), strict=False))
        except ValueError:
            continue
    in_subnet = sorted(
        a for a in local for n in subnets if n.version == 4 and ipaddress.ip_address(a) in n
    )
    problems = []
    if not inhibited:
        problems.append(f"{name} lacks {INHIBIT_IPV4}=true")
    if not subnets:
        problems.append(f"{name} has no IPv4 subnet to check")
    if in_subnet:
        problems.append(f"the rootless namespace holds {', '.join(in_subnet)} on {name}")
    report.add(
        "gateway_inhibited",
        not problems,
        "; ".join(problems) + f" (namespace {where})" if problems else f"namespace {where}",
    )
    report.add(
        "rootless_listeners",
        not exposed,
        f"non-loopback listener(s) in the rootless namespace {where}: "
        + ", ".join(str(li) for li in exposed[:10]),
    )


def proxy_hardening_problems(inspect: dict) -> list[str]:
    """What is missing from a proxy container's hardening (KTD10)."""
    cfg = inspect.get("Config") or {}
    host = inspect.get("HostConfig") or {}
    problems = []
    if not (inspect.get("State") or {}).get("Running"):
        problems.append("not running")
    user = str(cfg.get("User") or "").split(":", 1)[0]
    if user in ("", "0", "root"):
        problems.append("runs as root")
    if "ALL" not in [c.upper() for c in host.get("CapDrop") or []]:
        problems.append("capabilities not dropped")
    if host.get("CapAdd"):
        problems.append("capabilities added")
    if host.get("Privileged"):
        problems.append("privileged")
    if not host.get("ReadonlyRootfs"):
        problems.append("root filesystem writable")
    if not any(str(o).startswith("no-new-privileges") for o in host.get("SecurityOpt") or []):
        problems.append("no-new-privileges not set")
    if not host.get("Memory"):
        problems.append("no memory limit")
    if not host.get("PidsLimit") or host["PidsLimit"] <= 0:
        problems.append("no PID limit")
    if not (host.get("NanoCpus") or host.get("CpuQuota")):
        problems.append("no CPU limit")
    if any(m.get("RW") for m in inspect.get("Mounts") or []):
        problems.append("writable mount")
    if host.get("NetworkMode") == "host":
        problems.append("host network")
    return problems


async def _egress_probe(runner: SandboxRunner, network: str) -> Check:
    spec = SandboxSpec(role="probe", command=("python3", "-c", EGRESS_PROBE), network=network)
    try:
        job = f"preflight-{int(time.time())}-{secrets.token_hex(4)}"
        result = await runner.run(spec, job=job, attempt=0)
    except SandboxError as e:
        return Check("direct_egress_blocked", False, f"probe could not run: {e}")
    if result.output is None:
        return Check("direct_egress_blocked", False, f"probe {result.status}: {result.error}")
    leaks = [k for k, v in result.output.items() if v in ("connected", "resolved")]
    if leaks:
        return Check("direct_egress_blocked", False, f"direct egress possible: {', '.join(leaks)}")
    return Check("direct_egress_blocked", True, json.dumps(result.output, sort_keys=True))
