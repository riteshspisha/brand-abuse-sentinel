"""The Compose wrapper: every Compose start of a sandbox-image service, by image ID only
(B7 plan, U13c: "Compose (F6)"; KTD12, invariant I-IMG).

    compose_gate.py --host unix://... --stack {sandbox,lab} --config ABS up [--force-recreate]
    compose_gate.py --host unix://... --stack {sandbox,lab} --config ABS {start,restart}
    compose_gate.py --host unix://... --stack {sandbox,lab} --config ABS recover
    compose_gate.py --host unix://... --stack {sandbox,lab} {stop,down,ps,logs}

Run with the installed interpreter under `-I -B`. It prints one JSON report line on
stdout. `docker/compose.yaml` (`egress-proxy`) and `docker/lab.compose.yaml`
(`lab-proxy`, `lab-sandbox-proxy`) take their image from `BS_SANDBOX_IMAGE`, which has
no default (`${BS_SANDBOX_IMAGE:?}`), with `pull_policy: never`, so a Compose run
outside this wrapper cannot start them at all. The wrapper never passes a name there.

The grammar is closed: the wrapper builds the whole Compose command line itself from a
stack and an action. Nothing the caller writes reaches Compose, so no Compose option,
alias, file, profile, project or subcommand can be smuggled in. Anything else
(`create`, `run`, `exec`, `pull`, `build`, `rm`, ...) is refused as unsupported.

Actions, by what they do:
- **Starting** (`up` creates or recreates, then starts; `start` and `restart` start
  existing containers). They need an explicit, validated configuration (`--config`, an
  absolute path; `data_dir` absolute; no `BRANDSENTINEL_*` variable: D4), then the U14
  selection rule (`brandsentinel.store.image_selection`), unchanged:
  - **enforced** (the anchor's account, or a production-class store): only as the
    anchor's account, under the image lock (`image_common.py`, shared with
    `image_gate.py`). It reads the root-owned approval record (`brandsentinel.store.
    approval`), and requires the complete eligibility that U13b defines: the record names
    an ID, and both `brandsentinel-sandbox:local` and the configured `sandbox.image`
    resolve to that ID. Between approval and activation they differ, so starts are
    refused (`not_activated`), as U14 refuses sandbox stages. The variable is set to the
    record's ID.
  - **not enforced** (a development host, or another account on a host with an anchor
    and a non-production store): `sandbox.image` is resolved to an ID once, no lock, no
    record.
  **Only the wrapper starts, and only by verified container ID** (U13 P-1). Compose
  never chooses what starts: `up` runs Compose as `up --no-start` (create or recreate
  only), and `start` and `restart` do not run Compose at all. The wrapper then lists
  the stack's containers, requires every sandbox-image container (by fixed name and by
  Compose labels) to be on the ID (`container_not_eligible`, `container_missing`,
  `container_unknown`), requires every other service's container (`lab-web`) to be
  present and on its pinned image, and starts or restarts exactly the containers it
  checked, by their container IDs (`docker start <ID>`). A container's image never changes, so
  this never starts another image, whatever appears later: Compose's own `start` and
  `restart` list the project again and start everything found then, so a create from a
  killed earlier operation landing after a check would be started
  (docs/residual-review-findings/fix-b7-u13-compose-lock-and-start.md).
  For `start` and `restart` a failed check is a refusal before anything changed; after
  `up` it is a failure, and nothing is started. The stacks need nothing else from
  Compose's start phase (no `depends_on`, hooks, secrets or configs; a test keeps it so).
  After the start (or a failure, or an interruption), the wrapper re-reads the record
  and the references (enforced, still under the lock), then checks every sandbox-image
  container of the stack: one on another image ID is removed (`docker rm --force`) and
  the run fails. That check is containment, for what the daemon completes late.
- **Not starting** (`stop`, `down`, `ps`, `logs`): no configuration, no record, no lock.
  The variable is set to an inert ID that names no image and cannot be made to (an
  all-zero digest is not a valid tag), so stopping and rollback work even with a
  missing or unsafe record, and `pull_policy: never` keeps it from being fetched. They
  are still refused as root, with a `.env` in the project directory, or with a missing
  Compose file.

Compose runs in its own process group: the Docker CLI and the Compose plugin, which the
CLI runs as a plain child in its own group (docker/cli 29.10.1, `tryPluginRun`,
`PluginRunCommand`: no `SysProcAttr`); on a signal or the timeout the whole group is
killed. If the wrapper itself is SIGKILLed, only the CLI has a parent-death signal; the
plugin ends when the CLI's plugin socket closes (EOF cancels its context), a few
milliseconds later (measured on a real daemon, 2026-12-09).

**The image lock spans every child** (U13 P-1, PF-1). On an enforced start or `recover`, every child
the wrapper starts while it holds the lock (Compose, and every Docker CLI call) gets the
lock's descriptor, so it holds the lock's open file description until it ends: a
Compose tree that outlives a killed wrapper still holds the lock, and no activation,
restore or other start can begin until it has ended. The Docker CLI and the plugin
are Go programs; Go starts children with only the descriptors it does not mark
close-on-exec, and it never marks inherited ones, so the plugin inherits it (checked
offline with stand-ins built with the same Go release; the real binaries are checked only
in the real-daemon test, not yet run). This applies to enforced starts and `recover`
only: development starts and `stop`, `down`, `ps` and `logs` take no lock. If an
orphaned process keeps the lock, every holder waits and times out (exit 7; the report
lists the processes that have the lock open, waiters included; empty means unknown):
end that process, then `recover`. A recovery holds the lock while it settles (at most
about SETTLE_TIMEOUT seconds plus 1 s: each event query is bounded by the time left, but
never by less than 1 s). What the
lock cannot cover is the daemon: a request already sent may complete after every
client has ended (service times up to about 0.8 s were measured).

**Recovery after an abnormal end** (U13 P-1, PF-2'). Before its first change, an
enforced start writes a marker, `compose-<stack>.intent`, beside the lock (in the
account's private, checked lock directory; written to a temporary name and renamed, so
it is whole or absent). Only a run that passes removes it, or one that recovered and
was then refused before any change of its own (except by a container check, which may
be seeing a late create), so it survives a kill, a failure or an
interruption (not a reboot: the directory is on tmpfs, and a reboot also ends the
daemon's work). A start that finds it first recovers, under the lock and before any
check: it waits until the stack is quiet (no container or network event of the stack
for SETTLE_QUIET seconds, by bounded `docker events --since --until` windows that
overlap), then contains against the record as it is now. An answer is complete only if
the CLI wrote at most MAX_OUTPUT bytes and it ends with a newline; anything else counts
as activity. A failed or unreadable event query is `settle_failed`, no quiet window
observed by the deadline is `settle_timeout`,
and a containment that leaves anything unknown is `recovery_failed` (exit 4 each,
marker kept, nothing started). Recovery tells debris from an anomaly: a wrong-image
container that never started is removed without force (the daemon refuses that for a
running one) and the start continues; one that had started, or was running when
removed, is removed by force, and the start then stops (`recovery_anomaly`, exit 4) for
an operator's review: the marker attests an interrupted operation, not where every
container came from. The marker then says `review`, and every start refuses
(`review_pending`, exit 3) until an operator runs `recover`. Recovery removes by the
inspected container ID and reports each removed container's ID, image ID and start
time (`recovery.removed`). A marker that is not a private, single-link regular file
of the account, or does not parse exactly, is refused (`marker_unsafe`,
`marker_corrupt`, exit 3) and left as it is, for the operator. `recover` does only this,
with or without a marker, and writes one first, so a failed `recover` is retried by the
next start; it is safe at any time (it removes only sandbox-image containers that are not
on the record's ID). A quiet interval is a heuristic, not proof that nothing is in
flight: prevention never depends on it (see the start by verified ID above).

Isolation of the Compose run: a fixed environment (PATH, LC_ALL, the variable, and a
private, empty Docker configuration directory as DOCKER_CONFIG and HOME), so no
inherited `BS_SANDBOX_IMAGE`, `COMPOSE_*` or `DOCKER_*` variable, Docker context, CLI
configuration, credential helper, proxy setting or user plugin directory applies. The
Compose plugin is found only in the system plugin directories. The project directory is
the tree's `docker/`; an empty env file is passed, and a `.env` there is refused. Every
Docker call names `--host`.

The account controls its own daemon: a manual `docker compose` (with the variable set
by hand), `docker tag` or `docker run` outside this wrapper bypasses it (an accident
control, AGENTS.md section 3). The G8 rollback start from the M8 tree's own Compose
files is the plan's one allowed start outside the wrapper (runbook, "Rollback").

Exit codes (as image_gate.py): 0 pass; 2 usage or unsupported; 3 refused (before
anything changed, apart from a recovery's containment); 4 Compose, Docker, a start, a
re-read, settling or containment failed (the report says what runs now); 5 interrupted
(likewise); 6 any other error (named by its type); 7 the image lock was not obtained in
time.
"""

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load_common():
    """image_common.py from beside this file, by path, once per process (as image_gate)."""
    path = HERE / "image_common.py"
    name = "_brandsentinel_image_common_" + hashlib.sha256(str(path).encode()).hexdigest()[:16]
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules[name]
            raise
    return module


common = _load_common()
Refused, Failed, LockTimeout, Interrupted = (
    common.Refused, common.Failed, common.LockTimeout, common.Interrupted
)  # fmt: skip
safe = common.safe

DOCKER_DIR = HERE.parent.parent / "docker"  # the tree's own Compose files; tests replace it
VARIABLE = "BS_SANDBOX_IMAGE"
# Names no image: no image has the all-zero digest, and a 64-hex repository name is not a
# valid tag, so no `docker tag` can make it one (to be confirmed in the integrated gate).
INERT = "sha256:" + "0" * 64
COMPOSE_TIMEOUT = 600.0
REAP_TIMEOUT = 30.0  # after a kill: how long the wrapper waits for Compose's pipes
OUTPUT_TAIL = 2048
LOG_LINES = "500"
CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
# Recovery (PF-2'). The quiet interval is a provisional parameter (as K's 2 s bound), not a
# measured maximum of the daemon's work; windows overlap so an event logged at a window's
# end is still seen.
SETTLE_QUIET = 2.0
SETTLE_TIMEOUT = 60.0
SETTLE_OVERLAP = 0.5
MARKER_MAX = 4096
NEVER_STARTED = "0001-01-01T00:00:00Z"  # Docker's StartedAt of a container never started
MARKER_KEYS = frozenset({"v", "stack", "action", "pid", "started"})


# lab-web's image as docker/lab.compose.yaml pins it (a test keeps the two equal).
LAB_WEB_IMAGE = (
    "nginxinc/nginx-unprivileged:1.30.5-alpine"
    "@sha256:15c994d10d6d78658721c3bcafff14cb281fba2a4bdf9d5ba92c416a472516e3"
)


@dataclass(frozen=True)
class Stack:
    file: str
    profiles: tuple[str, ...]
    project: str  # the file's `name:`
    services: tuple[str, ...]  # the sandbox-image services
    containers: tuple[str, ...]  # their fixed container names
    others: tuple[str, ...]  # the other services' fixed container names (pinned images)
    networks: tuple[str, ...]  # the stack's network names
    pinned: dict = field(default_factory=dict)  # other container -> its Compose file image

    @property
    def start_order(self) -> tuple[str, ...]:
        return self.others + self.containers


STACKS = {
    "sandbox": Stack("compose.yaml", ("sandbox",), "brandsentinel", ("egress-proxy",),
                     ("bs-egress-proxy",), (), ("bs_sandbox", "bs_egress")),
    "lab": Stack("lab.compose.yaml", (), "brandsentinel-lab",
                 ("lab-proxy", "lab-sandbox-proxy"), ("bs-lab-proxy", "bs-lab-sandbox-proxy"),
                 ("bs-lab-web",), ("bs_lab", "bs_lab_edge", "bs_lab_sandbox"),
                 {"bs-lab-web": LAB_WEB_IMAGE}),
}  # fmt: skip
# Compose creates (never starts) for `up`; the wrapper starts by verified ID.
UP = ("up", "--no-start", "--no-build", "--pull", "never")
STARTING = ("up", "start", "restart")
RECOVER = "recover"
REVIEW = "review"  # a marker that stops every start until an operator runs `recover`
NOT_STARTING = {"stop": ("stop",), "down": ("down",), "ps": ("ps", "--all"),
                "logs": ("logs", "--no-color", "--tail", LOG_LINES)}  # fmt: skip
COMPOSE_ARGS = {"up": UP, **NOT_STARTING}
ACTIONS = (*STARTING, RECOVER, *NOT_STARTING)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise Refused("usage", message)


def parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="compose_gate.py", allow_abbrev=False, add_help=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--docker", default=common.DOCKER)
    ap.add_argument("--stack", required=True, choices=sorted(STACKS))
    ap.add_argument("--config")
    ap.add_argument("--lock-timeout", type=_timeout, default=common.DEFAULT_LOCK_TIMEOUT)
    ap.add_argument("action")
    ap.add_argument("--force-recreate", action="store_true")
    return ap


def _timeout(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("not a number") from None
    if not 0 < number <= common.MAX_LOCK_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be in (0, {common.MAX_LOCK_TIMEOUT:g}]")
    return number


# --- configuration and selection (D4, U14) -----------------------------------------------


def load_explicit_config(path: str | None):
    """The configuration for a start: given explicitly, absolute, validated, with an
    absolute data_dir and no store variable. Never inferred from the working directory."""
    if not path:
        raise Refused("config_required", "a start needs --config")
    if not os.path.isabs(path):
        raise Refused("config_not_absolute", "--config must be an absolute path")
    if any(k.startswith("BRANDSENTINEL_") for k in os.environ):
        raise Refused("store_variable", "a BRANDSENTINEL_* variable is set")
    from brandsentinel import config as configuration

    try:
        config = configuration.load_config(Path(path))
    except configuration.ConfigError:
        raise Refused("config_invalid", "the configuration does not load") from None
    if not config.data_dir.is_absolute():
        raise Refused("data_dir_relative", "data_dir must be absolute")
    return config


def select(config):
    """(enforce, reason, account UID or None), by U14's rule, unchanged."""
    from brandsentinel.store import image_selection

    try:
        facts = image_selection.gather(config.data_dir)
        selection = image_selection.decide(facts)
    except image_selection.SelectionRefused as exc:
        raise Refused(exc.check, "image selection") from None
    return selection.enforce, selection.reason, facts.account_uid


def current_record() -> str | None:
    """The record's ID now, None when it is missing or unsafe (nothing is eligible)."""
    try:
        return read_record()
    except Refused:
        return None


def read_record() -> str | None:
    from brandsentinel.store import approval

    try:
        record = approval.load_approval()
    except approval.ApprovalRefused as exc:
        raise Refused("record_" + exc.check.split("_", 1)[1], "the approval record") from None
    return None if record is None else record.image_id


def eligible(docker, config) -> str:
    """The record's ID, if the complete eligibility holds now (under the lock)."""
    record = read_record()
    if record is None:
        raise Refused("record_missing", "no approval record: nothing may be started")
    references = dict.fromkeys((common.LOCAL_TAG, config.sandbox.image))
    for ref in references:
        if docker.resolve(ref) != record:
            raise Refused("not_activated", f"{safe(ref)} does not resolve to the approved ID")
    return record


def development_id(docker, config) -> str:
    resolved = docker.resolve(config.sandbox.image)
    if resolved is None:
        raise Refused("image_missing", f"{safe(config.sandbox.image)} names no image")
    return resolved


# --- Compose -----------------------------------------------------------------------------


def check_project(stack: Stack) -> Path:
    directory = DOCKER_DIR
    with contextlib.suppress(FileNotFoundError):
        os.lstat(directory / ".env")
        raise Refused("env_file_present", "a .env file in the Compose project directory")
    compose_file = directory / stack.file
    if not compose_file.is_file() or compose_file.is_symlink():
        raise Refused("compose_file", "the Compose file is missing or not a regular file")
    return compose_file


def compose_argv(docker, stack: Stack, compose_file: Path, env_file: Path, action: str,
                 force_recreate: bool) -> list[str]:  # fmt: skip
    argv = ["compose", "--project-directory", str(DOCKER_DIR), "--file", str(compose_file)]
    for profile in stack.profiles:
        argv += ["--profile", profile]
    argv += ["--env-file", str(env_file), "--ansi", "never", *COMPOSE_ARGS[action]]
    if force_recreate:
        argv.append("--force-recreate")
    return docker.argv(*argv)


def _kill_group(child: subprocess.Popen) -> None:
    """SIGKILL Compose's whole process group: the Docker CLI and the Compose plugin it
    runs as its own child. Then reap, with a bound: a process outside the group that
    still holds the pipes cannot keep the wrapper (and its lock) waiting."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(child.pid, signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError):
        child.kill()
    try:
        child.communicate(timeout=REAP_TIMEOUT)
    except subprocess.TimeoutExpired:
        for stream in (child.stdout, child.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        child.wait(timeout=REAP_TIMEOUT)


def run_compose(argv: list[str], env: dict, report: dict, keep: tuple[int, ...] = ()) -> int:
    """Compose in its own process group, its CLI dying with the wrapper, with the
    descriptors in `keep` (the held lock, PF-1). It is started with signals held, so a
    signal cannot leave it unrecorded. On any exception (a signal, the timeout) the group
    is killed and reaped before the exception goes on: a request already sent may still
    complete in the daemon, which containment then sees."""
    child = None
    try:
        # The child is bound while signals are held, and the cleanup below already covers
        # it when the mask is restored: a signal pending since the spawn is delivered
        # there, inside this try, never between the spawn and the cleanup.
        with common.signals_held():
            try:
                child = subprocess.Popen(  # noqa: S603 - argv built here, absolute executable
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    process_group=0,
                    preexec_fn=common.die_with_parent(),
                    pass_fds=keep,
                )
            except OSError as exc:
                raise Failed("compose_unavailable", type(exc).__name__) from None
        out, err = child.communicate(timeout=COMPOSE_TIMEOUT)
    except BaseException as exc:
        if child is not None:
            with common.signals_held():
                _kill_group(child)
        if isinstance(exc, subprocess.TimeoutExpired):
            raise Failed("compose_timeout", "Compose did not finish; it was killed") from None
        raise
    report["compose_exit"] = child.returncode
    report["compose_output"] = safe(err[-OUTPUT_TAIL:], OUTPUT_TAIL * 4)
    report["_stdout"] = out
    return child.returncode


def _image_of(docker, container: str) -> str:
    """The container's image ID, "absent", or "unknown" (any other answer or failure)."""
    found = _identity(docker, container)
    return found if isinstance(found, str) else found[1]


def stack_containers(docker, stack: Stack) -> tuple[list[str], bool]:
    """Every container of the stack's sandbox-image services: the fixed names, plus any
    container carrying their Compose project and service labels (a recreate's temporary
    name, a second instance). The flag says whether the label listing succeeded."""
    found = list(stack.containers)
    complete = True
    for service in stack.services:
        try:
            rc, out, _ = docker.run(
                "ps", "--all", "--no-trunc", "--format", "{{.ID}}",
                "--filter", f"label=com.docker.compose.project={stack.project}",
                "--filter", f"label=com.docker.compose.service={service}",
            )  # fmt: skip
        except Failed:
            rc, out = 1, ""
        if rc != 0:
            complete = False
            continue
        found += [line.strip() for line in out.splitlines() if line.strip()]
    return list(dict.fromkeys(found)), complete


def contain(docker, stack: Stack, expected: str | None, *, classify: bool = False,
            removed: dict | None = None) -> dict:  # fmt: skip
    """Each sandbox-image container of the stack: "ok" (on `expected`), "absent",
    "removed" (it ran another image and was removed), "remove_failed" or "unknown".
    With no expected ID (the approval was withdrawn), every one present is removed.
    A Docker failure on one container never stops the others from being checked.

    With `classify` (recovery), a removal says whether the container had ever started:
    "removed" is debris that never ran (created but never started, removed without
    force, which the daemon refuses for a running container); "removed_started" had
    started, or was running when removed: an execution anomaly, not debris. In recovery,
    removal goes by the inspected container ID, and `removed` receives each removed
    container's ID, image ID and start time, for the operator's review."""
    names, complete = stack_containers(docker, stack)
    state = {} if complete else {"(listing)": "unknown"}
    for name in names:
        found = _identity(docker, name)
        current = found if isinstance(found, str) else found[1]
        if current == "absent":
            if name in stack.containers:
                state[name] = "absent"
            continue
        if expected is not None and current == expected:
            state[name] = "ok"
            continue
        known = not isinstance(found, str)
        target = found[0] if classify and known else name  # by the inspected ID in recovery
        if classify and removed is not None and known:
            removed[name] = {"id": found[0], "image": found[1], "started_at": safe(found[2], 40)}
        ran = not classify or not known or found[2] != NEVER_STARTED
        if not ran:
            with contextlib.suppress(Failed):
                docker.run("rm", target)  # never forced: fails if it started meanwhile
            if _image_of(docker, target) == "absent":
                state[name] = "removed"
                continue
            ran = True
        with contextlib.suppress(Failed):
            docker.run("rm", "--force", target)
        gone = _image_of(docker, target) == "absent"
        state[name] = ("removed_started" if classify else "removed") if gone else "remove_failed"
    return state


def _identity(docker, container: str) -> tuple[str, str, str] | str:
    """(container ID, image ID, start time as Docker reports it), "absent", or "unknown"
    (any other answer or failure). A start time other than Docker's zero time
    (NEVER_STARTED) counts as started: an unrecognised answer is never taken for debris."""
    try:
        rc, out, err = docker.run(
            "container", "inspect", "--format", "{{.Id}} {{.Image}} {{.State.StartedAt}}",
            container,
        )  # fmt: skip
    except Failed:
        return "unknown"
    if rc != 0:
        return "absent" if "No such" in err else "unknown"
    parts = out.split()
    if len(parts) != 3 or not CONTAINER_ID.fullmatch(parts[0]):
        return "unknown"
    if not common.IMAGE_ID.fullmatch(parts[1]):
        return "unknown"
    return parts[0], parts[1], parts[2]


def verify(docker, stack: Stack, image: str, *, refuse: bool) -> list[tuple[str, str]]:
    """What to start, by container ID: the stack's fixed-name containers present now, once
    every sandbox-image container (by fixed name and by Compose labels) is on `image`.
    A container's image never changes, so starting exactly these IDs never starts another
    image, whatever the daemon completes later (prevention, U13 P-1). Before anything
    changed (`start`, `restart`) a failed check is a refusal; after Compose (`up`) it is
    a failure, and nothing is started."""
    error = Refused if refuse else Failed
    names, complete = stack_containers(docker, stack)
    if not complete:
        raise error("container_unknown", "the stack's containers could not be listed")
    ids = {}
    for name in names:
        found = _identity(docker, name)
        if found == "unknown":
            raise error("container_unknown", "a sandbox-image container could not be inspected")
        if found == "absent":
            if name in stack.containers:
                raise error("container_missing", "a sandbox-image service has no container (up)")
            continue
        container_id, current, _started_at = found
        if current != image:
            raise error("container_not_eligible",
                        "a sandbox-image container runs another image ID (use up)")  # fmt: skip
        ids[name] = container_id
    for name in stack.others:  # pinned images of their own: present and on that image
        found = _identity(docker, name)
        if found == "unknown":
            raise error("container_unknown", "a container of the stack could not be inspected")
        if found == "absent":
            raise error("container_missing", "a service of the stack has no container (up)")
        try:
            pinned = docker.resolve(stack.pinned[name])
        except Failed:
            raise error("container_unknown", "a pinned image could not be resolved") from None
        if found[1] != pinned:
            raise error("container_not_eligible", "a container is not on its pinned image")
        ids[name] = found[0]
    return [(name, ids[name]) for name in stack.start_order]


def start_verified(docker, action: str, pinned: list[tuple[str, str]], report: dict) -> None:
    """`docker start` (or `restart`) each verified container ID, never a name."""
    verb = "restart" if action == "restart" else "start"
    started = report["started"] = {}
    for name, container_id in pinned:
        try:
            rc, _out, _err = docker.run(verb, container_id)
        except Failed:
            rc = 1
        started[name] = "started" if rc == 0 else "failed"
    if "failed" in started.values():
        raise Failed("start_failed", f"docker {verb} failed for a verified container")


# --- recovery after an abnormal end (PF-2') ------------------------------------------------


def _marker_name(stack_key: str) -> str:
    return f"compose-{stack_key}.intent"


def read_marker(directory: int, stack_key: str, owner: int) -> dict | None:
    """The stack's marker in the lock directory, or None. Anything but a private,
    single-link regular file of `owner` that parses exactly is refused: never followed,
    never read past MARKER_MAX, never changed here."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    try:
        fd = os.open(_marker_name(stack_key), flags, dir_fd=directory)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refused("marker_unsafe", f"recovery marker: {type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != owner
            or st.st_nlink != 1
            or st.st_mode & 0o077
            or st.st_size > MARKER_MAX
        ):
            raise Refused("marker_unsafe", "the recovery marker is not a private file of its own")
        data = os.read(fd, MARKER_MAX + 1)
    finally:
        os.close(fd)
    if len(data) > MARKER_MAX:
        raise Refused("marker_unsafe", "the recovery marker is too large")
    try:
        value = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("marker_corrupt", "the recovery marker does not parse") from None
    if (
        not isinstance(value, dict)
        or set(value) != MARKER_KEYS
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["stack"] != stack_key
        or value["action"] not in (*STARTING, RECOVER, REVIEW)
        or type(value["pid"]) is not int
        or value["pid"] <= 0
        or type(value["started"]) not in (int, float)
    ):
        raise Refused("marker_corrupt", "the recovery marker is not one of this stack's")
    return value


class Marker:
    """This run's marker: written before its first change, removed only on a clean end."""

    def __init__(self, directory: int, stack_key: str, action: str) -> None:
        self.directory, self.stack_key, self.action = directory, stack_key, action
        self.written = False

    def write(self) -> None:
        name = _marker_name(self.stack_key)
        temporary = name + ".new"
        body = json.dumps({"v": 1, "stack": self.stack_key, "action": self.action,
                           "pid": os.getpid(), "started": time.time()}).encode()  # fmt: skip
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        with common.signals_held():
            try:
                with contextlib.suppress(FileNotFoundError):  # a stale one: never followed
                    os.unlink(temporary, dir_fd=self.directory)
                fd = os.open(temporary, flags, 0o600, dir_fd=self.directory)
                try:
                    view = memoryview(body)
                    while view:
                        view = view[os.write(fd, view) :]
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(temporary, name, src_dir_fd=self.directory,
                           dst_dir_fd=self.directory)  # fmt: skip
            except OSError as exc:
                raise Refused("marker_unwritable", type(exc).__name__) from None
        self.written = True

    def clear(self, report: dict) -> None:
        with common.signals_held():
            try:
                os.unlink(_marker_name(self.stack_key), dir_fd=self.directory)
            except FileNotFoundError:
                pass
            except OSError as exc:  # left for the next start to recover: visible, not fatal
                report["marker"] = "clear_failed: " + type(exc).__name__
                return
        report["marker"] = "cleared"


def stack_events(docker, stack: Stack, since: float, until: float, timeout: float) -> int:
    """How many of the stack's container and network events the daemon logged in
    [since, until] (a truncated or incomplete answer counts as activity). A failed or
    unreadable answer is never quiet. The daemon keeps only its last events (256 in
    moby): far more events than that in one window could hide the stack's, which affects
    only this clean-up heuristic."""
    try:
        rc, out, _err, size = docker.run_sized(
            "events", "--since", f"{since:.6f}", "--until", f"{until:.6f}",
            "--format", "{{json .}}", "--filter", "type=container", "--filter", "type=network",
            timeout=timeout,
        )  # fmt: skip
    except Failed:
        rc, out, size = 1, "", 0
    if rc != 0:
        raise Failed("settle_failed", "the daemon's events could not be read")
    if size > common.MAX_OUTPUT or (out and not out.endswith("\n")):
        return 1 << 20  # cut short, or not ended by a newline: never quiet
    count = 0
    for line in out.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            kind = event["Type"]
            attributes = event["Actor"]["Attributes"]
            name = attributes.get("name")
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Failed("settle_failed", "an event could not be read") from None
        ours = attributes.get("com.docker.compose.project") == stack.project
        mine = name in stack.start_order if kind == "container" else name in stack.networks
        if kind in ("container", "network") and (mine or (kind == "container" and ours)):
            count += 1
    return count


def settle(docker, stack: Stack) -> dict:
    """Wait until the stack has been quiet for SETTLE_QUIET seconds, or fail closed."""
    deadline = time.monotonic() + SETTLE_TIMEOUT
    since = time.time()
    windows = events = 0
    while True:
        if time.monotonic() + SETTLE_QUIET >= deadline:
            raise Failed("settle_timeout", "the stack did not go quiet")
        time.sleep(SETTLE_QUIET)
        until = time.time()
        if until <= since:
            raise Failed("settle_failed", "the clock did not advance")
        budget = max(1.0, deadline - time.monotonic())
        count = stack_events(docker, stack, since, until, budget)
        windows += 1
        events += count
        if count == 0:
            return {"windows": windows, "events": events, "quiet": SETTLE_QUIET}
        since = max(since, until - SETTLE_OVERLAP)


def recover(docker, stack: Stack, recovery: dict) -> None:
    """Settle, then contain against the record as it is now (None removes every
    sandbox-image container). Under the lock, before any eligibility check."""
    recovery["settle"] = settle(docker, stack)
    with common.signals_held():
        record = current_record()
        recovery["record"] = record
        recovery["removed"] = {}
        recovery["containment"] = contain(docker, stack, record, classify=True,
                                          removed=recovery["removed"])  # fmt: skip
    states = recovery["containment"]
    recovery["anomaly"] = sorted(n for n, s in states.items() if s == "removed_started")
    if {"remove_failed", "unknown"} & set(states.values()):
        raise Failed("recovery_failed", "a container on another image may still exist: STOP")


def lock_open_by() -> list[dict]:
    """After a lock timeout: the processes (as /proc shows them to this account) that
    have the image lock open, with parent PID and command name. Best effort, for the
    report: a waiter has it open too, and an empty list means unknown. Links are read,
    never followed."""
    path = str(common.lock_path(os.geteuid()))
    found = []
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            descriptors = os.listdir(f"/proc/{entry.name}/fd")
        except OSError:
            continue
        for fd in descriptors:
            try:
                target = os.readlink(f"/proc/{entry.name}/fd/{fd}")
            except OSError:
                continue
            if target == path:
                found.append(_process(int(entry.name)))
                break
        if len(found) >= 32:
            break
    return sorted(found, key=lambda p: p["pid"])


def _process(pid: int) -> dict:
    try:
        text = open(f"/proc/{pid}/stat").read()  # noqa: SIM115 - one short read
        comm = text[text.index("(") + 1 : text.rindex(")")]
        ppid = int(text[text.rindex(")") + 2 :].split()[1])
    except (OSError, ValueError, IndexError):
        return {"pid": pid}
    return {"pid": pid, "ppid": ppid, "comm": safe(comm, 32)}


def _verdict(state: dict, compose_rc: int, reread: str | None) -> None:
    """In order: a container that may still run another image (STOP); a record or
    reference changed under the lock (STOP); a removed container; Compose's failure; a
    missing container."""
    if "remove_failed" in state.values() or "unknown" in state.values():
        raise Failed("containment_failed", "a container on another image may still run: STOP")
    if reread not in (None, "unchanged"):
        raise Failed("record_changed", "the approval or a reference changed under the lock: STOP")
    if "removed" in state.values():
        raise Failed("containment_mismatch", "a container ran another image ID; it was removed")
    if compose_rc != 0:
        raise Failed("compose_failed", "Compose failed")
    if "absent" in state.values():
        raise Failed("containment_missing", "a sandbox-image service has no container")


# --- the command ---------------------------------------------------------------------------


def command(a, report: dict) -> None:
    if os.geteuid() == 0:
        raise Refused("root_refused", "Compose runs as the account, never as root")
    if a.action not in ACTIONS:
        raise Refused("unsupported_command", f"{safe(a.action, 40)} is not supported")
    if a.force_recreate and a.action != "up":
        raise Refused("usage", "--force-recreate is only for up")
    stack = STACKS[a.stack]
    report.update(stack=a.stack, action=a.action)
    private = None
    try:
        private = Path(tempfile.mkdtemp(prefix="bs-compose-"))
        (private / "config.json").write_text("{}\n")
        env_file = private / "empty.env"
        env_file.write_bytes(b"")
        child_env = dict(common.CHILD_ENV, DOCKER_CONFIG=str(private), HOME=str(private))
        docker = common.Docker(a.docker, a.host, env=child_env)
        compose_file = check_project(stack)
        if a.action in NOT_STARTING:
            report["image_id"] = None
            env = dict(child_env, **{VARIABLE: INERT})
            argv = compose_argv(docker, stack, compose_file, env_file, a.action, False)
            if run_compose(argv, env, report) != 0:
                raise Failed("compose_failed", "Compose failed")
            if a.action in ("ps", "logs"):
                for line in report["_stdout"][: common.MAX_OUTPUT].splitlines():
                    sys.stderr.write(safe(line, 4096) + "\n")
            return
        config = load_explicit_config(a.config)
        enforce, reason, account = select(config)
        report.update(enforced=enforce, selection=reason)
        if not enforce:
            if a.action == RECOVER:
                raise Refused("not_enforced", "recover is only for an enforced stack")
            image = development_id(docker, config)
            _start(docker, stack, compose_file, env_file, child_env, image, a, report, None)
            return
        if account is None or os.geteuid() != account or os.getuid() != account:
            raise Refused("not_account", "enforced starts run only as the anchor's account")
        fd, directory = common.account_lock_in_dir(a.lock_timeout)
        try:
            docker.inherit = (fd,)  # PF-1: every child holds the lock until it has ended
            run = (docker, stack, compose_file, env_file, child_env)
            _enforced(run, a, report, config, directory, account)
        finally:
            docker.inherit = ()
            os.close(directory)
            os.close(fd)
    finally:
        if private is not None:
            with common.signals_held():
                shutil.rmtree(private, ignore_errors=True)


def _enforced(run, a, report, config, directory: int, account: int) -> None:
    """Under the lock: recover if a marker says an earlier run ended abnormally (or for
    `recover`), then eligibility, then the start. The marker is removed only by a run
    that passes, or that recovered cleanly and then stopped before changing anything."""
    docker, stack = run[0], run[1]
    found = read_marker(directory, a.stack, account)  # unsafe or corrupt: refused, untouched
    marker = Marker(directory, a.stack, a.action)
    if found is not None and found["action"] == REVIEW and a.action != RECOVER:
        # An earlier recovery removed a container that had run: only `recover`, run by an
        # operator after review, clears this (accident control, like the lock).
        raise Refused("review_pending", "a recovery anomaly awaits review: run recover")
    if found is not None or a.action == RECOVER:
        report["recovery"] = {"marker": None if found is None else found["action"]}
        if found is None:
            marker.write()  # a failed recover is retried by the next start
        recover(docker, stack, report["recovery"])
    if a.action == RECOVER:
        marker.clear(report)  # the containment step itself: it reports any anomaly
        return
    if report.get("recovery", {}).get("anomaly"):
        # A marker attests an interrupted operation, not where every container came from:
        # a wrong-image container that had run is removed, and nothing starts until an
        # operator has reviewed it and run `recover` (the marker becomes REVIEW).
        marker.action = REVIEW
        try:
            marker.write()  # sticky: every start refuses until `recover`
        except Refused:
            report["marker"] = "review_unwritable"
        raise Failed("recovery_anomaly", "a container on another image had run: STOP, review")
    marker.written = False  # this run's own marker comes before its own first change
    try:
        image = eligible(docker, config)  # only now, under the lock
        _start(*run, image, a, report, config, marker)
    except Refused as exc:
        # Recovered (or nothing to recover) and stopped before any change of its own: the
        # marker goes, unless a container check refused, which may be a late create.
        if not marker.written and not exc.reason.startswith("container_"):
            marker.clear(report)
        raise
    marker.clear(report)


def _start(docker, stack, compose_file, env_file, child_env, image, a, report, config,
           marker=None) -> None:  # fmt: skip
    """Create by `image` (an ID, `up` only), start the verified container IDs, then the
    re-read (enforced) and containment. Once anything has changed, every outcome reports
    what the stack's containers run now."""
    report["image_id"] = image
    pinned = None
    if a.action in ("start", "restart"):
        pinned = verify(docker, stack, image, refuse=True)  # prevention, before any change
    if marker is not None:
        marker.write()  # before the first change
    rc, stopped, unstarted = 0, None, None
    try:
        if a.action == "up":
            env = dict(child_env, **{VARIABLE: image})
            argv = compose_argv(docker, stack, compose_file, env_file, "up", a.force_recreate)
            rc = run_compose(argv, env, report, docker.inherit)
        if rc == 0:
            try:
                if pinned is None:
                    pinned = verify(docker, stack, image, refuse=False)
                start_verified(docker, a.action, pinned, report)
            except Failed as exc:  # nothing unverified was started; contain, then decide
                unstarted = exc
    except BaseException as exc:  # interrupted or failed: contain first, then decide
        stopped = exc
    # Still under the lock, with signals held: look, and contain.
    with common.signals_held():
        expected = image
        if config is not None:
            try:
                expected = _reread(docker, config, image, report)
            except Exception:
                report["reread"], expected = "reread_failed", None
        report["containment"] = contain(docker, stack, expected)
    state = report["containment"]
    if stopped is not None:
        if "remove_failed" in state.values() or "unknown" in state.values():
            report["interrupted_by"] = type(stopped).__name__
            raise Failed("containment_failed", "a container on another image may still run: STOP")
        raise stopped
    _verdict(state, rc, report.get("reread"))
    if unstarted is not None:
        raise unstarted


def _reread(docker, config, image: str, report: dict) -> str | None:
    """After the start, still under the lock: the record and the references again. The
    ID containers must run is the record's now (None when it is gone or unsafe)."""
    record = current_record()
    if record != image:
        report["reread"] = "record_changed"
        return record
    try:
        refs = {ref: docker.resolve(ref) for ref in (common.LOCAL_TAG, config.sandbox.image)}
    except Failed:
        report["reread"] = "reference_unknown"
        return record
    report["reread"] = "unchanged" if set(refs.values()) == {image} else "reference_moved"
    return record


def main(argv: list[str]) -> int:
    report: dict = {"tool": "compose_gate"}
    code = common.EXIT_PASS
    try:
        if "--" in argv:  # no separator: every argument is the wrapper's own option
            raise Refused("usage", "-- is not accepted")
        options = [arg.split("=", 1)[0] for arg in argv if arg.startswith("--")]
        if len(options) != len(set(options)):
            raise Refused("usage", "an option is given more than once")
        try:
            a = parser().parse_args(argv)
        except SystemExit as exc:  # --help
            return common.EXIT_USAGE if exc.code else common.EXIT_PASS
        common.Docker(a.docker, a.host)  # validates the form before anything else
        command(a, report)
        report.update(verdict="pass", reason=None)
    except Refused as exc:
        usage = exc.reason in ("usage", "unsupported_command")
        code = common.EXIT_USAGE if usage else common.EXIT_REFUSED
        report.update(verdict="refused", reason=exc.reason, detail=safe(str(exc)))
    except Failed as exc:
        code = common.EXIT_FAILED
        report.update(verdict="failed", reason=exc.reason, detail=safe(str(exc)))
    except LockTimeout:
        code = common.EXIT_LOCK_TIMEOUT
        report.update(verdict="failed", reason="lock_timeout", detail="the image lock is held")
        with contextlib.suppress(Exception):  # who has it open (an orphaned Compose?)
            report["lock_open_by"] = lock_open_by()
    except Interrupted as exc:
        code = common.EXIT_INTERRUPTED
        report.update(verdict="interrupted", reason="interrupted", detail=safe(str(exc)))
    except Exception as exc:  # any failure to act or look is never a pass
        code = common.EXIT_ERROR
        report.update(verdict="error", reason=type(exc).__name__)
    report.pop("_stdout", None)
    common.emit(report)
    return code


def cli(argv: list[str]) -> int:
    """The program: install the handlers, then run. main() alone never touches signals."""
    return common.run_program(main, argv)


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
