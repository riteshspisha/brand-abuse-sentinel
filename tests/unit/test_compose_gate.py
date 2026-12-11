"""The Compose wrapper: sandbox-image services start only by the approved image ID (B7 U13c).

Script: scripts/service-account/compose_gate.py (with image_common.py, shared with
image_gate.py). Plan: docs/plans/2026-11-10-002-chore-b7-production-promotion-plan.md
("Compose (F6)", U13, U14 D1-D4).

Docker and Compose are an inert stub that keeps images, tags and containers in a JSON
state file and records every call (argv, environment, PID, and whether the image lock
was held at that moment). Nothing here reaches a daemon or the host's lock: the account's
runtime directory, the approval record's chain and the anchor live under each test's
temporary directory, and the wrapper's project directory is a copy of the repository's
Compose files. The invariant checked throughout: a sandbox-image service is created only
with `BS_SANDBOX_IMAGE` set to an ID that is approved and active, or (development) the ID
the configured reference resolved to; nothing refused calls Compose.
"""

import contextlib
import fcntl
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from brandsentinel.store import approval, identity, image_selection

REPO = Path(__file__).parents[2]
SCRIPTS = REPO / "scripts" / "service-account"
SCRIPT = SCRIPTS / "compose_gate.py"
GATE = SCRIPTS / "image_gate.py"
ME = os.getuid()
LOCAL = "brandsentinel-sandbox:local"
M8 = "sha256:" + "a8" * 32
B7 = "sha256:" + "b7" * 32
WEB = "sha256:" + "0e" * 32  # lab-web's pinned image
WEB_REF = (
    "nginxinc/nginx-unprivileged:1.30.5-alpine"
    "@sha256:15c994d10d6d78658721c3bcafff14cb281fba2a4bdf9d5ba92c416a472516e3"
)
OTHER = "sha256:" + "0f" * 32
INERT = "sha256:" + "0" * 64
HOST_LOCK_DIR = Path(f"/run/user/{ME}/brandsentinel")


def _load(path: Path, name: str):
    sys.dont_write_bytecode, saved = True, sys.dont_write_bytecode
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


@pytest.fixture(scope="module", autouse=True)
def _never_the_hosts_lock():
    """No test here may create the developer host's real image lock (U13b lesson 26)."""
    existed = HOST_LOCK_DIR.exists()
    yield
    assert existed or not HOST_LOCK_DIR.exists(), "a test created the host's image lock"


# --- the Docker and Compose stub -----------------------------------------------------------

STUB = textwrap.dedent(
    """\
    #!{python} -I
    import fcntl, hashlib, json, os, sys, time
    STATE = {state!r}
    args = sys.argv[1:]
    with open(STATE) as f:
        st = json.load(f)
    held = None
    if st.get("lock"):
        try:
            fd = os.open(st["lock"], os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held = False
                fcntl.flock(fd, fcntl.LOCK_UN)
            except BlockingIOError:
                held = True
            os.close(fd)
        except FileNotFoundError:
            held = None
    lock_fd = False  # whether this process itself has the lock file open (inherited)
    for name in os.listdir("/proc/self/fd"):
        try:
            if st.get("lock") and os.readlink("/proc/self/fd/" + name) == st["lock"]:
                lock_fd = True
        except OSError:
            pass
    with open(STATE + ".calls", "a") as f:
        f.write(json.dumps({{"argv": args, "env": dict(os.environ), "pid": os.getpid(),
                             "lock_held": held, "lock_fd": lock_fd,
                             "exists": {{p: os.path.lexists(p) for p in st.get("probe", [])}}}})
                + "\\n")
    if args[:1] != ["--host"]:
        sys.exit(64)
    args = args[2:]
    def save():
        with open(STATE + ".tmp", "w") as f:
            json.dump(st, f)
        os.replace(STATE + ".tmp", STATE)
    def resolve(ref):
        return ref if ref in st["images"] else st["tags"].get(ref)
    def cid(name):  # a container's ID: new for every creation of that name
        gen = st.get("gen", {{}}).get(name, 0)
        return hashlib.sha256(f"{{name}}|{{st['containers'][name]}}|{{gen}}".encode()).hexdigest()
    def by_id(ref):
        if ref in st["containers"]:
            return ref
        for name in st["containers"]:
            if cid(name) == ref:
                return name
        return None
    def create(name, image, project, service):
        st["containers"][name] = image
        st.setdefault("labels", {{}})[name] = [project, service]
        st.setdefault("gen", {{}})[name] = st.get("gen", {{}}).get(name, 0) + 1
        st.setdefault("running", {{}}).pop(name, None)
        st.setdefault("ever", {{}}).pop(name, None)
    def started(name, how):
        st.setdefault("started", []).append([name, st["containers"][name], how])
        st.setdefault("running", {{}})[name] = True
        st.setdefault("ever", {{}})[name] = True
    SERVICE = {{"bs-egress-proxy": "egress-proxy", "bs-lab-proxy": "lab-proxy",
               "bs-lab-sandbox-proxy": "lab-sandbox-proxy", "bs-lab-web": "lab-web"}}
    # A daemon-side completion of an earlier, killed operation ("late"): it lands just
    # before the call it is keyed to is handled.
    MUTATING = args[:1] in (["start"], ["restart"]) or (
        args[:1] == ["compose"] and ("up" in args or "start" in args or "restart" in args))
    keys = [args[0]] + (["mutation"] if MUTATING else [])
    if args[0] == "compose":
        keys.append("compose")
    late, changed = [], False
    for item in st.get("late", []):
        if item["on"] in keys and not item.get("done"):
            item["seen"] = item.get("seen", 0) + 1
            changed = True
            if item["seen"] >= item.get("n", 1):
                item["done"] = True
                create(item["name"], item["image"], *item["labels"])
    if changed:
        save()
    if args[0] == "image" and args[1] == "inspect":
        iid = resolve(args[4])
        if iid is None:
            sys.stderr.write("Error response from daemon: No such image: " + args[4] + "\\n")
            sys.exit(1)
        print(iid)
    elif args[0] == "tag":
        time.sleep(st.get("sleep_tag", 0))
        iid = resolve(args[1])
        if iid is None:
            sys.exit(1)
        st = json.load(open(STATE))
        st["tags"][args[2]] = iid
        save()
    elif args[0] == "container" and args[1] == "inspect":
        name = by_id(args[4])
        if args[4] in st.get("inspect_fails", []) or name in st.get("inspect_fails", []):
            sys.stderr.write("Error response from daemon: boom\\n")
            sys.exit(1)
        if name is None:
            sys.stderr.write("Error: No such container: " + args[4] + "\\n")
            sys.exit(1)
        if "{{{{.State.StartedAt}}}}" in args[3]:
            at = ("2026-12-11T10:00:00.123456789Z" if st.get("ever", {{}}).get(name)
                  else "0001-01-01T00:00:00Z")
            print(cid(name) + " " + st["containers"][name] + " " + at)
        elif "{{{{.Id}}}}" in args[3]:
            print(cid(name) + " " + st["containers"][name])
        else:
            print(st["containers"][name])
    elif args[0] in ("start", "restart"):
        name = by_id(args[1])
        fails = st.get("start_fails")
        if name is None or fails is True or (isinstance(fails, list) and name in fails):
            sys.stderr.write("Error response from daemon: No such container: " + args[1] + "\\n")
            sys.exit(1)
        started(name, args[0])
        save()
    elif args[0] == "events":
        windows = st.get("event_windows", [])
        window = windows.pop(0) if windows else []
        st.setdefault("event_queries", []).append(args)
        save()
        if window == "fail":
            sys.stderr.write("error during connect\\n")
            sys.exit(1)
        if isinstance(window, dict):  # {{"sleep": s}} or {{"filler": n bytes of unrelated events}}
            time.sleep(window.get("sleep", 0))
            if window.get("filler"):
                line = json.dumps({{"Type": "network", "Action": "connect",
                                   "Actor": {{"ID": "x", "Attributes": {{"name": "other"}}}}}})
                line = line + " " * (window.get("width", 256) - len(line) - 1)
                sys.stdout.write((line + "\\n") * (window["filler"] // len(line + "\\n")))
            window = []
        if window == "garbage":
            print("{{not json")
        elif window == "partial":  # an answer cut off at a line boundary, without its end
            sys.stdout.write(json.dumps({{"Type": "network", "Action": "x",
                                         "Actor": {{"Attributes": {{"name": "other"}}}}}}))
        elif window == "huge":
            line = json.dumps({{"Type": "network", "Action": "connect",
                               "Actor": {{"ID": "x", "Attributes": {{"name": "bs_lab"}}}}}})
            sys.stdout.write((line + "\\n") * (70000 // len(line) + 1))
        else:
            for event in window:
                print(json.dumps(event))
    elif args[0] == "ps":
        if st.get("ps_fails"):
            sys.exit(1)
        want = [a.split("=", 1)[1] for a in args if a.startswith("label=")]
        labels = st.get("labels", {{}})
        for name in st["containers"]:
            project, service = labels.get(name, (None, None))
            if want == ["com.docker.compose.project=" + str(project),
                        "com.docker.compose.service=" + str(service)]:
                print(name)
    elif args[0] == "rm":
        if st.get("rm_fails"):
            sys.exit(1)
        force = args[1] == "--force"
        name = by_id(args[2] if force else args[1])
        if not force and name is not None and name in st.get("start_on_rm", []):
            started(name, "late")  # a late start completing just before the removal
        if not force and name is not None and st.get("running", {{}}).get(name):
            save()
            sys.stderr.write("Error response from daemon: cannot remove container: "
                             "container is running: stop the container before removing\\n")
            sys.exit(1)
        if name is not None:
            st["containers"].pop(name, None)
            st.get("running", {{}}).pop(name, None)
        save()
    elif args[0] == "compose":
        file = args[args.index("--file") + 1]
        names = ["bs-egress-proxy"] if file.endswith("/compose.yaml") else [
            "bs-lab-proxy", "bs-lab-sandbox-proxy"]
        action = args[args.index("never") + 1] if "--ansi" in args else None
        image = os.environ.get("BS_SANDBOX_IMAGE")
        project = "brandsentinel" if file.endswith("/compose.yaml") else "brandsentinel-lab"
        def project_containers():  # as Compose lists them: by the project label, now
            labels = st.get("labels", {{}})
            return [n for n in st["containers"] if labels.get(n, [None])[0] == project]
        if st.get("grandchild"):
            import subprocess
            kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            with open(st["grandchild"], "w") as f:
                f.write(str(kid.pid))
        if st.get("plugin"):  # the CLI's plugin: inherits what is not close-on-exec, no
            import subprocess  # parent-death signal, same process group (docker/cli 29)
            kid = subprocess.Popen(
                [sys.executable, "-c", "import time, sys; time.sleep(float(sys.argv[1]))",
                 str(st.get("plugin_sleep", 60))], close_fds=False)
            with open(st["plugin"], "w") as f:
                f.write(str(kid.pid))
        if st.get("compose_fail"):
            sys.stderr.write(st["compose_fail"] + "\\n")
            sys.exit(1)
        if action == "up":
            if resolve(image) is None:
                sys.stderr.write("No such image: " + str(image) + "\\n")
                sys.exit(1)
            made = []
            if project == "brandsentinel-lab" and not st.get("no_web"):  # its pinned image
                create("bs-lab-web", st.get("web_runs", resolve(st["web_ref"])), project,
                       "lab-web")
                made.append("bs-lab-web")
            for name in names[: st.get("create_only", len(names))]:
                create(name, st.get("runs", image), project, SERVICE[name])
                made.append(name)
            save()
            time.sleep(st.get("sleep_compose", 0))
            for path, text in st.get("on_up_write", {{}}).items():
                with open(path, "w") as f:
                    f.write(text)
            st = json.load(open(STATE))
            st["tags"].update(st.get("on_up_tags", {{}}))
            for item in st.get("late_in_up", []):  # lands between create and start
                create(item["name"], item["image"], *item["labels"])
            if "--no-start" not in args:
                # Compose's start phase: by the IDs it planned, or (Compose v2) by a new
                # listing of the project, which would include a late container.
                for name in (project_containers() if st.get("up_relists") else made):
                    if name in st["containers"] and not st.get("running", {{}}).get(name):
                        started(name, "compose-up")
            save()
        elif action in ("start", "restart"):
            missing = [n for n in names if n not in st["containers"]]
            if missing:
                sys.stderr.write("no container to start\\n")
                sys.exit(1)
            # Compose 5.8 start/restart: every container of the project listed now.
            for name in project_containers() + [n for n in names if n not in
                                                 project_containers()]:
                started(name, "compose-" + action)
            save()
        elif action == "down":
            for name in names + ["bs-lab-web"] * (project == "brandsentinel-lab"):
                st["containers"].pop(name, None)
            save()
        elif action in ("ps", "logs"):
            print("bs-lab-proxy  \\x1b[31mup\\x1b[0m")
    else:
        sys.exit(64)
    """
)


class Daemon:
    def __init__(self, tmp: Path, **state) -> None:
        self.dir = tmp / "daemon"
        self.dir.mkdir(exist_ok=True)
        self.state_path = self.dir / "state.json"
        base = {
            "images": [M8, B7, WEB],
            "tags": {LOCAL: B7, WEB_REF: WEB},
            "containers": {},
            "web_ref": WEB_REF,
        }
        base.update(state)
        base["tags"] = {WEB_REF: WEB, **base["tags"]}  # lab-web's pinned image is always there
        base["images"] = [*base["images"], *([WEB] * (WEB not in base["images"]))]
        lab = [n for n in base["containers"] if n.startswith("bs-lab-")]
        if lab and "bs-lab-web" not in base["containers"] and not state.get("no_web"):
            # A lab that was brought up has its web container too, on its pinned image.
            base["containers"] = {"bs-lab-web": WEB, **base["containers"]}
        self.state_path.write_text(json.dumps(base))
        self.exe = self.dir / "docker"
        self.exe.write_text(STUB.format(python=sys.executable, state=str(self.state_path)))
        self.exe.chmod(0o755)
        self.host = f"unix://{tmp}/docker.sock"

    @property
    def state(self) -> dict:
        return json.loads(self.state_path.read_text())

    def update(self, **changes) -> None:
        st = self.state
        st.update(changes)
        self.state_path.write_text(json.dumps(st))

    @property
    def calls(self) -> list[dict]:
        path = Path(str(self.state_path) + ".calls")
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def sandbox_containers(self) -> dict:
        """The containers now, without lab-web (on its own pinned image)."""
        return {n: i for n, i in self.state["containers"].items() if n != "bs-lab-web"}

    def compose_calls(self) -> list[dict]:
        return [c for c in self.calls if c["argv"][2:3] == ["compose"]]


# --- the environment -----------------------------------------------------------------------


class Env:
    def __init__(self, tmp: Path, monkeypatch) -> None:
        self.tmp = tmp
        self.runtime_root = tmp / "run" / "user"
        self.runtime = self.runtime_root / str(ME)
        self.runtime.mkdir(parents=True)
        for d in (tmp / "run", self.runtime_root):
            d.chmod(0o755)
        self.runtime.chmod(0o700)
        self.chain = tmp / "root"
        self.etc = self.chain / "etc" / "brandsentinel"
        self.etc.mkdir(parents=True)
        for d in (self.chain, self.chain / "etc", self.etc):
            d.chmod(0o755)
        self.record_path = self.etc / "image-approval.yaml"
        monkeypatch.setattr(approval, "CHAIN_ROOT", self.chain)
        monkeypatch.setattr(approval, "APPROVAL_PATH", self.record_path)
        monkeypatch.setattr(approval, "TRUSTED_UID", ME)
        self.docker_dir = tmp / "project" / "docker"
        self.docker_dir.mkdir(parents=True)
        for name in ("compose.yaml", "lab.compose.yaml"):
            shutil.copy(REPO / "docker" / name, self.docker_dir / name)
        self.wrapper = _load(SCRIPT, "compose_gate_under_test")
        self.gate = _load(GATE, "image_gate_under_test")
        common = self.wrapper.common
        assert common is self.gate.common  # one shared module, one lock implementation
        monkeypatch.setattr(common, "RUNTIME_ROOT", self.runtime_root)
        monkeypatch.setattr(common, "RUNTIME_CHAIN_ROOT", tmp)
        monkeypatch.setattr(common, "RUNTIME_ROOT_OWNER", ME)
        monkeypatch.setattr(common, "DOCKER", str(tmp / "no-real-docker"))
        monkeypatch.setattr(self.wrapper, "DOCKER_DIR", self.docker_dir)
        monkeypatch.setattr(self.gate, "REQUIRED_EUID", ME)
        monkeypatch.setattr(self.gate, "anchor_account_uid", lambda: ME)
        for key in [k for k in os.environ if k.startswith("BRANDSENTINEL_")]:
            monkeypatch.delenv(key)
        self.monkeypatch = monkeypatch
        self.config = self.write_config()

    @property
    def lock(self) -> Path:
        return self.runtime / "brandsentinel" / "image.lock"

    def write_config(self, text: str | None = None, name: str = "config.yaml") -> Path:
        path = self.tmp / name
        path.write_text(text if text is not None else f"data_dir: {self.tmp / 'data'}\n")
        return path

    def record(self, image: str | None, mode: int = 0o644, text: str | None = None) -> None:
        if image is None and text is None:
            self.record_path.unlink(missing_ok=True)
            return
        self.record_path.write_text(
            text if text is not None else f"image_id: {image}\ncomplete: true\n"
        )
        self.record_path.chmod(mode)

    def enforce(self, *, account: int = ME, euid: int = ME, production: bool = False) -> None:
        anchor = identity.Anchor("bsacct", Path("/s"), Path("/c"), Path("/p"))
        facts = image_selection.Facts(anchor=anchor, installed=False, euid=euid, ruid=euid,
                                      account_uid=account, production=production)  # fmt: skip
        self.monkeypatch.setattr(image_selection, "gather", lambda _data_dir: facts)

    def daemon(self, **state) -> Daemon:
        daemon = Daemon(self.tmp, **state)
        daemon.update(lock=str(self.lock))
        return daemon

    def run(self, daemon: Daemon, *argv: str, stack: str = "lab", config: bool = True,
            capsys=None) -> tuple[int, dict]:  # fmt: skip
        full = ["--docker", str(daemon.exe), "--host", daemon.host, "--stack", stack]
        if config:
            full += ["--config", str(self.config)]
        code = self.wrapper.main([*full, *argv])
        lines = capsys.readouterr().out.splitlines()
        assert len(lines) == 1, lines
        return code, json.loads(lines[0])


@pytest.fixture
def env(tmp_path, monkeypatch) -> Env:
    return Env(tmp_path, monkeypatch)


def images_passed(daemon: Daemon) -> list[str]:
    return [c["env"].get("BS_SANDBOX_IMAGE") for c in daemon.compose_calls()]


# --- enforced starts: the record, activation, the lock -------------------------------------


def test_an_enforced_up_creates_by_the_approved_active_id_under_the_lock(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert report["image_id"] == B7 and report["enforced"] is True
    assert report["containment"] == {"bs-lab-proxy": "ok", "bs-lab-sandbox-proxy": "ok"}
    [call] = daemon.compose_calls()
    assert call["env"]["BS_SANDBOX_IMAGE"] == B7 and call["lock_held"] is True
    assert daemon.state["containers"] == {
        "bs-lab-web": WEB,
        "bs-lab-proxy": B7,
        "bs-lab-sandbox-proxy": B7,
    }


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        (lambda e: e.record(None), "record_missing"),
        (lambda e: e.record(None, text="image_id: brandsentinel-sandbox:local\ncomplete: true\n"),
         "record_malformed"),
        (lambda e: e.record(B7, mode=0o666), "record_unsafe"),
        (lambda e: e.record(OTHER), "not_activated"),
    ],
    ids=["missing", "malformed", "unsafe", "mismatched"],
)  # fmt: skip
def test_a_bad_record_refuses_every_start_before_compose(env, capsys, setup, reason):
    env.enforce()
    setup(env)
    daemon = env.daemon(images=[M8, B7, OTHER])
    for action in ("up", "start", "restart"):
        code, report = env.run(daemon, action, capsys=capsys)
        assert (code, report["reason"]) == (3, reason), (action, report)
    assert daemon.compose_calls() == []


def test_between_approval_and_activation_starts_are_refused(env, capsys):
    # G5b wrote B7, G5c has not run: :local still names M8. Eligibility is the record AND
    # the active reference (U13b); a start now would bypass U14's fail-closed state.
    env.enforce()
    env.record(B7)
    daemon = env.daemon(tags={LOCAL: M8})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "not_activated")
    assert daemon.compose_calls() == []


def test_a_configured_reference_naming_the_record_does_not_bypass_activation(env, capsys):
    env.enforce()
    env.record(B7)
    env.config = env.write_config(f"data_dir: {env.tmp / 'data'}\nsandbox:\n  image: {B7}\n")
    daemon = env.daemon(tags={LOCAL: M8})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "not_activated")
    assert daemon.compose_calls() == []


def test_the_approval_activation_transition_end_to_end(env, capsys, tmp_path):
    env.enforce()
    daemon = env.daemon(tags={LOCAL: M8})
    env.record(M8)
    assert env.run(daemon, "up", capsys=capsys)[1]["image_id"] == M8
    env.record(B7)  # G5b
    assert env.run(daemon, "up", capsys=capsys)[1]["reason"] == "not_activated"
    gate = env.gate
    argv = ["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", B7]
    assert gate.main(argv) == 0  # G5c, the same lock
    capsys.readouterr()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0 and report["image_id"] == B7
    assert images_passed(daemon) == [M8, B7]


def test_a_held_lock_times_out_with_its_own_code_and_calls_nothing(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    env.lock.parent.mkdir(mode=0o700)
    fd = os.open(env.lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        code, report = env.run(daemon, "--lock-timeout", "0.3", "up", capsys=capsys)
    finally:
        os.close(fd)
    assert (code, report["reason"]) == (7, "lock_timeout")
    assert daemon.calls == []


def test_the_record_is_read_only_after_the_lock_is_held(env, capsys):
    # Root restores M8 while a start waits: the start must see the new record.
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    env.lock.parent.mkdir(mode=0o700)
    fd = os.open(env.lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    result = {}
    worker = threading.Thread(target=lambda: result.update(code=env.wrapper.main(
        ["--docker", str(daemon.exe), "--host", daemon.host, "--stack", "lab",
         "--config", str(env.config), "up"])))  # fmt: skip
    worker.start()
    time.sleep(0.3)
    env.record(M8)
    os.close(fd)
    worker.join(10)
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (result["code"], report["reason"]) == (3, "not_activated")
    assert daemon.compose_calls() == []


def test_the_wrapper_and_the_image_gate_lock_the_same_file(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    assert env.run(daemon, "up", capsys=capsys)[0] == 0
    assert env.lock.exists()
    assert env.wrapper.common.account_lock is env.gate.account_lock


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660])
def test_a_lock_with_group_or_other_permissions_is_refused(env, capsys, mode):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    env.lock.parent.mkdir(mode=0o700)
    env.lock.write_text("")
    env.lock.chmod(mode)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "lock_unsafe")
    assert daemon.compose_calls() == []


# --- after the start: re-read and containment ----------------------------------------------


def test_a_container_on_another_image_is_removed_and_the_run_fails(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(runs=OTHER)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_mismatch")
    assert set(report["containment"].values()) == {"removed"}
    assert daemon.sandbox_containers() == {}


def test_a_containment_that_cannot_remove_is_a_stop(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(runs=OTHER, rm_fails=True)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_failed")
    assert "STOP" in report["detail"]


def test_a_missing_service_container_after_up_fails(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(create_only=1)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_missing")


def test_a_record_changed_during_the_start_removes_what_it_started(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(on_up_write={str(env.record_path): f"image_id: {M8}\ncomplete: true\n"})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"], report["reread"]) == (4, "record_changed", "record_changed")
    assert set(report["containment"].values()) == {"removed"}


def test_a_withdrawn_approval_during_the_start_removes_everything(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(on_up_write={str(env.record_path): "not a record\n"})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "record_changed")
    assert set(report["containment"].values()) == {"removed"}
    assert daemon.sandbox_containers() == {}


def test_containment_finds_a_labelled_container_under_another_name(env, capsys):
    # A recreate's temporary name, or a second instance: found by its Compose labels.
    env.enforce()
    env.record(B7)
    daemon = env.daemon(
        containers={"abc123_bs-lab-proxy": OTHER},
        labels={"abc123_bs-lab-proxy": ["brandsentinel-lab", "lab-proxy"]},
    )
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_mismatch")
    assert report["containment"]["abc123_bs-lab-proxy"] == "removed"
    assert "abc123_bs-lab-proxy" not in daemon.state["containers"]


def test_an_unlistable_stack_is_a_containment_stop(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(ps_fails=True)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_failed")


def test_a_docker_failure_on_one_container_never_skips_the_others(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(runs=OTHER, inspect_fails=["bs-lab-proxy"])
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_failed")
    assert report["containment"]["bs-lab-proxy"] == "remove_failed"
    assert report["containment"]["bs-lab-sandbox-proxy"] == "removed"


def test_containment_runs_under_the_lock(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(runs=OTHER)
    env.run(daemon, "up", capsys=capsys)
    calls = daemon.calls
    first = next(i for i, c in enumerate(calls) if c["argv"][2:3] == ["compose"])
    after = calls[first:]
    assert after and all(c["lock_held"] is True for c in after)
    assert any(c["argv"][2:3] == ["rm"] for c in after)


def test_a_reference_moved_during_the_start_is_a_stop(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(on_up_tags={LOCAL: M8})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"], report["reread"]) == (4, "record_changed", "reference_moved")


def test_a_failed_compose_still_runs_containment(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(compose_fail="boom", containers={"bs-lab-proxy": OTHER})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "containment_mismatch")
    assert report["containment"]["bs-lab-proxy"] == "removed"


def test_an_id_compose_rejects_is_a_failure_never_a_fallback_to_a_name(env, capsys):
    # DV7: if Compose ever rejects the ID, the wrapper fails; it has no tag fallback (STOP).
    env.enforce()
    env.record(B7)
    daemon = env.daemon(compose_fail="invalid reference format")
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "compose_failed")
    assert images_passed(daemon) == [B7]


@pytest.mark.parametrize("action", ["start", "restart"])
def test_start_and_restart_refuse_a_container_on_another_id_before_compose(env, capsys, action):
    # They create nothing, so the ID passed cannot protect them: check what exists first.
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers={"bs-lab-proxy": M8, "bs-lab-sandbox-proxy": B7})
    code, report = env.run(daemon, action, capsys=capsys)
    assert (code, report["reason"]) == (3, "container_not_eligible")
    assert daemon.compose_calls() == []
    assert daemon.state["containers"]["bs-lab-proxy"] == M8  # refused, nothing touched


@pytest.mark.parametrize("action", ["start", "restart"])
def test_start_and_restart_on_the_eligible_id_pass_and_are_contained(env, capsys, action):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers={"bs-lab-proxy": B7, "bs-lab-sandbox-proxy": B7})
    code, report = env.run(daemon, action, capsys=capsys)
    assert code == 0, report
    assert set(report["containment"].values()) == {"ok"}


def test_start_refuses_when_a_container_cannot_be_inspected(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers={"bs-lab-proxy": B7}, inspect_fails=["bs-lab-proxy"])
    code, report = env.run(daemon, "start", capsys=capsys)
    assert (code, report["reason"]) == (3, "container_unknown")
    assert daemon.compose_calls() == []


# --- not starting: stop, down, ps, logs ----------------------------------------------------


@pytest.mark.parametrize("record", [None, "unsafe"])
@pytest.mark.parametrize("action", ["stop", "down", "ps", "logs"])
def test_stopping_needs_no_record_no_config_and_no_lock(env, capsys, record, action):
    env.enforce()
    if record == "unsafe":
        env.record(B7, mode=0o666)
    daemon = env.daemon(containers={"bs-lab-proxy": OTHER})
    code, report = env.run(daemon, action, config=False, capsys=capsys)
    assert code == 0, report
    assert images_passed(daemon) == [INERT]
    assert not env.lock.parent.exists()
    assert report["image_id"] is None


def test_ps_output_is_escaped(env, capsys):
    daemon = env.daemon()
    full = ["--docker", str(daemon.exe), "--host", daemon.host, "--stack", "lab", "ps"]
    assert env.wrapper.main(full) == 0
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\\x1b" in err


# --- the command grammar -------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["create"], ["run"], ["exec"], ["pull"], ["build"], ["rm"], ["kill"], ["UP"],
        ["up", "--build"], ["up", "-d"], ["up", "egress-proxy"], ["up", "--force"],
        ["up", "--file", "/x.yaml"], ["up", "--profile", "x"], ["--", "up"],
        ["stop", "--force-recreate"], ["start", "--force-recreate"], ["up", "--no-start"],
        ["up", "--pull", "always"], ["--conf", "/x", "up"], [],
        ["up", "--config", "/other.yaml"], ["--stack", "sandbox", "up"],
        ["up", "--host", "unix:///other.sock"], ["up", "--force-recreate", "--force-recreate"],
    ],
)  # fmt: skip
def test_unsupported_or_ambiguous_commands_are_refused_before_any_call(env, capsys, argv):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    code, report = env.run(daemon, *argv, capsys=capsys)
    assert code == 2, report
    assert report["reason"] in ("usage", "unsupported_command")
    assert daemon.calls == []


def test_the_compose_command_line_is_built_by_the_wrapper_alone(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    assert env.run(daemon, "up", "--force-recreate", stack="sandbox", capsys=capsys)[0] == 0
    [call] = daemon.compose_calls()
    env_file = call["env"]["DOCKER_CONFIG"] + "/empty.env"
    assert call["argv"] == [
        "--host", daemon.host, "compose", "--project-directory", str(env.docker_dir),
        "--file", str(env.docker_dir / "compose.yaml"), "--profile", "sandbox",
        "--env-file", env_file, "--ansi", "never",
        "up", "--no-start", "--no-build", "--pull", "never", "--force-recreate",
    ]  # fmt: skip


def test_unknown_stacks_and_hosts_are_refused(env, capsys):
    daemon = env.daemon()
    for argv in (
        ["--stack", "certstream", "up"],
        ["--stack", "sandbox", "--host", "tcp://x", "up"],
    ):
        code = env.wrapper.main(["--docker", str(daemon.exe), "--host", daemon.host, *argv])
        assert code == 2
        capsys.readouterr()
    assert daemon.calls == []


def test_root_is_refused(env, capsys, monkeypatch):
    monkeypatch.setattr(env.wrapper.os, "geteuid", lambda: 0)
    daemon = env.daemon()
    code, report = env.run(daemon, "stop", capsys=capsys)
    assert (code, report["reason"]) == (3, "root_refused")
    assert daemon.calls == []


# --- environment and configuration isolation -----------------------------------------------


def test_nothing_inherited_reaches_compose(env, capsys, monkeypatch):
    env.enforce()
    env.record(B7)
    hostile = {
        "BS_SANDBOX_IMAGE": OTHER, "COMPOSE_FILE": "/evil.yaml", "COMPOSE_PROFILES": "x",
        "COMPOSE_PROJECT_NAME": "evil", "COMPOSE_ENV_FILES": "/evil.env",
        "DOCKER_HOST": "tcp://192.0.2.1:2375", "DOCKER_CONTEXT": "evil",
        "DOCKER_CONFIG": str(env.tmp), "HOME": str(env.tmp), "PATH": str(env.tmp),
    }  # fmt: skip
    for key, value in hostile.items():
        monkeypatch.setenv(key, value)
    daemon = env.daemon()
    assert env.run(daemon, "up", capsys=capsys)[0] == 0
    for call in daemon.calls:
        seen = call["env"]
        assert call["argv"][:2] == ["--host", daemon.host]
        assert seen["PATH"] == "/usr/bin:/bin"
        assert not any(k.startswith("COMPOSE_") for k in seen)
        assert not any(k.startswith("DOCKER_") and k != "DOCKER_CONFIG" for k in seen)
        assert seen["DOCKER_CONFIG"] == seen["HOME"] != str(env.tmp)
        assert set(seen) <= {"PATH", "LC_ALL", "DOCKER_CONFIG", "HOME", "BS_SANDBOX_IMAGE"}
    [compose] = daemon.compose_calls()
    assert compose["env"]["BS_SANDBOX_IMAGE"] == B7


def test_the_docker_configuration_is_private_and_empty(env, capsys, monkeypatch):
    seen = {}
    real = env.wrapper.run_compose

    def spy(argv, child_env, report):
        directory = Path(child_env["DOCKER_CONFIG"])
        seen["files"] = sorted(p.name for p in directory.iterdir())
        seen["config"] = (directory / "config.json").read_text()
        seen["mode"] = directory.stat().st_mode & 0o777
        seen["env_file"] = (directory / "empty.env").read_bytes()
        return real(argv, child_env, report)

    monkeypatch.setattr(env.wrapper, "run_compose", spy)
    daemon = env.daemon()
    assert env.run(daemon, "stop", config=False, capsys=capsys)[0] == 0
    assert seen == {"files": ["config.json", "empty.env"], "config": "{}\n", "mode": 0o700,
                    "env_file": b""}  # fmt: skip
    assert not Path(daemon.compose_calls()[0]["env"]["DOCKER_CONFIG"]).exists()  # removed


@pytest.mark.parametrize("kind", ["file", "symlink", "directory"])
def test_a_dot_env_in_the_project_is_refused(env, capsys, kind):
    target = env.docker_dir / ".env"
    if kind == "file":
        target.write_text("BS_SANDBOX_IMAGE=sha256:" + "0f" * 32 + "\n")
    elif kind == "symlink":
        target.symlink_to(env.tmp / "nowhere")
    else:
        target.mkdir()
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    for argv in (["up"], ["stop"]):
        code, report = env.run(daemon, *argv, capsys=capsys)
        assert (code, report["reason"]) == (3, "env_file_present")
    assert daemon.calls == []


@pytest.mark.parametrize(
    ("config", "reason"),
    [
        (None, "config_required"),
        ("relative.yaml", "config_not_absolute"),
        ("data_dir: data\n", "data_dir_relative"),
        ("data_dir: [\n", "config_invalid"),
        ("unknown_key: 1\n", "config_invalid"),
    ],
)
def test_starts_need_an_explicit_validated_configuration(env, capsys, config, reason):
    env.record(B7)
    daemon = env.daemon()
    full = ["--docker", str(daemon.exe), "--host", daemon.host, "--stack", "lab"]
    if config == "relative.yaml":
        full += ["--config", config]
    elif config is not None:
        full += ["--config", str(env.write_config(config, "bad.yaml"))]
    code = env.wrapper.main([*full, "up"])
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (code, report["reason"]) == (3, reason)
    assert daemon.calls == []


@pytest.mark.parametrize("variable", ["BRANDSENTINEL_DATA_DIR", "BRANDSENTINEL_CONFIG"])
def test_a_store_variable_is_refused(env, capsys, monkeypatch, variable):
    monkeypatch.setenv(variable, str(env.tmp / "elsewhere"))
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "store_variable")


# --- the selection rule (U14, unchanged) ----------------------------------------------------


def test_a_development_host_resolves_the_configured_reference_once(env, capsys):
    # conftest's anchor-free root: no anchor, no installation, a scratch store.
    daemon = env.daemon(tags={LOCAL: M8})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert (report["enforced"], report["selection"], report["image_id"]) == (
        False, "development", M8)  # fmt: skip
    assert images_passed(daemon) == [M8]
    assert not env.lock.parent.exists()  # no lock, no record on a development host


def test_a_developer_on_a_host_with_an_anchor_is_unaffected(env, capsys):
    env.enforce(account=ME + 1)
    daemon = env.daemon(tags={LOCAL: M8})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["enforced"], report["image_id"]) == (0, False, M8)


def test_a_production_store_as_another_account_is_enforced_and_refused(env, capsys):
    env.enforce(account=ME + 1, production=True)
    env.record(B7)
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "not_account")
    assert daemon.compose_calls() == []


@pytest.mark.parametrize("check", image_selection.SelectionRefused.CHECKS)
def test_an_undecidable_selection_refuses(env, capsys, monkeypatch, check):
    def refuse(_data_dir):
        raise image_selection.SelectionRefused(check)

    monkeypatch.setattr(image_selection, "gather", refuse)
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, check)
    assert daemon.calls == []


def test_a_missing_configured_image_is_refused_in_development(env, capsys):
    daemon = env.daemon(tags={})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "image_missing")


# --- as a program: interruption, child death, the lock across tools ------------------------

RUNNER = textwrap.dedent(
    """\
    import importlib.util, json, sys
    from pathlib import Path
    cfg = json.loads(sys.argv[1])
    sys.dont_write_bytecode = True
    from brandsentinel.store import approval, identity, image_selection
    chain, owner = Path(cfg["chain"]), cfg["owner"]
    approval.CHAIN_ROOT, approval.TRUSTED_UID = chain, owner
    approval.APPROVAL_PATH = chain / "etc" / "brandsentinel" / "image-approval.yaml"
    identity.CHAIN_ROOT, identity.TRUSTED_UID = chain, owner
    identity.ANCHOR_PATH = chain / "etc" / "brandsentinel" / "production.yaml"
    identity.install_record_candidates = lambda: []
    anchor = identity.Anchor("bsacct", Path("/s"), Path("/c"), Path("/p"))
    facts = image_selection.Facts(anchor=anchor, installed=False, euid=owner, ruid=owner,
                                  account_uid=owner, production=False)
    image_selection.gather = lambda _d: facts
    spec = importlib.util.spec_from_file_location("tool", cfg["script"])
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    tool.common.RUNTIME_ROOT = Path(cfg["runtime_root"])
    tool.common.RUNTIME_CHAIN_ROOT = Path(cfg["chain_root"])
    tool.common.RUNTIME_ROOT_OWNER = owner
    if hasattr(tool, "DOCKER_DIR"):
        tool.DOCKER_DIR = Path(cfg["docker_dir"])
    if hasattr(tool, "REQUIRED_EUID"):  # image_gate: the test's UID stands for root
        tool.REQUIRED_EUID = owner
        tool.anchor_account_uid = lambda: owner
    for key in ("SETTLE_QUIET", "SETTLE_TIMEOUT"):  # compose_gate's recovery, shortened
        if key in cfg:
            setattr(tool, key, cfg[key])
    sys.exit(tool.cli(sys.argv[2:]))
    """
)


def program(env: Env, script: Path, *argv: str, **extra) -> list[str]:
    runner = env.tmp / "runner.py"
    runner.write_text(RUNNER)
    cfg = {"chain": str(env.chain), "owner": ME, "script": str(script),
           "runtime_root": str(env.runtime_root), "chain_root": str(env.tmp),
           "docker_dir": str(env.docker_dir), **extra}  # fmt: skip
    return [sys.executable, "-I", "-B", str(runner), json.dumps(cfg), *argv]


def start_program(env: Env, script: Path, *argv: str, **extra) -> subprocess.Popen:
    return subprocess.Popen(  # noqa: S603
        program(env, script, *argv, **extra), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )  # fmt: skip


def wait_for(predicate, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "timed out waiting"
        time.sleep(0.05)


def alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z"
    except (FileNotFoundError, ProcessLookupError):  # gone, also between open and read
        return False


def wrapper_argv(env: Env, daemon: Daemon, *argv: str) -> list[str]:
    return ["--docker", str(daemon.exe), "--host", daemon.host, "--stack", "lab",
            "--config", str(env.config), *argv]  # fmt: skip


def test_an_interrupted_up_kills_compose_and_contains_before_releasing_the_lock(env):
    env.record(B7)
    daemon = env.daemon(runs=OTHER, sleep_compose=30)
    proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"))
    wait_for(lambda: daemon.compose_calls())
    wait_for(lambda: daemon.state["containers"])
    compose_pid = daemon.compose_calls()[0]["pid"]
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=30)
    report = json.loads(out.decode().splitlines()[-1])
    assert (proc.returncode, report["verdict"]) == (5, "interrupted"), report
    assert set(report["containment"].values()) == {"removed"}
    assert not alive(compose_pid) and daemon.sandbox_containers() == {}


def test_a_killed_wrapper_takes_compose_with_it(env):
    env.record(B7)
    daemon = env.daemon(sleep_compose=30)
    proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"))
    wait_for(lambda: daemon.compose_calls())
    compose_pid = daemon.compose_calls()[0]["pid"]
    proc.kill()
    proc.wait(timeout=10)
    wait_for(lambda: not alive(compose_pid), timeout=10)
    # Its lock went with it: a waiting activation proceeds.
    fd = os.open(env.lock, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.close(fd)


@pytest.mark.parametrize("other", ["activate", "restore"])
def test_a_start_and_activation_or_restore_never_interleave(env, other):
    env.record(B7)
    (env.etc / "image-rollback.yaml").write_text(f"image_id: {M8}\ncomplete: true\n")
    daemon = env.daemon(sleep_compose=3)
    proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"))
    wait_for(lambda: daemon.compose_calls())
    argv = {
        "activate": ["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", B7],
        "restore": ["restore", "--id", M8],
    }[other]
    done = subprocess.run(  # noqa: S603
        program(env, GATE, *argv, "--lock-timeout", "0.5"), capture_output=True,
        timeout=30, env={"PATH": "/usr/bin:/bin"}, check=False,
    )  # fmt: skip
    report = json.loads(done.stdout.decode().splitlines()[-1])
    assert (done.returncode, report["reason"]) == (7, "lock_timeout"), report
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0, out
    assert env.record_path.read_text() == f"image_id: {B7}\ncomplete: true\n"


# --- static: every start goes through the wrapper -----------------------------------------


def _compose(name: str) -> dict:
    import yaml

    return yaml.safe_load((REPO / "docker" / name).read_text())


@pytest.mark.parametrize(
    ("file", "service"),
    [("compose.yaml", "egress-proxy"), ("lab.compose.yaml", "lab-proxy"),
     ("lab.compose.yaml", "lab-sandbox-proxy")],
)  # fmt: skip
def test_sandbox_image_services_take_a_required_variable_and_never_pull(file, service):
    svc = _compose(file)["services"][service]
    assert svc["image"].startswith("${BS_SANDBOX_IMAGE:?"), svc["image"]
    assert ":-" not in svc["image"] and "-" not in svc["image"].split("}")[0][2:18]
    assert svc["pull_policy"] == "never"


@pytest.mark.parametrize(("file", "service"), [("compose.yaml", "certstream"),
                                              ("lab.compose.yaml", "lab-web")])  # fmt: skip
def test_other_services_keep_their_pinned_images(file, service):
    image = _compose(file)["services"][service]["image"]
    assert "BS_SANDBOX_IMAGE" not in image and "brandsentinel-sandbox" not in image


def test_no_compose_file_names_the_sandbox_tag():
    for path in (REPO / "docker").glob("*.yaml"):
        services = yaml_services(path)
        for name, svc in services.items():
            assert "brandsentinel-sandbox" not in str(svc.get("image", "")), (path, name)


def yaml_services(path: Path) -> dict:
    import yaml

    return (yaml.safe_load(path.read_text()) or {}).get("services", {})


def test_validate_sh_and_the_test_support_never_run_compose_directly():
    for path in (SCRIPTS / "validate.sh", REPO / "tests" / "docker_support.py"):
        text = path.read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        assert '"compose"' not in code and "compose -f" not in code, path
        assert "compose_gate" in text, path
    text = (SCRIPTS / "validate.sh").read_text()
    assert "|| true" not in text


def test_the_two_direct_test_starts_use_the_resolved_id():
    for rel in ("tests/security/test_sp1_isolation.py", "tests/lab/test_browser_sockets.py"):
        text = (REPO / rel).read_text()
        assert "brandsentinel-sandbox:local" not in text, rel
        assert "sandbox_image_id(docker)" in text and '"--pull", "never"' in text, rel


def test_the_wrapper_never_hands_compose_a_name():
    text = SCRIPT.read_text()
    # The variable is set in exactly two places: the inert ID, and the selected ID.
    assert text.count("**{VARIABLE:") == 2
    assert "{VARIABLE: INERT}" in text and "{VARIABLE: image}" in text
    assert "fallback" not in text.lower().replace("no tag fallback", "")


def test_the_wrapper_is_standard_library_plus_the_u14_modules():
    imports = {
        line.split()[1].split(".")[0]
        for line in SCRIPT.read_text().splitlines()
        if line.startswith(("import ", "from "))
    }
    assert imports <= {
        "argparse", "contextlib", "dataclasses", "hashlib", "importlib", "json", "os",
        "pathlib", "re", "shutil", "signal", "stat", "subprocess", "sys", "tempfile", "time",
    }  # fmt: skip
    text = SCRIPT.read_text()
    for module in ("approval", "image_selection", "config as configuration"):
        assert module in text


# --- U13b integration correction: Docker CLIs during interruption (2026-11-28) ------------


def _activate_program(env: Env, daemon: Daemon) -> subprocess.Popen:
    argv = ["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", B7]
    return start_program(env, GATE, *argv)


def _tag_calls(daemon: Daemon) -> list[dict]:
    return [c for c in daemon.calls if c["argv"][2:3] == ["tag"]]


def test_a_killed_activation_takes_its_docker_cli_with_it(env):
    # Without a parent-death signal the CLI outlived the tool and tagged after the tool
    # and its lock were gone, inside whatever transaction came next.
    env.record(B7)
    daemon = env.daemon(tags={LOCAL: M8}, sleep_tag=2)
    proc = _activate_program(env, daemon)
    wait_for(lambda: _tag_calls(daemon))
    cli_pid = _tag_calls(daemon)[0]["pid"]
    proc.kill()
    proc.wait(timeout=10)
    wait_for(lambda: not alive(cli_pid), timeout=5)
    time.sleep(2.5)  # past the CLI's own delay: it must never have tagged
    assert {k: v for k, v in daemon.state["tags"].items() if k != WEB_REF} == {LOCAL: M8}


def test_a_signal_during_a_tag_lets_the_tag_finish_and_reports_the_state(env):
    env.record(B7)
    daemon = env.daemon(tags={LOCAL: M8}, sleep_tag=1)
    proc = _activate_program(env, daemon)
    wait_for(lambda: _tag_calls(daemon))
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=30)
    report = json.loads(out.decode().splitlines()[-1])
    assert (proc.returncode, report["verdict"]) == (5, "interrupted"), report
    tags = daemon.state["tags"]
    assert tags["brandsentinel-sandbox:held-" + M8[7:]] == M8  # the call completed
    assert report["local_after"] == tags[LOCAL]  # and the report says where :local is
    assert len(_tag_calls(daemon)) == 1  # nothing was started after the signal


# --- validate.sh: every Compose call through the wrapper, failures propagate ---------------

FAKE_PYTHON = textwrap.dedent(
    """\
    #!{python} -I
    import json, os, sys
    LOG = {log!r}
    args = sys.argv[1:]
    with open(LOG, "a") as f:
        f.write(json.dumps(args) + "\\n")
    if any(a.endswith("compose_gate.py") for a in args):
        action = args[-1]
        code = int(open({codes!r}).read().split()[["up", "stop"].index(action)])
        print(json.dumps({{"tool": "compose_gate", "action": action, "code": code}}))
        sys.exit(code)
    if "brandsentinel.sandbox.netns" in args:
        print(json.dumps({{"egress": {{"dns": "ok", "tcp4": "ok"}}}}))
    sys.exit(0)
    """
)


def _validate(tmp: Path, up: int, stop: int) -> tuple[str, list, list]:
    prefix = tmp / "prefix"
    (prefix / "venv" / "bin").mkdir(parents=True)
    (prefix / "src").mkdir()
    (prefix / "etc").mkdir()
    (prefix / "INSTALL").write_text("commit test\n")
    log, codes = tmp / "python.log", tmp / "codes"
    codes.write_text(f"{up} {stop}\n")
    python = prefix / "venv" / "bin" / "python"
    python.write_text(FAKE_PYTHON.format(python=sys.executable, log=str(log), codes=str(codes)))
    brandsentinel = prefix / "venv" / "bin" / "brandsentinel"
    brandsentinel.write_text("#!/bin/sh\nexit 0\n")
    stubs = tmp / "stubs"
    stubs.mkdir()
    docker_log = tmp / "docker.log"
    (stubs / "docker").write_text(f'#!/bin/sh\necho "$*" >> {docker_log}\nexit 1\n')
    (stubs / "ss").write_text("#!/bin/sh\nexit 0\n")
    for exe in (python, brandsentinel, stubs / "docker", stubs / "ss"):
        exe.chmod(0o755)
    home, xdg = tmp / "home", tmp / "xdg"
    home.mkdir()
    xdg.mkdir(mode=0o700)
    done = subprocess.run(  # noqa: S603
        ["/bin/sh", str(SCRIPTS / "validate.sh")], capture_output=True, text=True, timeout=60,
        env={"PATH": f"{stubs}:/usr/bin:/bin", "HOME": str(home), "XDG_RUNTIME_DIR": str(xdg),
             "PREFIX": str(prefix)}, check=False,
    )  # fmt: skip
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    docker = docker_log.read_text().splitlines() if docker_log.exists() else []
    return done.stdout, calls, docker


def _gate_calls(calls: list) -> list:
    return [c for c in calls if any(a.endswith("compose_gate.py") for a in c)]


def test_validate_sh_starts_and_stops_only_through_the_wrapper(tmp_path):
    out, calls, docker = _validate(tmp_path, up=0, stop=0)
    gate = _gate_calls(calls)
    assert [c[-1] for c in gate] == ["up", "stop"]
    up, stop = gate
    assert up[:2] == ["-I", "-B"] and "--config" in up and up[up.index("--stack") + 1] == "sandbox"
    assert up[up.index("--config") + 1].endswith("/etc/service.yaml")
    assert stop[stop.index("--stack") + 1] == "lab" and "--config" not in stop
    assert "PASS  lab stopped through the wrapper" in out
    assert "PASS  sandbox stack up through the wrapper" in out
    assert not [line for line in docker if "compose" in line]  # no direct Compose


@pytest.mark.parametrize(("up", "stop", "line"), [
    (0, 4, "FAIL  lab stop through the wrapper"),
    (3, 0, "FAIL  sandbox stack up through the wrapper"),
])  # fmt: skip
def test_validate_sh_counts_a_failed_wrapper_call_as_a_fail(tmp_path, up, stop, line):
    out, _, _ = _validate(tmp_path, up=up, stop=stop)
    assert line in out
    assert "SP1 VALIDATION: FAIL" in out


def test_an_interrupted_up_kills_the_whole_compose_process_group(env):
    # The Compose plugin is the Docker CLI's child: killing the CLI alone would leave it.
    env.record(B7)
    marker = env.tmp / "grandchild.pid"
    daemon = env.daemon(sleep_compose=30, grandchild=str(marker))
    proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"))
    wait_for(marker.exists)
    wait_for(lambda: marker.read_text().strip() != "")
    grandchild = int(marker.read_text())
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 5, out
    wait_for(lambda: not alive(grandchild), timeout=10)


def test_a_compose_timeout_is_named_and_contained(env, capsys, monkeypatch):
    env.enforce()
    env.record(B7)
    monkeypatch.setattr(env.wrapper, "COMPOSE_TIMEOUT", 0.5)
    daemon = env.daemon(runs=OTHER, sleep_compose=5)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "compose_timeout")
    assert set(report["containment"].values()) == {"removed"}


def test_a_missing_docker_binary_is_named(env, capsys):
    daemon = env.daemon()
    full = ["--docker", str(env.tmp / "absent"), "--host", daemon.host, "--stack", "lab", "stop"]
    code = env.wrapper.main(full)
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (code, report["reason"]) == (4, "compose_unavailable")


def test_a_real_and_effective_uid_mismatch_is_refused(env, capsys, monkeypatch):
    env.enforce()
    env.record(B7)
    monkeypatch.setattr(env.wrapper.os, "getuid", lambda: ME + 1)
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "not_account")


def test_help_exits_cleanly(env):
    assert env.wrapper.main(["--help"]) == 0


# --- lifecycle: a signal pending when the spawn's signal mask is restored (2026-11-28) -----


@pytest.fixture
def as_program(env, monkeypatch):
    """The wrapper as a program in this process: handlers installed, signals held where
    the tool holds them. Restores the handlers and the mask afterwards."""
    common = env.wrapper.common
    handlers = {s: signal.getsignal(s) for s in common.SIGNALS}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    monkeypatch.setitem(common.program, "active", True)
    for s in common.SIGNALS:
        signal.signal(s, common.on_signal)
    yield common
    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    for s, h in handlers.items():
        signal.signal(s, h)


def _signal_right_after_spawn(monkeypatch, module, started: list, ready: Path | None = None):
    """Popen succeeds, then SIGTERM is raised while signals are still held: it is
    delivered exactly when the spawn's signal mask is restored."""
    real = subprocess.Popen

    def popen(*a, **k):
        child = real(*a, **k)
        started.append(child.pid)
        if ready is not None:  # the child's own handlers exist (it can clean up)
            wait_for(ready.exists)
        # To this (the main) thread: a process-directed signal could be taken by another
        # thread of the test process, which holds nothing.
        signal.pthread_kill(threading.get_ident(), signal.SIGTERM)
        return child

    monkeypatch.setattr(module.subprocess, "Popen", popen)


def test_a_signal_on_leaving_the_spawn_still_kills_and_reaps_compose(env, as_program, monkeypatch):
    started: list = []
    _signal_right_after_spawn(monkeypatch, env.wrapper, started)
    argv = [sys.executable, "-c", "import time; time.sleep(30)"]
    with pytest.raises(as_program.Interrupted):
        env.wrapper.run_compose(argv, {"PATH": "/usr/bin:/bin"}, {})
    [pid] = started
    assert not alive(pid), "Compose survived the interruption, outside the cleanup"


def test_a_signal_on_leaving_the_verifier_spawn_still_stops_the_verifier(
    env, as_program, monkeypatch
):
    # The same boundary in image_gate verify: the verifier must still get SIGTERM first
    # (so it can remove its measurement container), never be left running.
    from tests.unit.test_image_gate import g5a_report, recording_verifier

    started: list = []
    _signal_right_after_spawn(monkeypatch, env.gate, started, ready=env.tmp / "verifier.json")
    good = json.loads(g5a_report(env.tmp).read_text())
    prefix = recording_verifier(env.tmp, good, 0, sleep=30)
    report_path = env.tmp / "g5a-out.json"
    code = env.gate.main(["verify", "--host", "unix:///run/x.sock", "--expect-id", B7,
                          "--report", str(report_path), "--prefix", str(prefix)])  # fmt: skip
    assert code == env.gate.EXIT_INTERRUPTED
    [pid] = started
    wait_for(lambda: not alive(pid), timeout=10)
    assert (env.tmp / "verifier.json.term").exists()  # stopped with SIGTERM first


def test_a_second_signal_during_the_verifier_grace_cannot_cut_its_cleanup(
    env, as_program, monkeypatch
):
    # After a timeout the verifier gets SIGTERM and a grace period to remove its
    # measurement container; a signal arriving meanwhile must not end that early.
    from tests.unit.test_image_gate import g5a_report

    monkeypatch.setattr(env.gate, "VERIFY_TIMEOUT", 1.5)  # the verifier is up by then
    prefix = env.tmp / "install"
    verifier = prefix / "src" / "scripts" / "service-account" / "image_manifest.py"
    verifier.parent.mkdir(parents=True)
    done = env.tmp / "cleanup.done"
    verifier.write_text(
        "import signal, sys, time\n"
        "def term(*_):\n"
        "    time.sleep(1.5)  # removing its container\n"
        f"    open({str(done)!r}, 'w').close()\n"
        "    sys.exit(143)\n"
        "signal.signal(signal.SIGTERM, term)\n"
        "time.sleep(30)\n"
    )
    json.loads(g5a_report(env.tmp).read_text())
    # Directed at the main thread, as the tools are single-threaded programs: a signal sent
    # to the process could be taken by another thread of the test process (masks are per
    # thread), which would test nothing.
    main = threading.main_thread().ident
    sender = threading.Timer(2.0, signal.pthread_kill, (main, signal.SIGTERM))
    sender.start()
    try:
        argv = ["verify", "--host", "unix:///run/x.sock", "--expect-id", B7]
        out = str(env.tmp / "out.json")
        code = env.gate.main([*argv, "--report", out, "--prefix", str(prefix)])
    finally:
        sender.join(10)
    assert done.exists(), "the verifier's cleanup was cut short"
    assert code in (env.gate.EXIT_FAILED, env.gate.EXIT_INTERRUPTED)


def test_a_verifier_that_cannot_start_is_named(env, monkeypatch, capsys):
    def fail(*_a, **_k):
        raise OSError(2, "No such file")

    monkeypatch.setattr(env.gate.subprocess, "Popen", fail)
    argv = ["verify", "--host", "unix:///run/x.sock", "--expect-id", B7]
    code = env.gate.main([*argv, "--report", str(env.tmp / "o.json"), "--prefix", str(env.tmp)])
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (code, report["reason"]) == (env.gate.EXIT_FAILED, "verifier_unavailable")


# --- U13 P-1: the lock spans Compose (PF-1), starts by verified container ID, and
# recovery after an abnormal end (PF-2') ---------------------------------------------------
#
# The property under test throughout: no container on an image other than the record's is
# ever started by a wrapped operation, whatever a killed earlier operation's daemon work
# does and whenever it lands. `started` in the stub's state logs every start (name, image,
# by whom), including Compose's own (modelled on Compose 5.8: `start`/`restart` start every
# container of the project listed at that moment; `up` starts what it planned, or with
# `up_relists` what a new listing finds, as Compose v2 did).

LAB = "brandsentinel-lab"
LAB_LABELS = {"bs-lab-proxy": [LAB, "lab-proxy"],
              "bs-lab-sandbox-proxy": [LAB, "lab-sandbox-proxy"]}  # fmt: skip
LAB_ON_B7 = {"bs-lab-proxy": B7, "bs-lab-sandbox-proxy": B7}
TMP_NAME = "0123abcd_bs-lab-proxy"  # a recreate's temporary name, carrying the labels


def late(image: str, *, on: str = "mutation", name: str = TMP_NAME, n: int = 1) -> dict:
    """A create from a killed earlier operation that the daemon completes late."""
    return {"on": on, "n": n, "name": name, "image": image, "labels": [LAB, "lab-proxy"]}


def started_images(daemon: Daemon) -> list[str]:
    return [image for _name, image, _how in daemon.state.get("started", [])]


def cev(name: str, action: str = "create", project: str | None = LAB) -> dict:
    attrs = {"name": name} | ({"com.docker.compose.project": project} if project else {})
    return {"Type": "container", "Action": action, "Actor": {"ID": "c" * 64, "Attributes": attrs}}


def nev(name: str, action: str = "disconnect") -> dict:
    return {"Type": "network", "Action": action,
            "Actor": {"ID": "n" * 64, "Attributes": {"name": name, "type": "bridge"}}}  # fmt: skip


def marker(env: Env, stack: str = "lab") -> Path:
    return env.lock.parent / f"compose-{stack}.intent"


def plant_marker(env: Env, stack: str = "lab", text: str | None = None) -> Path:
    env.lock.parent.mkdir(mode=0o700, exist_ok=True)
    path = marker(env, stack)
    if text is None:
        text = json.dumps({"v": 1, "stack": stack, "action": "up", "pid": 4242,
                           "started": 1796800000.5})  # fmt: skip
    path.write_text(text)
    path.chmod(0o600)
    return path


@pytest.fixture
def fast_settle(env, monkeypatch):
    monkeypatch.setattr(env.wrapper, "SETTLE_QUIET", 0.05)
    monkeypatch.setattr(env.wrapper, "SETTLE_TIMEOUT", 2.0)


def kinds(daemon: Daemon) -> list[str]:
    out = []
    for c in daemon.calls:
        argv = c["argv"][2:]
        out.append("image" if argv[:2] == ["image", "inspect"] else argv[0])
    return out


# start race: prevention, not containment


@pytest.mark.parametrize("action", ["start", "restart"])
def test_a_late_create_after_the_precheck_is_never_started(env, capsys, action):
    # A killed `up` (M8 approved then) had a create in flight; root then approved and B7
    # was activated. The create lands after this start's precheck. Compose `start` lists
    # the project anew and would start it: a superseded image with its egress route.
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers=dict(LAB_ON_B7), labels=LAB_LABELS, late=[late(M8)])
    code, report = env.run(daemon, action, capsys=capsys)
    assert M8 not in started_images(daemon), daemon.state["started"]
    assert TMP_NAME not in daemon.state["containers"]  # contained afterwards
    assert (code, report["reason"]) == (4, "containment_mismatch"), report


def test_a_late_create_during_up_is_never_started(env, capsys):
    # The same during an `up`, whatever Compose's start phase lists (Compose v2 re-listed).
    env.enforce()
    env.record(B7)
    daemon = env.daemon(up_relists=True, late_in_up=[late(M8)])
    code, report = env.run(daemon, "up", capsys=capsys)
    assert M8 not in started_images(daemon), daemon.state["started"]
    assert TMP_NAME not in daemon.state["containers"]
    assert code == 4, report


@pytest.mark.parametrize("action", ["start", "restart"])
def test_start_and_restart_start_only_verified_container_ids(env, capsys, action):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers=dict(LAB_ON_B7), labels=LAB_LABELS)
    code, report = env.run(daemon, action, capsys=capsys)
    assert code == 0, report
    assert daemon.compose_calls() == []  # Compose never chooses what starts
    starts = [c for c in daemon.calls if c["argv"][2:3] == [action]]
    assert len(starts) == 3
    for call in starts:
        [ref] = call["argv"][3:]
        assert len(ref) == 64 and all(ch in "0123456789abcdef" for ch in ref), ref
        assert call["lock_fd"] is True
    assert started_images(daemon) == [WEB, B7, B7]  # lab-web on its pinned image, first


def test_up_creates_without_starting_then_starts_only_verified_ids(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    [call] = daemon.compose_calls()
    assert "--no-start" in call["argv"] and "--detach" not in call["argv"]
    assert [how for _n, _i, how in daemon.state["started"]] == ["start"] * 3
    assert started_images(daemon) == [WEB, B7, B7]
    assert report["started"] == {
        "bs-lab-web": "started",
        "bs-lab-proxy": "started",
        "bs-lab-sandbox-proxy": "started",
    }


def test_a_container_on_another_image_after_up_is_not_started(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(runs=M8)  # Compose created on the wrong image (cannot happen by ID)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert started_images(daemon) == []
    assert (code, report["reason"]) == (4, "containment_mismatch")


def test_a_missing_sandbox_container_refuses_start_before_any_start(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers={"bs-lab-proxy": B7}, labels=LAB_LABELS)
    code, report = env.run(daemon, "start", capsys=capsys)
    assert (code, report["reason"]) == (3, "container_missing")
    assert daemon.state.get("started", []) == []


# PF-1: the lock's open file description goes with every child that can act


def test_the_lock_goes_to_compose_and_docker_children_only_on_enforced_starts(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon()
    assert env.run(daemon, "up", capsys=capsys)[0] == 0
    assert daemon.calls and all(c["lock_fd"] for c in daemon.calls)
    for action in ("stop", "ps"):
        before = len(daemon.calls)
        assert env.run(daemon, action, config=False, capsys=capsys)[0] == 0
        assert not any(c["lock_fd"] for c in daemon.calls[before:])


def test_development_starts_pass_no_lock(env, capsys):
    daemon = env.daemon(tags={LOCAL: B7})
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0 and report["enforced"] is False, report
    assert not any(c["lock_fd"] for c in daemon.calls)


def _lock_free(env: Env) -> bool:
    fd = os.open(env.lock, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def test_a_compose_tree_outliving_a_killed_wrapper_keeps_the_lock(env, capsys):
    # SIGKILL: the CLI dies with the wrapper (parent-death signal); the plugin does not
    # (docker/cli 29: a plain child in the CLI's group, ended by socket EOF). Until it ends,
    # nothing else may hold the lock: no activation, no restore, no other start.
    env.record(B7)
    plugin_pid = env.tmp / "plugin.pid"
    daemon = env.daemon(sleep_compose=30, plugin=str(plugin_pid), plugin_sleep=30)
    proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"))
    wait_for(lambda: plugin_pid.exists() and plugin_pid.read_text().strip() != "")
    plugin = int(plugin_pid.read_text())
    cli = daemon.compose_calls()[0]["pid"]
    proc.kill()
    proc.wait(timeout=10)
    try:
        wait_for(lambda: not alive(cli), timeout=10)
        assert alive(plugin)
        assert not _lock_free(env), "the lock was free while Compose still ran"
        done = subprocess.run(  # noqa: S603
            program(env, SCRIPT, *wrapper_argv(env, daemon, "--lock-timeout", "0.3", "up")),
            capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin"}, check=False,
        )  # fmt: skip
        report = json.loads(done.stdout.decode().splitlines()[-1])
        assert (done.returncode, report["reason"]) == (7, "lock_timeout"), report
        assert plugin in [p["pid"] for p in report["lock_open_by"]]
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(plugin, signal.SIGKILL)
    wait_for(lambda: not alive(plugin), timeout=10)
    wait_for(lambda: _lock_free(env), timeout=10)


# PF-2': the marker, settling and recovery


def test_a_start_writes_the_marker_before_compose_and_clears_it_on_pass(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(probe=[str(marker(env))])
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    acting = [c for c in daemon.calls if c["argv"][2:3] in (["compose"], ["start"])]
    assert acting and all(c["exists"][str(marker(env))] for c in acting)
    assert not marker(env).exists()


@pytest.mark.parametrize("how", ["term", "kill"])
def test_an_interrupted_or_killed_start_leaves_the_marker(env, how):
    env.record(B7)
    daemon = env.daemon(sleep_compose=30)
    proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"))
    wait_for(lambda: daemon.compose_calls())
    if how == "term":
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=30)
        assert proc.returncode == 5
    else:
        proc.kill()
        proc.wait(timeout=10)
    assert marker(env).exists()


def test_a_marker_makes_the_next_start_settle_and_contain_before_its_checks(
    env, capsys, fast_settle
):
    # A killed `up` on M8 left a container whose start completed late; root has since
    # approved B7. The next start first waits for the stack to go quiet, then contains
    # against the record, and only then checks eligibility and acts.
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS,
                        event_windows=[[cev("bs-lab-proxy", "create")], []])  # fmt: skip
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    order = kinds(daemon)
    assert order.index("events") < order.index("rm") < order.index("image") < order.index(
        "compose"
    )  # fmt: skip
    assert report["recovery"]["settle"]["windows"] == 2
    assert report["recovery"]["containment"]["bs-lab-proxy"] == "removed"
    assert M8 not in started_images(daemon)
    assert not marker(env).exists()


@pytest.mark.parametrize("action", ["start", "restart"])
def test_a_marker_makes_start_and_restart_recover_before_their_checks(
    env, capsys, fast_settle, action
):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8, "bs-lab-sandbox-proxy": B7},
                        labels=LAB_LABELS)  # fmt: skip
    code, report = env.run(daemon, action, capsys=capsys)
    # The M8 container is removed first; the fixed name is then missing, so it refuses.
    assert report["recovery"]["containment"]["bs-lab-proxy"] == "removed"
    assert (code, report["reason"]) == (3, "container_missing"), report
    assert started_images(daemon) == []
    assert marker(env).exists()  # a container refusal may be a late create: recover again


@pytest.mark.parametrize("action", ["up", "start"])
def test_a_late_create_after_the_quiet_interval_is_still_never_started(
    env, capsys, fast_settle, action
):
    # Quiet is a heuristic: a create can land after it. Prevention must not depend on it.
    env.enforce()
    env.record(B7)
    plant_marker(env)
    containers = dict(LAB_ON_B7) if action == "start" else {}
    daemon = env.daemon(containers=containers, labels=LAB_LABELS, up_relists=True,
                        late=[late(M8)])  # fmt: skip
    env.run(daemon, action, capsys=capsys)
    assert M8 not in started_images(daemon), daemon.state["started"]
    assert TMP_NAME not in daemon.state["containers"]
    assert marker(env).exists()  # not a clean pass: the next start recovers again


def test_a_withdrawal_between_interrupted_operations_removes_and_refuses(env, capsys, fast_settle):
    env.enforce()
    env.record(None)  # root withdrew the approval after the killed start
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8, "bs-lab-sandbox-proxy": M8},
                        labels=LAB_LABELS)  # fmt: skip
    ever_started(daemon, "bs-lab-proxy", "bs-lab-sandbox-proxy")  # they had run
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_anomaly")
    assert set(report["recovery"]["containment"].values()) == {"removed_started"}
    assert daemon.compose_calls() == [] and started_images(daemon) == []
    assert json.loads(marker(env).read_text())["action"] == "review"


def test_withdrawn_never_started_debris_is_removed_and_the_start_refuses(env, capsys, fast_settle):
    env.enforce()
    env.record(None)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (3, "record_missing")
    assert report["recovery"]["containment"]["bs-lab-proxy"] == "removed"
    assert report["recovery"]["anomaly"] == []
    assert daemon.compose_calls() == [] and started_images(daemon) == []
    assert not marker(env).exists()  # recovered and nothing of its own was done


@pytest.mark.parametrize(
    ("windows", "reason"),
    [(["fail"], "settle_failed"), (["garbage"], "settle_failed"),
     (["huge"] * 200, "settle_timeout"), (["partial"] * 200, "settle_timeout"),
     ([[nev("bs_lab")]] * 200, "settle_timeout")],
    ids=["stream-failed", "unparseable", "truncated", "unterminated", "never-quiet"],
)  # fmt: skip
def test_settling_never_takes_a_failed_or_incomplete_observation_as_quiet(
    env, capsys, fast_settle, windows, reason
):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS,
                        event_windows=windows)  # fmt: skip
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, reason), report
    assert daemon.compose_calls() == [] and "rm" not in kinds(daemon)
    assert marker(env).exists()


def test_only_the_stacks_own_events_count(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    unrelated = [cev("bs-sbx-1234", "start", project=None), nev("bs_sandbox", "connect"),
                 cev("bs-egress-proxy", "start", project="brandsentinel")]  # fmt: skip
    daemon = env.daemon(event_windows=[unrelated])
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["settle"]["windows"] == 1


def test_settle_queries_bounded_windows_that_overlap(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(event_windows=[[cev("bs-lab-proxy", "die")], []])
    assert env.run(daemon, "up", capsys=capsys)[0] == 0
    first, second = daemon.state["event_queries"]
    for q in (first, second):
        assert float(q[q.index("--since") + 1]) < float(q[q.index("--until") + 1])
    assert float(second[second.index("--since") + 1]) < float(first[first.index("--until") + 1])


def test_a_failed_recovery_containment_keeps_the_marker_and_stops(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS, rm_fails=True)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_failed")
    assert daemon.compose_calls() == [] and marker(env).exists()


def test_recover_settles_contains_and_clears_without_starting(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8, "bs-lab-sandbox-proxy": B7},
                        labels=LAB_LABELS)  # fmt: skip
    code, report = env.run(daemon, "recover", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["containment"] == {"bs-lab-proxy": "removed",
                                                 "bs-lab-sandbox-proxy": "ok"}  # fmt: skip
    assert daemon.compose_calls() == [] and started_images(daemon) == []
    assert not marker(env).exists()


def test_recover_is_for_enforced_stacks_only(env, capsys):
    daemon = env.daemon()
    code, report = env.run(daemon, "recover", capsys=capsys)
    assert (code, report["reason"]) == (3, "not_enforced")
    assert daemon.calls == []


def test_repeated_interruption_during_recovery_stays_recoverable(env):
    env.record(B7)
    plant_marker(env)
    busy = [[nev("bs_lab")]] * 400
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS, event_windows=busy)
    fast = {"SETTLE_QUIET": 0.05, "SETTLE_TIMEOUT": 60.0}
    for how in ("term", "kill"):
        proc = start_program(env, SCRIPT, *wrapper_argv(env, daemon, "up"), **fast)
        wait_for(lambda: len(daemon.state.get("event_queries", [])) >= 2)
        if how == "term":
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=30)
            assert proc.returncode == 5, out
        else:
            proc.kill()
            proc.wait(timeout=10)
        assert marker(env).exists() and daemon.compose_calls() == []
        daemon.update(event_queries=[])
    daemon.update(event_windows=[])
    done = subprocess.run(  # noqa: S603
        program(env, SCRIPT, *wrapper_argv(env, daemon, "up"), **fast),
        capture_output=True, timeout=60, env={"PATH": "/usr/bin:/bin"}, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout
    assert not marker(env).exists() and M8 not in started_images(daemon)


def _fifo(path: Path) -> None:
    os.mkfifo(path, 0o600)


def _hardlink(path: Path) -> None:
    good = plant_marker_text()
    other = path.parent / "other"
    other.write_text(good)
    other.chmod(0o600)
    os.link(other, path)


def _private(text: str):
    def make(path: Path) -> None:
        path.write_text(text)
        path.chmod(0o600)

    return make


def plant_marker_text(stack: str = "lab") -> str:
    return json.dumps({"v": 1, "stack": stack, "action": "up", "pid": 1, "started": 1.0})


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (_private("{not json"), "marker_corrupt"),
        (_private(plant_marker_text("sandbox")), "marker_corrupt"),
        (_private(plant_marker_text()[:-1] + ', "x": 1}'), "marker_corrupt"),
        (_private(json.dumps({"v": 2, "stack": "lab", "action": "up", "pid": 1,
                              "started": 1.0})), "marker_corrupt"),
        (_private(json.dumps({"v": 1, "stack": "lab", "action": "up", "pid": True,
                              "started": 1.0})), "marker_corrupt"),
        (_private(json.dumps({"v": True, "stack": "lab", "action": "up", "pid": 1,
                              "started": 1.0})), "marker_corrupt"),
        (_private(" " * 5000 + plant_marker_text()), "marker_unsafe"),
        (_private(""), "marker_corrupt"),
        (lambda p: p.symlink_to(p.parent / "image.lock"), "marker_unsafe"),
        (lambda p: p.mkdir(), "marker_unsafe"),
        (_fifo, "marker_unsafe"),
        (_hardlink, "marker_unsafe"),
        (lambda p: (p.write_text(plant_marker_text()), p.chmod(0o644)), "marker_unsafe"),
    ],
    ids=["unparseable", "other-stack", "extra-key", "version", "bool-pid", "bool-version",
         "oversized", "empty",
         "symlink", "directory", "fifo", "hardlink", "group-readable"],
)  # fmt: skip
def test_an_unsafe_or_corrupt_marker_refuses_every_start(env, capsys, make, reason):
    env.enforce()
    env.record(B7)
    env.lock.parent.mkdir(mode=0o700)
    path = marker(env)
    make(path)
    before = os.lstat(path)
    daemon = env.daemon(containers=dict(LAB_ON_B7), labels=LAB_LABELS)
    for action in ("up", "start", "restart", "recover"):
        code, report = env.run(daemon, action, capsys=capsys)
        assert (code, report["reason"]) == (3, reason), (action, report)
    assert daemon.calls == []  # refused before any Docker call
    after = os.lstat(path)
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)


def test_a_marker_of_another_owner_is_unsafe(env):
    env.lock.parent.mkdir(mode=0o700)
    plant_marker(env)
    dfd = os.open(env.lock.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(env.wrapper.Refused) as exc:
            env.wrapper.read_marker(dfd, "lab", owner=ME + 1)
        assert exc.value.reason == "marker_unsafe"
        assert env.wrapper.read_marker(dfd, "lab", owner=ME)["stack"] == "lab"
    finally:
        os.close(dfd)


def test_a_stale_temporary_marker_never_blocks_or_replaces_the_marker(env, capsys):
    env.enforce()
    env.record(B7)
    env.lock.parent.mkdir(mode=0o700)
    stale = env.lock.parent / "compose-lab.intent.new"
    stale.symlink_to(env.tmp / "elsewhere")
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert not (env.tmp / "elsewhere").exists() and not stale.exists()


def test_recover_after_a_withdrawal_removes_every_sandbox_container(env, capsys, fast_settle):
    env.enforce()
    env.record(None)
    plant_marker(env)
    daemon = env.daemon(containers=dict(LAB_ON_B7), labels=LAB_LABELS)
    code, report = env.run(daemon, "recover", capsys=capsys)
    assert code == 0, report
    assert set(report["recovery"]["containment"].values()) == {"removed"}
    assert daemon.sandbox_containers() == {} and started_images(daemon) == []
    assert daemon.state["containers"] == {"bs-lab-web": WEB}  # not a sandbox image: kept
    assert not marker(env).exists()


def test_a_failed_recover_without_a_marker_leaves_one_for_the_next_start(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    env.lock.parent.mkdir(mode=0o700)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS, rm_fails=True)
    code, report = env.run(daemon, "recover", capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_failed")
    assert json.loads(marker(env).read_text())["action"] == "recover"
    daemon.update(rm_fails=False)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["marker"] == "recover"
    assert M8 not in started_images(daemon) and not marker(env).exists()


def test_an_unwritable_marker_refuses_before_any_change(env, capsys):
    env.enforce()
    env.record(B7)
    env.lock.parent.mkdir(mode=0o700)
    (env.lock.parent / "compose-lab.intent.new").mkdir()  # cannot be cleared away
    for action, containers in (("up", {}), ("start", dict(LAB_ON_B7))):
        daemon = env.daemon(containers=containers, labels=LAB_LABELS)
        code, report = env.run(daemon, action, capsys=capsys)
        assert (code, report["reason"]) == (3, "marker_unwritable"), (action, report)
        assert daemon.compose_calls() == [] and started_images(daemon) == []
        assert "rm" not in kinds(daemon)
    assert not marker(env).exists()


def test_a_marker_that_cannot_be_cleared_is_reported_and_recovered_next_time(
    env, capsys, monkeypatch, fast_settle
):
    env.enforce()
    env.record(B7)
    real = os.unlink

    def unlink(path, *args, **kwargs):
        if str(path).endswith(".intent"):
            raise PermissionError(1, "denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(env.wrapper.os, "unlink", unlink)
    daemon = env.daemon()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report  # the start itself passed and is reported as such
    assert report["marker"].startswith("clear_failed"), report
    assert marker(env).exists()
    monkeypatch.setattr(env.wrapper.os, "unlink", real)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0 and report["recovery"]["marker"] == "up", report
    assert not marker(env).exists()


def test_a_settle_deadline_shorter_than_one_interval_never_reads_as_quiet(env, capsys, monkeypatch):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    monkeypatch.setattr(env.wrapper, "SETTLE_QUIET", 0.05)
    monkeypatch.setattr(env.wrapper, "SETTLE_TIMEOUT", 0.01)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "settle_timeout"), report
    assert "events" not in kinds(daemon) and "rm" not in kinds(daemon)
    assert marker(env).exists()


def test_a_partial_start_failure_still_starts_nothing_else_unchecked(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(containers=dict(LAB_ON_B7), labels=LAB_LABELS,
                        start_fails=["bs-lab-proxy"])  # fmt: skip
    code, report = env.run(daemon, "start", capsys=capsys)
    assert (code, report["reason"]) == (4, "start_failed"), report
    assert report["started"] == {"bs-lab-web": "started", "bs-lab-proxy": "failed",
                                 "bs-lab-sandbox-proxy": "started"}  # fmt: skip
    assert started_images(daemon) == [WEB, B7]
    assert marker(env).exists()  # not a pass


# lab-web: not a sandbox image, but started by the wrapper only when present and on the
# image the Compose file pins


def test_the_wrappers_lab_web_pin_is_the_compose_files():
    wrapper = _load(SCRIPT, "compose_gate_pin")
    pinned = _compose("lab.compose.yaml")["services"]["lab-web"]["image"]
    assert pinned == wrapper.LAB_WEB_IMAGE
    assert WEB_REF == wrapper.LAB_WEB_IMAGE


@pytest.mark.parametrize("action", ["start", "restart"])
@pytest.mark.parametrize(
    ("web", "reason"),
    [("absent", "container_missing"), (B7, "container_not_eligible"),
     (M8, "container_not_eligible"), ("uninspectable", "container_unknown")],
    ids=["absent", "sandbox-image-b7", "sandbox-image-m8", "uninspectable"],
)  # fmt: skip
def test_a_lab_web_not_on_its_pinned_image_refuses_before_any_start(
    env, capsys, action, web, reason
):
    # Nothing but lab-web's pinned image ever runs under that name through the wrapper, not
    # even the approved sandbox image (which would join lab-web's networks).
    env.enforce()
    env.record(B7)
    containers = dict(LAB_ON_B7)
    if web == "uninspectable":
        containers["bs-lab-web"] = WEB
    elif web != "absent":
        containers["bs-lab-web"] = web
    daemon = env.daemon(containers=containers, labels=LAB_LABELS, no_web=True,
                        inspect_fails=["bs-lab-web"] if web == "uninspectable" else [])  # fmt: skip
    code, report = env.run(daemon, action, capsys=capsys)
    assert (code, report["reason"]) == (3, reason), report
    assert started_images(daemon) == []


def test_an_up_that_leaves_lab_web_on_another_image_starts_nothing(env, capsys):
    env.enforce()
    env.record(B7)
    daemon = env.daemon(web_runs=M8)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "container_not_eligible"), report
    assert started_images(daemon) == []


# r2: recovery distinguishes debris from an execution anomaly; settling's completeness


def ever_started(daemon: Daemon, *names: str) -> None:
    daemon.update(ever={n: True for n in names}, running={n: True for n in names})


@pytest.mark.parametrize("action", ["up", "start", "restart"])
def test_a_recovery_that_removes_a_started_wrong_image_container_stops(
    env, capsys, fast_settle, action
):
    # A marker attests an interrupted operation, not where every container came from: a
    # wrong-image container that has run is removed, then the start stops for review.
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8, "bs-lab-sandbox-proxy": B7},
                        labels=LAB_LABELS)  # fmt: skip
    ever_started(daemon, "bs-lab-proxy")
    code, report = env.run(daemon, action, capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_anomaly"), report
    assert report["recovery"]["containment"]["bs-lab-proxy"] == "removed_started"
    assert report["recovery"]["anomaly"] == ["bs-lab-proxy"]
    evidence = report["recovery"]["removed"]["bs-lab-proxy"]
    assert evidence["image"] == M8 and len(evidence["id"]) == 64
    assert evidence["started_at"] != "0001-01-01T00:00:00Z"
    assert "bs-lab-proxy" not in daemon.state["containers"]
    assert daemon.compose_calls() == [] and started_images(daemon) == []
    assert "image" not in kinds(daemon)  # stopped before eligibility
    assert json.loads(marker(env).read_text())["action"] == "review"


def test_never_started_debris_is_removed_and_the_start_continues(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS)
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["containment"]["bs-lab-proxy"] == "removed"
    assert report["recovery"]["anomaly"] == []
    rm = [c["argv"][2:] for c in daemon.calls if c["argv"][2:3] == ["rm"]]
    assert len(rm[0]) == 2 and len(rm[0][1]) == 64  # by its ID, without force
    assert M8 not in started_images(daemon) and not marker(env).exists()


def test_a_start_landing_between_inspection_and_removal_is_an_anomaly(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS,
                        start_on_rm=["bs-lab-proxy"])  # fmt: skip
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_anomaly"), report
    assert report["recovery"]["containment"]["bs-lab-proxy"] == "removed_started"
    assert "bs-lab-proxy" not in daemon.state["containers"]
    assert daemon.compose_calls() == []


def test_recover_removes_a_started_wrong_image_container_and_reports_it(env, capsys, fast_settle):
    # `recover` is the containment step itself (no start follows): it passes and names it.
    env.enforce()
    env.record(None)
    daemon = env.daemon(containers=dict(LAB_ON_B7), labels=LAB_LABELS)
    ever_started(daemon, "bs-lab-proxy", "bs-lab-sandbox-proxy")
    code, report = env.run(daemon, "recover", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["anomaly"] == ["bs-lab-proxy", "bs-lab-sandbox-proxy"]
    assert daemon.sandbox_containers() == {}


def test_after_an_anomaly_only_recover_lets_starts_continue(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS)
    ever_started(daemon, "bs-lab-proxy")
    assert env.run(daemon, "up", capsys=capsys)[0] == 4
    before = len(daemon.calls)
    for action in ("up", "start", "restart"):
        code, report = env.run(daemon, action, capsys=capsys)
        assert (code, report["reason"]) == (3, "review_pending"), (action, report)
    assert len(daemon.calls) == before  # refused before any Docker call
    code, report = env.run(daemon, "recover", capsys=capsys)  # the operator, after review
    assert code == 0 and report["recovery"]["marker"] == "review", report
    assert not marker(env).exists()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0 and "recovery" not in report, report
    assert M8 not in started_images(daemon)


def test_a_failed_removal_with_an_anomaly_is_a_recovery_failure(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS, rm_fails=True)
    ever_started(daemon, "bs-lab-proxy")
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_failed"), report
    assert json.loads(marker(env).read_text())["action"] == "up"  # recovered next time
    assert daemon.compose_calls() == []


def test_an_uninspectable_container_in_recovery_is_never_taken_for_debris(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS,
                        inspect_fails=["bs-lab-proxy"])  # fmt: skip
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "recovery_failed"), report
    rm = [c["argv"][2:] for c in daemon.calls if c["argv"][2:3] == ["rm"]]
    assert rm and all(r[1] == "--force" for r in rm)  # no unforced, unverified removal
    assert daemon.compose_calls() == []


def test_an_answer_of_exactly_max_output_bytes_is_complete(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(event_windows=[{"filler": 64 * 1024}])  # 256 lines of 256 bytes
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["settle"]["windows"] == 1


def test_a_long_complete_answer_of_unrelated_events_is_quiet(env, capsys, fast_settle):
    # Completeness is judged on the bytes Docker returned, not on the answer's length:
    # 20 KiB of other containers' events, complete, is a quiet window for this stack.
    env.enforce()
    env.record(B7)
    plant_marker(env)
    daemon = env.daemon(event_windows=[{"filler": 20 * 1024}])
    code, report = env.run(daemon, "up", capsys=capsys)
    assert code == 0, report
    assert report["recovery"]["settle"]["windows"] == 1


def test_an_answer_truncated_exactly_at_a_line_end_is_never_quiet(env, capsys, fast_settle):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    # 256-byte lines: the 64 KiB cut lands exactly at the end of a line.
    daemon = env.daemon(containers={"bs-lab-proxy": M8}, labels=LAB_LABELS,
                        event_windows=[{"filler": 80 * 1024}] * 200)  # fmt: skip
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "settle_timeout"), report
    assert daemon.compose_calls() == [] and "rm" not in kinds(daemon)


def test_an_event_query_never_outlives_the_settle_budget_by_more_than_a_second(
    env, capsys, monkeypatch
):
    env.enforce()
    env.record(B7)
    plant_marker(env)
    monkeypatch.setattr(env.wrapper, "SETTLE_QUIET", 0.05)
    monkeypatch.setattr(env.wrapper, "SETTLE_TIMEOUT", 0.3)
    daemon = env.daemon(event_windows=[{"sleep": 10}])
    began = time.monotonic()
    code, report = env.run(daemon, "up", capsys=capsys)
    assert (code, report["reason"]) == (4, "settle_failed"), report
    assert time.monotonic() - began < 3  # 0.3 s budget, at least 1 s per query, overhead
    assert daemon.compose_calls() == []


# static: the start by ID stands in for Compose's start only while these stacks need nothing
# else from it


@pytest.mark.parametrize("file", ["compose.yaml", "lab.compose.yaml"])
def test_the_stacks_need_nothing_from_composes_start_phase(file):
    for name, svc in _compose(file)["services"].items():
        if svc.get("profiles") and not set(svc["profiles"]) & {"sandbox"}:
            continue  # never started by the wrapper (certstream)
        for key in ("depends_on", "post_start", "pre_stop", "secrets", "configs", "scale",
                    "deploy", "links", "extends"):  # fmt: skip
            assert key not in svc, (file, name, key)
        assert "container_name" in svc, (file, name)
