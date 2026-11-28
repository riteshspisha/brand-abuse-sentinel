"""Staging, verification, approval and activation by image ID (B7 U13b).

Script: scripts/service-account/image_gate.py (and its wrapper load-image.sh). Plan:
docs/plans/2026-11-10-002-chore-b7-production-promotion-plan.md ("Image loading and
activation", "The G1 stream filter", U13).

Docker is an inert stub that keeps images (by ID) and tags in a JSON state file and
records every call; nothing here reaches a daemon. Root is simulated: the approval
record's chain lives under a temporary root (tests/conftest.py), and the UIDs that mean
"root" are patched to the test's own. The security invariant checked at every step: an
image becomes eligible only when the root-owned record names its ID and
`brandsentinel-sandbox:local` resolves to that ID; nothing a refused or failed step
does moves `:local` or writes the record.
"""

import fcntl
import importlib.util
import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest
from tests.unit.test_stream_filter import Image

from brandsentinel.store import approval

REPO = Path(__file__).parents[2]
SCRIPT = REPO / "scripts" / "service-account" / "image_gate.py"
LOADER = REPO / "scripts" / "service-account" / "load-image.sh"
ME = os.getuid()
LOCAL = "brandsentinel-sandbox:local"
M8 = "sha256:" + "a8" * 32
B7 = "sha256:" + "b7" * 32
OTHER = "sha256:" + "0f" * 32


def load_gate():
    sys.dont_write_bytecode, saved = True, sys.dont_write_bytecode
    try:
        spec = importlib.util.spec_from_file_location("image_gate_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


# --- the Docker stub ---------------------------------------------------------------

STUB = textwrap.dedent(
    """\
    #!{python} -I
    import json, os, sys, time
    STATE = {state!r}
    args = sys.argv[1:]
    held = []
    for fd in os.listdir("/proc/self/fd"):
        try:
            if os.readlink("/proc/self/fd/" + fd).endswith("image.lock"):
                held.append(fd)
        except OSError:
            pass
    with open(STATE + ".calls", "a") as f:
        f.write(json.dumps({{"argv": args, "env": dict(os.environ), "pid": os.getpid(),
                             "lock_fds": held}}) + "\\n")
    if args[:1] != ["--host"]:
        sys.exit(64)
    args = args[2:]
    with open(STATE) as f:
        st = json.load(f)
    def save():
        with open(STATE + ".tmp", "w") as f:
            json.dump(st, f)
        os.replace(STATE + ".tmp", STATE)
    verb = args[0] if args[0] != "image" else args[1]
    time.sleep(st.get("sleep", {{}}).get(verb, 0))
    count = st.setdefault("count", {{}})
    count[verb] = count.get(verb, 0) + 1
    with open(STATE + ".tmp", "w") as f:
        json.dump(st, f)
    os.replace(STATE + ".tmp", STATE)
    if st.get("fail_at", {{}}).get(verb) == count[verb]:
        sys.stderr.write("stub failure\\n")
        sys.exit(1)
    if verb in st.get("fail", {{}}):
        sys.stderr.write("stub failure\\n")
        sys.exit(st["fail"][verb])
    def resolve(ref):
        return ref if ref in st["images"] else st["tags"].get(ref)
    if verb == "info":
        print(st["root"])
    elif verb == "inspect":
        fmt, ref = args[3], args[4]
        iid = resolve(ref)
        if iid is None:
            sys.stderr.write("Error response from daemon: No such image: " + ref + "\\n")
            sys.exit(1)
        if fmt == "{{{{.Id}}}}":
            print(st.get("lie", {{}}).get(ref, iid))
        else:
            tags = sorted(t for t, i in st["tags"].items() if i == iid)
            print(json.dumps(tags or None))
    elif verb == "tag":
        iid = resolve(args[1])
        if iid is None:
            sys.exit(1)
        st["tags"][args[2]] = iid
        save()
    elif verb == "load":
        sys.stdin.buffer.read()
        lid = st["load_id"]
        st["images"].append(lid)
        for t in st.get("load_tags", []):
            st["tags"][t] = lid
        st["tags"].update(st.get("load_moves", {{}}))
        save()
        print("Loaded image ID: " + lid)
    else:
        sys.exit(64)
    """
)


class Daemon:
    def __init__(self, tmp: Path, **state) -> None:
        self.dir = tmp / "daemon"
        self.dir.mkdir()
        self.state_path = self.dir / "state.json"
        base = {"images": [M8], "tags": {LOCAL: M8}, "root": str(tmp)}
        base.update(state)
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

    def local(self) -> str | None:
        return self.state["tags"].get(LOCAL)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """The account's runtime directory, root's view of it, and the record chain."""
    runtime_root = tmp_path / "run" / "user"
    runtime = runtime_root / str(ME)
    runtime.mkdir(parents=True)
    for d in (tmp_path / "run", runtime_root):
        d.chmod(0o755)
    runtime.chmod(0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    # A record chain of this test's own: conftest's anchor-free root is session-wide.
    chain = tmp_path / "root"
    etc = chain / "etc" / "brandsentinel"
    etc.mkdir(parents=True)
    for d in (chain, chain / "etc", etc):
        d.chmod(0o755)
    monkeypatch.setattr(approval, "CHAIN_ROOT", chain)
    monkeypatch.setattr(approval, "APPROVAL_PATH", etc / "image-approval.yaml")
    monkeypatch.setattr(approval, "TRUSTED_UID", ME)
    gate = load_gate()
    monkeypatch.setattr(gate.common, "RUNTIME_ROOT", runtime_root)
    monkeypatch.setattr(gate.common, "RUNTIME_CHAIN_ROOT", tmp_path)
    monkeypatch.setattr(gate.common, "RUNTIME_ROOT_OWNER", ME)
    monkeypatch.setattr(gate, "REQUIRED_EUID", ME)
    monkeypatch.setattr(gate, "anchor_account_uid", lambda: ME)
    return gate, runtime, tmp_path


def run(gate, *argv, capsys) -> tuple[int, dict]:
    code = gate.main(list(argv))
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1, lines
    return code, json.loads(lines[0])


def record() -> bytes | None:
    path = Path(approval.APPROVAL_PATH)
    return path.read_bytes() if path.exists() else None


def write_record(image: str) -> None:
    path = Path(approval.APPROVAL_PATH)
    path.write_text(f"image_id: {image}\ncomplete: true\n")
    path.chmod(0o644)


def bind_rollback(image: str, mode: int = 0o644) -> Path:
    path = Path(approval.APPROVAL_PATH).parent / "image-rollback.yaml"
    path.write_text(f"image_id: {image}\ncomplete: true\n")
    path.chmod(mode)
    return path


def g5a_report(tmp: Path, image: str = B7, **overrides) -> Path:
    report = {
        "schema": 1,
        "profile": "load",
        "image": image,
        "image_id": image,
        "id_matches": True,
        "binding": {"image_id": "bound to --expect-id"},
        "totals": {"violations": 0},
        "violations": [],
        "verdict": "ok",
    }
    for key, value in overrides.items():
        if value is None:
            report.pop(key, None)
        else:
            report[key] = value
    path = tmp / f"g5a-{len(list(tmp.glob('g5a-*')))}.json"
    path.write_text(json.dumps(report))
    return path


# --- arguments: IDs only, never names ------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        LOCAL,
        "brandsentinel-sandbox:held-" + "a8" * 32,
        "b7" * 32,
        "sha256:" + "B7" * 32,
        "sha256:" + "b7" * 31,
        B7 + "\n",
        " " + B7,
        "sha512:" + "b7" * 32,
    ],
    ids=["local-tag", "hold-tag", "bare-hex", "upper", "short", "newline", "space", "sha512"],
)
@pytest.mark.parametrize("command", ["activate", "approve", "restore", "stage", "verify"])
def test_every_command_takes_an_id_never_a_name(env, capsys, tmp_path, command, value):
    gate, *_ = env
    write_record(M8)
    before = record()
    argv = {
        "activate": ["activate", "--host", "unix:///x", "--id", value],
        "approve": ["approve", "--id", value, "--g5a-report", str(g5a_report(tmp_path))],
        "restore": ["restore", "--id", value],
        "stage": ["stage", "--host", "unix:///x", "--expect-id", value],
        "verify": ["verify", "--host", "unix:///x", "--expect-id", value, "--report", "/x"],
    }[command]
    assert gate.main(argv) == gate.EXIT_USAGE
    assert record() == before


@pytest.mark.parametrize(
    ("docker", "host"),
    [("docker", "unix:///run/x.sock"), ("/usr/bin/docker", "tcp://192.0.2.1:2375"), ("/d", "")],
)
def test_docker_and_host_must_be_explicit_and_local(env, capsys, docker, host):
    gate, *_ = env
    write_record(B7)
    code, report = run(
        gate, "activate", "--docker", docker, "--host", host, "--id", B7, capsys=capsys
    )
    assert code == gate.EXIT_USAGE and report["reason"] == "usage"


# --- G5c activation ----------------------------------------------------------------------


def activate(gate, daemon: Daemon, image: str, capsys, *extra) -> tuple[int, dict]:
    argv = ["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", image]
    return run(gate, *argv, *extra, capsys=capsys)


def test_activation_holds_the_previous_image_by_its_id_then_tags_local(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert code == gate.EXIT_PASS, report
    tags = daemon.state["tags"]
    assert tags[LOCAL] == B7
    assert tags["brandsentinel-sandbox:held-" + M8[7:]] == M8
    assert report["local_before"] == M8 and report["local_after"] == B7
    tag_calls = [c["argv"][2:] for c in daemon.calls if c["argv"][2] == "tag"]
    # By ID, both of them: never from a name.
    assert tag_calls == [["tag", M8, "brandsentinel-sandbox:held-" + M8[7:]], ["tag", B7, LOCAL]]


def test_activation_is_idempotent(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    assert activate(gate, daemon, B7, capsys)[0] == gate.EXIT_PASS
    tags = daemon.state["tags"]
    code, report = activate(gate, daemon, B7, capsys)
    assert code == gate.EXIT_PASS and daemon.state["tags"] == tags
    assert "held" not in report


def test_activation_with_no_local_tag_yet(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[B7], tags={})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert code == gate.EXIT_PASS and daemon.local() == B7 and report["local_before"] is None


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        (lambda: None, "record_missing"),
        (lambda: write_record(OTHER), "record_mismatch"),
        (lambda: write_record(M8), "record_mismatch"),
        (lambda: Path(approval.APPROVAL_PATH).write_text("image_id: x\n"), "record_malformed"),
        (lambda: Path(approval.APPROVAL_PATH).chmod(0o666), "record_unsafe"),
    ],
    ids=["missing", "other-id", "previous-id", "malformed", "writable"],
)
def test_activation_needs_a_safe_record_naming_exactly_that_id(env, capsys, setup, reason):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7, OTHER])
    if reason == "record_unsafe":
        write_record(B7)
    setup()
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, reason), report
    assert daemon.local() == M8
    assert not any(c["argv"][2] == "tag" for c in daemon.calls)


def test_a_symlinked_record_is_refused(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    target = tmp / "elsewhere.yaml"
    target.write_text(f"image_id: {B7}\ncomplete: true\n")
    Path(approval.APPROVAL_PATH).symlink_to(target)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "record_unsafe")
    assert daemon.local() == M8


def test_activation_refuses_an_approved_image_that_is_not_present(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8])  # pruned or never staged (F8)
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "image_missing")
    assert daemon.local() == M8


def test_a_hold_tag_naming_another_image_stops_before_local_moves(env, capsys):
    gate, _, tmp = env
    hold = "brandsentinel-sandbox:held-" + M8[7:]
    daemon = Daemon(tmp, images=[M8, B7, OTHER], tags={LOCAL: M8, hold: OTHER})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "hold_tag_conflict")
    assert daemon.local() == M8


@pytest.mark.parametrize("verb", ["tag", "inspect"])
def test_a_docker_failure_is_named_and_local_stays_or_is_approved(env, capsys, verb):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7], fail={verb: 1})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert code == gate.EXIT_FAILED and report["reason"] == "docker_failed"
    assert daemon.local() in (M8, B7)  # never anything the record does not cover


def test_local_that_does_not_read_back_as_the_id_is_a_failure(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7, OTHER], lie={LOCAL: OTHER})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "local_reread")


def test_malformed_docker_output_is_never_taken_for_an_id(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7], lie={B7: "brandsentinel-sandbox:local"})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "docker_output")
    assert daemon.local() == M8


def test_docker_gets_a_fixed_environment_and_the_named_host(env, capsys, monkeypatch):
    gate, _, tmp = env
    monkeypatch.setenv("DOCKER_HOST", "tcp://192.0.2.1:2375")
    monkeypatch.setenv("DOCKER_CONTEXT", "elsewhere")
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp))
    monkeypatch.setenv("PATH", f"{tmp}:/usr/bin:/bin")
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    assert activate(gate, daemon, B7, capsys)[0] == gate.EXIT_PASS
    for call in daemon.calls:
        assert call["argv"][:2] == ["--host", daemon.host]
        assert not any(k.startswith("DOCKER_") for k in call["env"]), call["env"]
        assert call["env"]["PATH"] == "/usr/bin:/bin"


def test_activation_refuses_root(env, capsys, monkeypatch):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    monkeypatch.setattr(gate.os, "geteuid", lambda: 0)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "root_refused")
    assert daemon.calls == []


# --- G5r and rollback: by ID only --------------------------------------------------------


def test_rollback_is_restore_then_activate_by_the_m8_id(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    assert activate(gate, daemon, B7, capsys)[0] == gate.EXIT_PASS
    assert run(gate, "init-lock", capsys=capsys)[0] == gate.EXIT_PASS
    bind_rollback(M8)
    code, report = run(gate, "restore", "--id", M8, capsys=capsys)
    assert code == gate.EXIT_PASS, report
    assert report["record_before"] == B7 and report["record_after"] == M8
    # Between G5r and the retag: record = M8, :local = B7 -> U14 disables stages.
    assert daemon.local() == B7
    code, report = activate(gate, daemon, M8, capsys)
    assert code == gate.EXIT_PASS and daemon.local() == M8
    assert daemon.state["tags"]["brandsentinel-sandbox:held-" + B7[7:]] == B7
    assert daemon.state["tags"]["brandsentinel-sandbox:held-" + M8[7:]] == M8  # never moved


def test_a_rollback_by_a_hold_tag_is_refused(env, capsys):
    gate, _, tmp = env
    write_record(B7)
    hold = "brandsentinel-sandbox:held-" + M8[7:]
    assert gate.main(["restore", "--id", hold]) == gate.EXIT_USAGE
    daemon = Daemon(tmp, images=[M8, B7], tags={LOCAL: B7, hold: M8})
    assert (
        gate.main(["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", hold])
        == gate.EXIT_USAGE
    )
    assert daemon.local() == B7 and daemon.calls == []


def test_activating_the_previous_id_without_restore_is_refused(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7], tags={LOCAL: B7})
    write_record(B7)
    code, report = activate(gate, daemon, M8, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "record_mismatch")
    assert daemon.local() == B7


# --- G5b approval ------------------------------------------------------------------------


def approve(gate, tmp, capsys, image=B7, report=None) -> tuple[int, dict]:
    report = report or g5a_report(tmp, image)
    return run(gate, "approve", "--id", image, "--g5a-report", str(report), capsys=capsys)


def test_approval_writes_the_exact_record_atomically(env, capsys):
    gate, _, tmp = env
    write_record(M8)
    assert run(gate, "init-lock", capsys=capsys)[0] == gate.EXIT_PASS
    code, report = approve(gate, tmp, capsys)
    assert code == gate.EXIT_PASS, report
    assert record() == f"image_id: {B7}\ncomplete: true\n".encode()
    path = Path(approval.APPROVAL_PATH)
    assert path.stat().st_mode & 0o777 == 0o644
    assert approval.load_approval().image_id == B7
    assert list(path.parent.iterdir()) == [path]  # no temporary file left


@pytest.mark.parametrize(
    "overrides",
    [
        {"verdict": "MISMATCH"},
        {"verdict": "INCOMPLETE", "incomplete": ["x"]},
        {"profile": "release"},
        {"image_id": OTHER},
        {"id_matches": False},
        {"id_matches": "true"},
        {"binding": {"image_id": "NOT BOUND"}},
        {"totals": {"violations": 1}},
        {"totals": None},
        {"incomplete": []},
    ],
    ids=["mismatch", "incomplete", "release", "other-id", "no-match", "str-true", "unbound",
         "violation", "no-totals", "incomplete-key"],
)  # fmt: skip
def test_approval_needs_a_passing_load_report_for_that_id(env, capsys, overrides):
    gate, _, tmp = env
    write_record(M8)
    run(gate, "init-lock", capsys=capsys)
    code, report = approve(gate, tmp, capsys, report=g5a_report(tmp, B7, **overrides))
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "g5a_report_not_passing"), report
    assert record() == f"image_id: {M8}\ncomplete: true\n".encode()


@pytest.mark.parametrize(
    "content", [b"", b"[]", b"not json", b'{"verdict": "ok", "verdict": "ok"}']
)
def test_a_malformed_report_is_refused(env, capsys, tmp_path, content):
    gate, *_ = env
    run(gate, "init-lock", capsys=capsys)
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    code, report = approve(gate, tmp_path, capsys, report=bad)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "g5a_report_malformed")
    assert record() is None


def test_a_symlinked_or_special_report_is_refused(env, capsys, tmp_path):
    gate, *_ = env
    run(gate, "init-lock", capsys=capsys)
    link = tmp_path / "link.json"
    link.symlink_to(g5a_report(tmp_path))
    assert approve(gate, tmp_path, capsys, report=link)[1]["reason"] == "g5a_report_unreadable"
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert approve(gate, tmp_path, capsys, report=fifo)[1]["reason"] == "g5a_report_unreadable"
    assert record() is None


def test_approval_and_restore_are_root_only(env, capsys, monkeypatch):
    gate, _, tmp = env
    monkeypatch.setattr(gate, "REQUIRED_EUID", ME + 1)
    assert approve(gate, tmp, capsys)[1]["reason"] == "not_root"
    assert run(gate, "restore", "--id", M8, capsys=capsys)[1]["reason"] == "not_root"
    assert record() is None


def test_a_stale_temporary_file_from_an_interrupted_write_is_replaced(env, capsys):
    gate, _, tmp = env
    write_record(M8)
    stale = Path(approval.APPROVAL_PATH).parent / ".image-approval.yaml.new"
    stale.write_text("image_id: sha256:")  # cut short
    run(gate, "init-lock", capsys=capsys)
    assert approve(gate, tmp, capsys)[0] == gate.EXIT_PASS
    assert approval.load_approval().image_id == B7 and not stale.exists()


def test_a_symlink_at_the_temporary_name_is_refused_not_followed(env, capsys):
    gate, _, tmp = env
    write_record(M8)
    target = tmp / "target"
    target.write_text("untouched")
    (Path(approval.APPROVAL_PATH).parent / ".image-approval.yaml.new").symlink_to(target)
    run(gate, "init-lock", capsys=capsys)
    code, report = approve(gate, tmp, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "record_unsafe")
    assert target.read_text() == "untouched"
    assert approval.load_approval().image_id == M8


@pytest.mark.parametrize("where", ["chain", "directory"])
def test_an_unsafe_record_directory_is_refused(env, capsys, where):
    gate, _, tmp = env
    directory = Path(approval.APPROVAL_PATH).parent
    run(gate, "init-lock", capsys=capsys)
    (directory if where == "directory" else directory.parent).chmod(0o777)
    code, report = approve(gate, tmp, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "record_unsafe")
    assert record() is None


def test_a_missing_record_directory_is_refused(env, capsys):
    gate, _, tmp = env
    run(gate, "init-lock", capsys=capsys)
    Path(approval.APPROVAL_PATH).parent.rmdir()
    code, report = approve(gate, tmp, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "record_dir_missing")


def test_an_interrupted_write_leaves_the_old_record_whole(env, capsys, monkeypatch):
    gate, _, tmp = env
    write_record(M8)
    run(gate, "init-lock", capsys=capsys)

    def die(*_a, **_k):
        raise gate.Interrupted("SIGTERM")

    monkeypatch.setattr(gate.os, "rename", die)
    code, report = approve(gate, tmp, capsys)
    assert (code, report["verdict"]) == (gate.EXIT_INTERRUPTED, "interrupted")
    assert approval.load_approval().image_id == M8  # old or new, never part of one


def test_an_unwritable_record_is_an_error_and_keeps_the_old_one(env, capsys, monkeypatch):
    gate, _, tmp = env
    write_record(M8)
    run(gate, "init-lock", capsys=capsys)

    def full(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(gate.os, "fsync", full)
    code, report = approve(gate, tmp, capsys)
    assert (code, report["reason"]) == (gate.EXIT_ERROR, "OSError")
    assert approval.load_approval().image_id == M8


# --- the image lock ----------------------------------------------------------------------


def lock_path(runtime: Path) -> Path:
    return runtime / "brandsentinel" / "image.lock"


def test_the_account_creates_a_private_lock(env, capsys):
    gate, runtime, _ = env
    assert run(gate, "init-lock", capsys=capsys)[0] == gate.EXIT_PASS
    path = lock_path(runtime)
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700


def test_root_never_creates_the_lock(env, capsys):
    gate, runtime, tmp = env
    code, report = approve(gate, tmp, capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "lock_missing")
    assert not (runtime / "brandsentinel").exists() and record() is None


@pytest.mark.parametrize(
    "hazard", ["symlink-file", "symlink-dir", "fifo", "shared-dir", "hardlink"]
)
def test_lock_hazards_are_refused(env, capsys, hazard):
    gate, runtime, tmp = env
    lock_dir = runtime / "brandsentinel"
    elsewhere = tmp / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    if hazard == "symlink-dir":
        lock_dir.symlink_to(elsewhere)
    else:
        lock_dir.mkdir(mode=0o700)
    if hazard == "symlink-file":
        (elsewhere / "x").write_text("")
        lock_path(runtime).symlink_to(elsewhere / "x")
    elif hazard == "fifo":
        os.mkfifo(lock_path(runtime))
    elif hazard == "shared-dir":
        lock_dir.chmod(0o777)
    elif hazard == "hardlink":
        (elsewhere / "x").write_text("")
        os.link(elsewhere / "x", lock_path(runtime))
    for argv in (["init-lock"], ["restore", "--id", M8]):
        code, report = run(gate, *argv, capsys=capsys)
        assert (code, report["reason"]) == (gate.EXIT_REFUSED, "lock_unsafe"), (argv, report)
    assert record() is None


def _hold(path: Path, release: threading.Event, held: threading.Event) -> None:
    fd = os.open(path, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    held.set()
    release.wait(10)
    os.close(fd)


def test_a_held_lock_times_out_with_its_own_exit_code_and_changes_nothing(env, capsys):
    gate, runtime, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    run(gate, "init-lock", capsys=capsys)
    release, held = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold, args=(lock_path(runtime), release, held))
    holder.start()
    held.wait(5)
    try:
        code, report = activate(gate, daemon, B7, capsys, "--lock-timeout", "0.3")
        assert (code, report["reason"]) == (gate.EXIT_LOCK_TIMEOUT, "lock_timeout")
        code, report = run(gate, "restore", "--id", M8, "--lock-timeout", "0.3", capsys=capsys)
        assert code == gate.EXIT_LOCK_TIMEOUT
    finally:
        release.set()
        holder.join()
    assert daemon.local() == M8 and daemon.calls == []
    assert approval.load_approval().image_id == B7


def test_state_is_read_only_after_the_lock_is_held(env, capsys):
    # Root restores M8 while an activation of B7 waits: the activation must see the new
    # record, not the one that was current when it started.
    gate, runtime, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    run(gate, "init-lock", capsys=capsys)
    release, held = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold, args=(lock_path(runtime), release, held))
    holder.start()
    held.wait(5)
    result = {}
    worker = threading.Thread(
        target=lambda: result.update(code=gate.main(
            ["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", B7]
        ))
    )  # fmt: skip
    worker.start()
    time.sleep(0.3)
    write_record(M8)  # as G5r would, under the lock it holds
    release.set()
    holder.join()
    worker.join(10)
    capsys.readouterr()
    assert result["code"] == gate.EXIT_REFUSED
    assert daemon.local() == M8


def test_a_lock_replaced_while_waiting_is_refused(env, capsys):
    gate, runtime, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    run(gate, "init-lock", capsys=capsys)
    release, held = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold, args=(lock_path(runtime), release, held))
    holder.start()
    held.wait(5)
    result = {}
    worker = threading.Thread(
        target=lambda: result.update(code=gate.main(
            ["activate", "--docker", str(daemon.exe), "--host", daemon.host, "--id", B7]
        ))
    )  # fmt: skip
    worker.start()
    time.sleep(0.3)
    lock_path(runtime).unlink()
    lock_path(runtime).write_text("")
    lock_path(runtime).chmod(0o600)
    release.set()
    holder.join()
    worker.join(10)
    out = capsys.readouterr().out
    assert result["code"] == gate.EXIT_REFUSED and "lock_unsafe" in out
    assert daemon.local() == M8


def test_the_lock_descriptor_is_not_inherited_by_docker(env, capsys):
    gate, runtime, tmp = env
    daemon = Daemon(tmp, images=[M8, B7], sleep={"tag": 0.5})
    write_record(B7)
    probe = tmp / "probe.py"
    probe.write_text(
        "import fcntl, os, sys\n"
        f"fd = os.open({str(lock_path(runtime))!r}, os.O_RDONLY)\n"
        "fcntl.flock(fd, fcntl.LOCK_EX)\n"
    )
    assert activate(gate, daemon, B7, capsys)[0] == gate.EXIT_PASS
    # Once the tool has returned, nothing it started still holds the lock.
    subprocess.run([sys.executable, "-I", str(probe)], check=True, timeout=5)  # noqa: S603


# --- G1 staging through the filter -------------------------------------------------------


RUNNER = textwrap.dedent(
    """\
    import importlib.util, json, sys
    from pathlib import Path
    cfg = json.loads(sys.argv[1])
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("image_gate", cfg["script"])
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    gate.common.RUNTIME_ROOT = Path(cfg["runtime_root"])
    gate.common.RUNTIME_CHAIN_ROOT = Path(cfg["chain_root"])
    gate.common.RUNTIME_ROOT_OWNER = cfg["owner"]
    sys.exit(gate.cli(sys.argv[2:]))
    """
)


def runner_argv(runtime: Path, *argv: str) -> list[str]:
    """The tool, run as __main__ would run it, with this test's runtime root."""
    runner = runtime.parent / "runner.py"
    runner.write_text(RUNNER)
    cfg = {
        "script": str(SCRIPT),
        "runtime_root": str(runtime.parent),
        "chain_root": str(runtime.parent.parent.parent),
        "owner": ME,
    }
    return [sys.executable, "-I", "-B", str(runner), json.dumps(cfg), *argv]


def stage_env(runtime: Path, extra: dict | None = None) -> dict:
    env = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": str(runtime), "HOME": str(runtime)}
    env.update(extra or {})
    return env


def stage(daemon: Daemon, runtime: Path, data: bytes, expect: str, *extra, env=None):
    done = subprocess.run(  # noqa: S603
        runner_argv(runtime, "stage", "--docker", str(daemon.exe), "--host", daemon.host,
                    "--expect-id", expect, "--min-free-gib", "0", *extra),
        input=data, capture_output=True, env=env or stage_env(runtime), timeout=60, check=False,
    )  # fmt: skip
    lines = done.stdout.decode().splitlines()
    assert len(lines) == 1, (done.stdout, done.stderr)
    return done.returncode, json.loads(lines[0])


def test_staging_loads_through_the_filter_and_names_nothing(env):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=image.id)
    hostile = {"DOCKER_HOST": "tcp://192.0.2.1:2375", "DOCKER_CONFIG": str(tmp)}
    code, report = stage(
        daemon, runtime, image.archive(), image.id, env=stage_env(runtime, hostile)
    )
    assert code == gate.EXIT_PASS, report
    assert report["filter"]["verdict"] == "pass" and report["staged_id"] == image.id
    assert image.id in daemon.state["images"] and daemon.local() == M8
    assert report["tags_after"] == []
    loads = [c for c in daemon.calls if "load" in c["argv"]]
    assert len(loads) == 1 and loads[0]["argv"] == ["--host", daemon.host, "load"]
    for call in daemon.calls:  # the tool's own calls and the filter's load alike
        assert call["argv"][:2] == ["--host", daemon.host]
        assert not any(k.startswith("DOCKER_") for k in call["env"]), call["env"]


def test_staging_refuses_a_named_archive_and_kills_the_load(env):
    gate, runtime, tmp = env
    image = Image(index_entry_extra={"annotations": {"io.containerd.image.name": LOCAL}})
    daemon = Daemon(tmp, load_id=image.id, load_tags=[LOCAL])
    code, report = stage(daemon, runtime, image.archive(), image.id)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "filter_refused")
    assert report["filter"]["index_sent"] is False
    assert daemon.local() == M8 and image.id not in daemon.state["images"]


def test_a_daemon_that_names_the_staged_image_anyway_is_a_stop(env):
    # Detection after the fact (the filter's acceptance is the real-daemon test's).
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=image.id, load_tags=["scratch:named"])
    code, report = stage(daemon, runtime, image.archive(), image.id)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "staged_image_named")


def test_a_load_that_names_the_staged_image_local_is_a_stop(env):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=image.id, load_tags=[LOCAL])
    code, report = stage(daemon, runtime, image.archive(), image.id)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "staged_image_named")


def test_a_load_that_moves_local_elsewhere_is_a_stop(env):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, images=[M8, OTHER], load_id=image.id, load_moves={LOCAL: OTHER})
    code, report = stage(daemon, runtime, image.archive(), image.id)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "local_moved")


def test_a_load_of_another_image_fails(env):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=OTHER)
    code, report = stage(daemon, runtime, image.archive(), image.id)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "filter_failed")
    assert daemon.local() == M8


def test_a_truncated_stream_is_refused(env):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=image.id)
    code, report = stage(daemon, runtime, image.archive()[:-1024], image.id)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "filter_refused")
    assert image.id not in daemon.state["images"]


def test_staging_refuses_without_enough_free_space(env):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=image.id)
    code, report = stage(daemon, runtime, image.archive(), image.id, "--min-free-gib", "1e9")
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "disk_space")
    assert not any("load" in c["argv"] for c in daemon.calls)


def test_staging_waits_for_the_image_lock(env, capsys):
    gate, runtime, tmp = env
    run(gate, "init-lock", capsys=capsys)
    image = Image()
    daemon = Daemon(tmp, load_id=image.id)
    release, held = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold, args=(lock_path(runtime), release, held))
    holder.start()
    held.wait(5)
    try:
        code, report = stage(daemon, runtime, image.archive(), image.id, "--lock-timeout", "0.3")
    finally:
        release.set()
        holder.join()
    assert (code, report["reason"]) == (gate.EXIT_LOCK_TIMEOUT, "lock_timeout")
    assert daemon.calls == []


def test_an_interrupted_stage_kills_the_load_and_names_nothing(env):
    gate, runtime, tmp = env
    image = Image(layers=[b"\x1f\x8b" + os.urandom(1 << 20)])
    daemon = Daemon(tmp, load_id=image.id)
    data = image.archive()
    proc = subprocess.Popen(  # noqa: S603
        runner_argv(runtime, "stage", "--docker", str(daemon.exe), "--host", daemon.host,
                    "--expect-id", image.id, "--min-free-gib", "0"),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=stage_env(runtime),
    )  # fmt: skip
    proc.stdin.write(data[: len(data) // 2])
    proc.stdin.flush()
    time.sleep(1.0)
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=30)  # the input stays open: only the signal can end this run
    out = proc.stdout.read()
    proc.stdin.close()
    report = json.loads(out.decode().splitlines()[-1])
    assert (proc.returncode, report["verdict"]) == (gate.EXIT_INTERRUPTED, "interrupted"), report
    loads = [c["pid"] for c in daemon.calls if "load" in c["argv"]]
    assert loads, "the load had started"
    deadline = time.monotonic() + 10
    while any(Path(f"/proc/{pid}").exists() for pid in loads) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(Path(f"/proc/{pid}").exists() for pid in loads), "the load survived"
    time.sleep(0.2)
    assert image.id not in daemon.state["images"] and daemon.local() == M8


# --- load-image.sh: the only staging entry point ----------------------------------------


def _prefix(tmp: Path) -> Path:
    """A prefix whose interpreter only records how load-image.sh called it."""
    prefix = tmp / "prefix"
    (prefix / "venv" / "bin").mkdir(parents=True)
    python = prefix / "venv" / "bin" / "python"
    python.write_text(
        f"#!{sys.executable} -I\n"
        "import json, os, sys\n"
        f"open({str(tmp / 'loader-argv.json')!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        "sys.exit(0)\n"
    )
    python.chmod(0o755)
    return prefix


def test_load_image_stages_through_the_filter_never_a_bare_load():
    text = LOADER.read_text()
    assert "docker load" not in text.replace("owns `docker load`", "")
    assert 'image_gate.py" stage' in text and "-I -B" in text


def _loader(tmp: Path, runtime: Path, *argv: str, prefix: Path | None = None, env=None):
    base = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": str(runtime),
            "PREFIX": str(prefix or _prefix(tmp)), "MIN_FREE_GIB": "3"}  # fmt: skip
    if env is not None:
        base = env
    return subprocess.run(  # noqa: S603
        ["/bin/sh", str(LOADER), *argv], capture_output=True, timeout=30, check=False,
        env=base, input=b"",
    )  # fmt: skip


def test_load_image_runs_exactly_the_stage_command(env, tmp_path):
    _, runtime, _ = env
    done = _loader(tmp_path, runtime, B7)
    assert done.returncode == 0, done.stderr
    argv = json.loads((tmp_path / "loader-argv.json").read_text())
    assert argv == [
        "-I", "-B", str(LOADER.parent / "image_gate.py"), "stage",
        "--host", f"unix://{runtime}/docker.sock", "--expect-id", B7, "--min-free-gib", "3",
    ]  # fmt: skip


def test_load_image_needs_an_interpreter_and_a_runtime_dir(env, tmp_path):
    _, runtime, _ = env
    done = _loader(tmp_path, runtime, B7, prefix=tmp_path / "nowhere")
    assert done.returncode == 1 and b"no interpreter" in done.stderr
    (tmp_path / "p2").mkdir()
    no_runtime = {"PATH": "/usr/bin:/bin", "PREFIX": str(_prefix(tmp_path / "p2"))}
    done = _loader(tmp_path, runtime, B7, env=no_runtime)
    assert done.returncode != 0 and not (tmp_path / "p2" / "loader-argv.json").exists()


def test_load_image_passes_a_malformed_id_to_the_refusing_tool(env, capsys):
    # The tool refuses it as a usage error with a report, before any lock or Docker call.
    gate, *_ = env
    code, report = run(gate, "stage", "--host", "unix:///x", "--expect-id", LOCAL, capsys=capsys)
    assert (code, report["reason"]) == (gate.EXIT_USAGE, "usage")


# --- G5a verification --------------------------------------------------------------------


def fake_prefix(tmp: Path, verdict_report: dict, rc: int) -> Path:
    prefix = tmp / "install"
    verifier = prefix / "src" / "scripts" / "service-account" / "image_manifest.py"
    verifier.parent.mkdir(parents=True)
    verifier.write_text(
        "import json, sys\n"
        "argv = sys.argv[1:]\n"
        "open(sys.argv[0] + '.argv', 'w').write(json.dumps(argv))\n"
        f"print(json.dumps({verdict_report!r}))\n"
        f"sys.exit({rc})\n"
    )
    return prefix


def verify(gate, tmp, capsys, prefix: Path, image=B7):
    report = tmp / "reports" / "g5a.json"
    report.parent.mkdir(exist_ok=True)
    code, out = run(
        gate, "verify", "--host", "unix:///run/x.sock", "--expect-id", image,
        "--report", str(report), "--prefix", str(prefix), capsys=capsys,
    )  # fmt: skip
    return code, out, report


def test_verification_runs_the_load_profile_by_id_and_saves_the_report(env, capsys):
    gate, _, tmp = env
    good = json.loads(g5a_report(tmp).read_text())
    prefix = fake_prefix(tmp, good, 0)
    code, out, saved = verify(gate, tmp, capsys, prefix)
    assert code == gate.EXIT_PASS, out
    argv = json.loads(
        Path(str(prefix / "src/scripts/service-account/image_manifest.py") + ".argv").read_text()
    )
    assert argv[argv.index("--image") + 1] == B7 and argv[argv.index("--expect-id") + 1] == B7
    assert argv[argv.index("--profile") + 1] == "load"
    assert argv[argv.index("--installed") + 1] == str(prefix)
    gate.check_g5a(saved.read_bytes(), B7)


@pytest.mark.parametrize("rc", [1, 2])
def test_a_failed_verification_is_saved_and_refused(env, capsys, rc):
    gate, _, tmp = env
    bad = json.loads(g5a_report(tmp, verdict="MISMATCH").read_text())
    code, out, saved = verify(gate, tmp, capsys, fake_prefix(tmp, bad, rc))
    assert (code, out["reason"]) == (gate.EXIT_REFUSED, "g5a_report_not_passing")
    assert saved.exists()


def test_verification_never_overwrites_a_report(env, capsys):
    gate, _, tmp = env
    good = json.loads(g5a_report(tmp).read_text())
    prefix = fake_prefix(tmp, good, 0)
    assert verify(gate, tmp, capsys, prefix)[0] == gate.EXIT_PASS
    code, out, _ = verify(gate, tmp, capsys, prefix)
    assert (code, out["reason"]) == (gate.EXIT_REFUSED, "report_path")


# --- outcomes ------------------------------------------------------------------------------


def test_an_unexpected_failure_is_a_named_error_with_a_report(env, capsys, monkeypatch):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)

    def boom():
        raise ZeroDivisionError

    monkeypatch.setattr(gate, "read_record", boom)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["verdict"], report["reason"]) == (
        gate.EXIT_ERROR,
        "error",
        "ZeroDivisionError",
    )
    assert daemon.local() == M8


def test_untrusted_docker_text_is_escaped_in_the_report(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7], lie={B7: "\x1b[2Jsha" + chr(0x202E)})
    write_record(B7)
    _, report = activate(gate, daemon, B7, capsys)
    assert all(" " <= c <= "~" for c in report["detail"]), report


def _top_level_imports(text: str) -> set[str]:
    return {
        line.split()[1].split(".")[0]
        for line in text.splitlines()
        if line.startswith(("import ", "from "))
    }


STDLIB = {
    "argparse", "contextlib", "fcntl", "hashlib", "importlib", "json", "os", "re",
    "signal", "stat", "subprocess", "sys", "time", "pathlib",
}  # fmt: skip


def test_the_tool_is_standard_library_plus_the_approval_reader():
    text = SCRIPT.read_text()
    assert _top_level_imports(text) <= STDLIB
    assert "from brandsentinel.store import approval" in text


def test_the_shared_module_is_standard_library_only():
    # stage runs under the installed M8 interpreter at G1: nothing from brandsentinel.
    text = (SCRIPT.parent / "image_common.py").read_text()
    assert _top_level_imports(text) <= STDLIB
    assert "brandsentinel" not in "".join(line for line in text.splitlines() if "import" in line)


def test_the_filter_is_the_only_load_path():
    text = SCRIPT.read_text()
    assert 'run("load"' not in text and "run('load'" not in text  # never a bare load
    assert "stream_filter.py" in text


def test_main_never_changes_the_callers_signal_state(env, capsys):
    gate, *_ = env
    before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    handlers = [signal.getsignal(s) for s in gate.SIGNALS]
    run(gate, "init-lock", capsys=capsys)
    run(gate, "restore", "--id", "x", capsys=capsys)
    assert signal.pthread_sigmask(signal.SIG_BLOCK, []) == before
    assert [signal.getsignal(s) for s in gate.SIGNALS] == handlers


# --- review additions ------------------------------------------------------------------


def test_no_docker_call_or_filter_child_inherits_the_lock(env, capsys):
    gate, runtime, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    assert activate(gate, daemon, B7, capsys)[0] == gate.EXIT_PASS
    image = Image()
    staged = Daemon(tmp / "s", load_id=image.id) if (tmp / "s").mkdir() is None else None
    assert stage(staged, runtime, image.archive(), image.id)[0] == gate.EXIT_PASS
    for call in daemon.calls + staged.calls:  # recorded while each call was running
        assert call["lock_fds"] == [], call["argv"]


def test_a_failure_after_the_hold_tag_reports_where_local_is(env, capsys):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7], fail_at={"tag": 2})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["reason"]) == (gate.EXIT_FAILED, "docker_failed")
    assert report["local_after"] == M8 == daemon.local()
    assert daemon.state["tags"]["brandsentinel-sandbox:held-" + M8[7:]] == M8
    daemon.update(fail_at={})
    assert activate(gate, daemon, B7, capsys)[0] == gate.EXIT_PASS  # a re-run completes it
    assert daemon.local() == B7


def test_an_existing_hold_tag_on_the_same_image_is_kept(env, capsys):
    gate, _, tmp = env
    hold = "brandsentinel-sandbox:held-" + M8[7:]
    daemon = Daemon(tmp, images=[M8, B7], tags={LOCAL: M8, hold: M8})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert code == gate.EXIT_PASS and report["held"] == hold
    assert [c["argv"][2:] for c in daemon.calls if c["argv"][2] == "tag"] == [["tag", B7, LOCAL]]


def test_a_hold_tag_that_does_not_read_back_stops_before_local_moves(env, capsys):
    gate, _, tmp = env
    hold = "brandsentinel-sandbox:held-" + M8[7:]
    daemon = Daemon(tmp, images=[M8, B7, OTHER], lie={hold: OTHER})
    write_record(B7)
    code, report = activate(gate, daemon, B7, capsys)
    assert code == gate.EXIT_FAILED and report["reason"] in ("hold_tag_conflict", "hold_reread")
    assert daemon.local() == M8 and report["local_after"] == M8


def test_an_interrupted_activation_reports_where_local_is(env, capsys, monkeypatch):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    real = gate.Docker.tag
    calls = []

    def tag(self, source, target):
        calls.append(target)
        if target == LOCAL:
            raise gate.Interrupted("SIGTERM")
        return real(self, source, target)

    monkeypatch.setattr(gate.Docker, "tag", tag)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["verdict"]) == (gate.EXIT_INTERRUPTED, "interrupted")
    assert report["local_after"] == M8 == daemon.local()


def test_a_record_that_turns_unsafe_after_tagging_is_a_failure_not_a_refusal(
    env, capsys, monkeypatch
):
    gate, _, tmp = env
    daemon = Daemon(tmp, images=[M8, B7])
    write_record(B7)
    real = gate.read_record
    reads = []

    def read():
        reads.append(1)
        if len(reads) > 1:
            raise gate.Refused("record_unsafe", "the approval record")
        return real()

    monkeypatch.setattr(gate, "read_record", read)
    code, report = activate(gate, daemon, B7, capsys)
    assert (code, report["verdict"]) == (gate.EXIT_FAILED, "failed")
    assert report["local_after"] == B7  # reported: it moved


@pytest.mark.parametrize(
    ("anchor", "uid", "reason"),
    [("missing", None, "anchor_missing"), ("unsafe", None, "anchor_unsafe"),
     ("ok", None, "anchor_account_unknown"), ("ok", "raise", "anchor_account_unknown")],
)  # fmt: skip
def test_root_finds_the_account_only_through_a_safe_anchor(
    env, capsys, monkeypatch, anchor, uid, reason
):
    from brandsentinel.store import identity, policy

    gate = load_gate()
    monkeypatch.setattr(gate, "REQUIRED_EUID", ME)

    def load_anchor():
        if anchor == "unsafe":
            raise identity.StoreRefused("anchor_unsafe")
        return None if anchor == "missing" else object()

    def account_uid(_anchor):
        if uid == "raise":
            raise OSError
        return uid

    monkeypatch.setattr(identity, "load_anchor", load_anchor)
    monkeypatch.setattr(policy, "account_uid", account_uid)
    write_record(M8)
    bind_rollback(M8)
    code, report = run(gate, "restore", "--id", M8, capsys=capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, reason)


def test_root_resolves_the_anchor_accounts_uid(env, monkeypatch):
    from brandsentinel.store import identity, policy

    gate = load_gate()
    monkeypatch.setattr(identity, "load_anchor", lambda: "anchor")
    monkeypatch.setattr(policy, "account_uid", lambda a: 4242 if a == "anchor" else None)
    assert gate.anchor_account_uid() == 4242


def fake_filter(tmp: Path, body: str) -> Path:
    path = tmp / "fake_filter.py"
    path.write_text("import json, sys\n" + body)
    return path


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("print('not json')\nsys.exit(0)\n", "filter_failed"),
        ("print(json.dumps({'verdict': 'pass', 'loaded_id': 'sha256:' + 'cd' * 32}))\n",
         "filter_failed"),
        ("print(json.dumps({'verdict': 'load_failed'}))\nsys.exit(4)\n", "filter_failed"),
        ("i = sys.argv[sys.argv.index('--expect-id') + 1]\n"
         "print(json.dumps({'verdict': 'pass', 'loaded_id': i}))\n", "staged_image_missing"),
    ],
    ids=["garbage", "other-id", "load-failed", "absent-after-pass"],
)  # fmt: skip
def test_staging_trusts_only_a_passing_filter_report_and_the_daemon(
    env, capsys, monkeypatch, body, reason
):
    gate, _, tmp = env
    daemon = Daemon(tmp)
    monkeypatch.setattr(gate, "FILTER", fake_filter(tmp, body))
    monkeypatch.setattr(sys, "stdin", open(os.devnull))  # noqa: SIM115
    code, report = run(gate, "stage", "--docker", str(daemon.exe), "--host", daemon.host,
                       "--expect-id", B7, "--min-free-gib", "0", capsys=capsys)  # fmt: skip
    assert (code, report["reason"]) == (gate.EXIT_FAILED, reason), report
    assert daemon.local() == M8


@pytest.mark.parametrize(
    ("state", "reason"),
    [({"fail": {"info": 1}}, "docker_failed"), ({"sleep": {"info": 2}}, "docker_timeout")],
)
def test_staging_names_a_docker_failure_before_loading(env, capsys, monkeypatch, state, reason):
    gate, _, tmp = env
    daemon = Daemon(tmp, **state)
    monkeypatch.setattr(gate, "DOCKER_TIMEOUT", 0.5)
    monkeypatch.setattr(gate.Docker.__init__, "__defaults__", (0.5,))
    code, report = run(gate, "stage", "--docker", str(daemon.exe), "--host", daemon.host,
                       "--expect-id", B7, "--min-free-gib", "0", capsys=capsys)  # fmt: skip
    assert (code, report["reason"]) == (gate.EXIT_FAILED, reason)
    assert not any(c["argv"][2:3] == ["load"] for c in daemon.calls)


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "x"])
def test_free_space_must_be_a_finite_non_negative_number(env, capsys, value):
    gate, *_ = env
    code, report = run(gate, "stage", "--host", "unix:///x", "--expect-id", B7,
                       "--min-free-gib", value, capsys=capsys)  # fmt: skip
    assert (code, report["reason"]) == (gate.EXIT_USAGE, "usage")


def test_the_filter_refused_exit_code_is_the_filters():
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_file_location("sf", SCRIPT.parent / "stream_filter.py")
    )
    sys.dont_write_bytecode, saved = True, sys.dont_write_bytecode
    try:
        module.__spec__.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    assert load_gate().FILTER_EXIT_REFUSED == module.EXIT_REFUSED


def test_a_passing_report_shaped_by_the_real_verifier_is_accepted():
    # The binding text and the verdict come from image_manifest.py itself, not this file.
    spec = importlib.util.spec_from_file_location("im", SCRIPT.parent / "image_manifest.py")
    im = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode, saved = True, sys.dont_write_bytecode
    try:
        spec.loader.exec_module(im)
    finally:
        sys.dont_write_bytecode = saved
    a = im.parse(["--profile", "load", "--docker-host", "unix:///x", "--source", "/s",
                  "--installed", "/p", "--image", B7, "--expect-id", B7])  # fmt: skip
    result = {"schema": im.SCHEMA, "profile": "load", "image": B7, "image_id": B7,
              "id_matches": True, "binding": im.binding(a)}  # fmt: skip
    result, rc = im.finish(result, im.Report())
    assert rc == 0
    load_gate().check_g5a(json.dumps(result).encode(), B7)


# Restore is bound to the sealed M8 ID.


@pytest.mark.parametrize(
    ("binding", "reason"),
    [(None, "rollback_unbound"), (OTHER, "restore_not_bound"), ("0666", "rollback_binding_unsafe"),
     ("junk", "rollback_binding_malformed"), ("link", "rollback_binding_unsafe")],
)  # fmt: skip
def test_restore_writes_only_the_bound_id(env, capsys, tmp_path, binding, reason):
    gate, *_ = env
    write_record(B7)
    run(gate, "init-lock", capsys=capsys)
    if binding == "0666":
        bind_rollback(M8, mode=0o666)
    elif binding == "junk":
        bind_rollback(M8).write_text("image_id: " + M8 + "\n")
    elif binding == "link":
        target = tmp_path / "t.yaml"
        target.write_text(f"image_id: {M8}\ncomplete: true\n")
        (Path(approval.APPROVAL_PATH).parent / "image-rollback.yaml").symlink_to(target)
    elif binding is not None:
        bind_rollback(binding)
    code, report = run(gate, "restore", "--id", M8, capsys=capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, reason), report
    assert approval.load_approval().image_id == B7


@pytest.mark.parametrize("old", ["malformed", "writable", "symlink"])
def test_restore_replaces_an_unsafe_record_with_a_safe_one(env, capsys, tmp_path, old):
    gate, *_ = env
    record = Path(approval.APPROVAL_PATH)
    target = tmp_path / "target"
    target.write_text("untouched")
    if old == "malformed":
        record.write_text("image_id: x\n")
    elif old == "writable":
        write_record(B7)
        record.chmod(0o666)
    else:
        record.symlink_to(target)
    run(gate, "init-lock", capsys=capsys)
    bind_rollback(M8)
    code, report = run(gate, "restore", "--id", M8, capsys=capsys)
    assert code == gate.EXIT_PASS, report
    assert report["record_before"] in ("record_malformed", "record_unsafe")
    assert approval.load_approval().image_id == M8 and target.read_text() == "untouched"


def test_a_failure_after_the_rename_reports_the_new_record(env, capsys, monkeypatch):
    gate, _, tmp = env
    write_record(M8)
    run(gate, "init-lock", capsys=capsys)
    real, calls = os.fsync, []

    def fsync(fd):
        calls.append(fd)
        if len(calls) == 2:  # the directory, after the rename
            raise OSError(5, "I/O error")
        return real(fd)

    monkeypatch.setattr(gate.os, "fsync", fsync)
    code, report = approve(gate, tmp, capsys)
    assert (code, report["reason"]) == (gate.EXIT_ERROR, "OSError")
    assert report["record_after"] == B7 == approval.load_approval().image_id


def test_an_oversized_or_deeply_nested_report_is_refused(env, capsys, tmp_path, monkeypatch):
    gate, *_ = env
    run(gate, "init-lock", capsys=capsys)
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 100000 + "]" * 100000)
    assert approve(gate, tmp_path, capsys, report=deep)[1]["reason"] == "g5a_report_malformed"
    monkeypatch.setattr(gate, "MAX_REPORT", 10)
    big = g5a_report(tmp_path)
    assert approve(gate, tmp_path, capsys, report=big)[1]["reason"] == "g5a_report_unreadable"
    assert record() is None


def test_a_report_behind_a_symlinked_directory_is_read_only_as_a_regular_file(
    env, capsys, tmp_path
):
    gate, *_ = env
    run(gate, "init-lock", capsys=capsys)
    real = tmp_path / "real"
    real.mkdir()
    g5a = g5a_report(real)
    (tmp_path / "via").symlink_to(real)
    code, _ = approve(gate, tmp_path, capsys, report=tmp_path / "via" / g5a.name)
    assert code == gate.EXIT_PASS  # the file itself is checked, wherever it is


@pytest.mark.parametrize("hazard", ["owner", "lock-mode"])
def test_root_side_lock_checks(env, capsys, monkeypatch, hazard):
    gate, runtime, _ = env
    run(gate, "init-lock", capsys=capsys)
    write_record(B7)
    bind_rollback(M8)
    if hazard == "owner":
        monkeypatch.setattr(gate.common, "RUNTIME_ROOT_OWNER", ME + 1)
    else:
        lock_path(runtime).chmod(0o666)
    code, report = run(gate, "restore", "--id", M8, capsys=capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "lock_unsafe")
    assert approval.load_approval().image_id == B7


def test_the_account_and_root_lock_the_same_file_whatever_the_environment(
    env, capsys, monkeypatch, tmp_path
):
    gate, runtime, _ = env
    elsewhere = tmp_path / "private"
    elsewhere.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(elsewhere))
    assert run(gate, "init-lock", capsys=capsys)[0] == gate.EXIT_PASS
    assert lock_path(runtime).exists() and not (elsewhere / "brandsentinel").exists()


def recording_verifier(tmp: Path, report: dict, rc: int, sleep: float = 0) -> Path:
    prefix = tmp / "install"
    verifier = prefix / "src" / "scripts" / "service-account" / "image_manifest.py"
    verifier.parent.mkdir(parents=True)
    out = tmp / "verifier.json"
    verifier.write_text(
        "import json, os, signal, sys, time\n"
        f"OUT = {str(out)!r}\n"
        "def term(*_):\n"
        "    open(OUT + '.term', 'w').close()\n"
        "    sys.exit(143)\n"
        "signal.signal(signal.SIGTERM, term)\n"
        "json.dump({'env': dict(os.environ), 'isolated': sys.flags.isolated,"
        " 'no_bytecode': sys.flags.dont_write_bytecode}, open(OUT, 'w'))\n"
        f"time.sleep({sleep})\n"
        f"print(json.dumps({report!r}))\n"
        f"sys.exit({rc})\n"
    )
    return prefix


def test_the_verifier_runs_isolated_with_a_fixed_environment(env, capsys, monkeypatch):
    gate, _, tmp = env
    monkeypatch.setenv("DOCKER_HOST", "tcp://192.0.2.1:2375")
    good = json.loads(g5a_report(tmp).read_text())
    prefix = recording_verifier(tmp, good, 0)
    assert verify(gate, tmp, capsys, prefix)[0] == gate.EXIT_PASS
    seen = json.loads((tmp / "verifier.json").read_text())
    assert seen["isolated"] == 1 and seen["no_bytecode"] == 1
    assert not any(k.startswith("DOCKER_") for k in seen["env"])


def test_a_passing_report_with_a_failing_exit_is_refused(env, capsys):
    gate, _, tmp = env
    good = json.loads(g5a_report(tmp).read_text())
    code, out, _ = verify(gate, tmp, capsys, recording_verifier(tmp, good, 1))
    assert (code, out["reason"]) == (gate.EXIT_REFUSED, "g5a_report_not_passing")


def test_a_missing_verifier_is_refused(env, capsys):
    gate, _, tmp = env
    code, out, saved = verify(gate, tmp, capsys, tmp / "no-install")
    assert (code, out["reason"]) == (gate.EXIT_REFUSED, "g5a_report_malformed")
    assert saved.exists() and saved.read_bytes() == b""


def test_a_verifier_past_its_time_is_stopped_with_sigterm_first(env, capsys, monkeypatch):
    gate, _, tmp = env
    monkeypatch.setattr(gate, "VERIFY_TIMEOUT", 1.0)
    good = json.loads(g5a_report(tmp).read_text())
    code, out, _ = verify(gate, tmp, capsys, recording_verifier(tmp, good, 0, sleep=30))
    assert (code, out["reason"]) == (gate.EXIT_FAILED, "verify_timeout")
    assert (tmp / "verifier.json.term").exists()  # it could clean up its container


def test_stage_verify_approve_activate_end_to_end(env, capsys):
    gate, runtime, tmp = env
    image = Image()
    daemon = Daemon(tmp, load_id=image.id)
    assert stage(daemon, runtime, image.archive(), image.id)[0] == gate.EXIT_PASS
    assert daemon.local() == M8  # staged, unnamed, not eligible
    good = json.loads(g5a_report(tmp, image.id).read_text())
    code, _, report_path = verify(gate, tmp, capsys, recording_verifier(tmp, good, 0), image.id)
    assert code == gate.EXIT_PASS and record() is None and daemon.local() == M8
    code, _ = approve(gate, tmp, capsys, image=image.id, report=report_path)
    assert code == gate.EXIT_PASS and daemon.local() == M8  # approved, not yet active
    code, _ = activate(gate, daemon, image.id, capsys)
    assert code == gate.EXIT_PASS and daemon.local() == image.id
    assert approval.load_approval().image_id == image.id


# --- U13c integration corrections (2026-11-28) ---------------------------------------------


def test_verify_and_approve_report_the_g5a_report_hash(env, capsys):
    # Provenance stays procedural: the operator compares this hash with the sealed G5a
    # evidence before approving. It binds which report was approved, not who wrote it.
    import hashlib

    gate, _, tmp = env
    good = json.loads(g5a_report(tmp).read_text())
    code, out, saved = verify(gate, tmp, capsys, fake_prefix(tmp, good, 0))
    assert code == gate.EXIT_PASS, out
    digest = hashlib.sha256(saved.read_bytes()).hexdigest()
    assert out["report_sha256"] == digest
    run(gate, "init-lock", capsys=capsys)
    code, report = approve(gate, tmp, capsys, report=saved)
    assert code == gate.EXIT_PASS and report["g5a_report_sha256"] == digest


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620])
def test_a_lock_file_with_any_group_or_other_bit_is_refused(env, capsys, mode):
    # The documented contract is 0600; a group-readable lock is not it.
    gate, runtime, _ = env
    lock_path(runtime).parent.mkdir(mode=0o700)
    lock_path(runtime).write_text("")
    lock_path(runtime).chmod(mode)
    code, report = run(gate, "init-lock", capsys=capsys)
    assert (code, report["reason"]) == (gate.EXIT_REFUSED, "lock_unsafe")
