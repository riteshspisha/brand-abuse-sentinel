"""Tag-free staging, verification, approval and activation of the sandbox image by ID
(B7 plan, U13b: G1, G5a, G5b, G5c, G5r; KTD12, invariant I-IMG).

    image_gate.py stage    --expect-id ID --host unix://...   < archive   (account, G1)
    image_gate.py verify   --expect-id ID --host unix://... --report PATH (account, G5a)
    image_gate.py approve  --id ID --g5a-report PATH                    (root, G5b)
    image_gate.py restore  --id ID                                      (root, G5r)
    image_gate.py activate --id ID --host unix://...                    (account, G5c)
    image_gate.py init-lock                                             (account)

Run with the installed interpreter under `-I -B`, from the installed tree (or the sealed
kit copy at G1). Every subcommand prints one JSON report line on stdout.

Authorization is the image ID, never a name. The only thing that makes an image eligible
for sandbox stages and the proxy is the root-owned approval record
(`brandsentinel.store.approval`) naming its ID, together with `:local` resolving to that
ID (U14 enforces both at run time). Hence:
- `stage` loads only through the G1 stream filter, which owns `docker load` and refuses
  any name-bearing archive, so a staged image is unnamed and ineligible. It checks after
  the load that the image is present by ID and gained no name, and that `:local` did not
  move.
- `verify` runs the load profile of `image_manifest.py` against the installed tree, by ID,
  and saves its report. It changes nothing eligible.
- `approve` (root) writes the record only for an ID with a passing load-profile report
  for that ID. The owner's approval is the act of running it under the owner's recorded
  decision; this tool cannot tell where an argument came from.
- `restore` (root) writes the record for the rollback to M8 (plan, G5r), with no report,
  and only for the ID of the rollback binding: `image-rollback.yaml` beside the record,
  in the record's exact format and checks, which root writes from the sealed M8
  promotion record before any rollback is needed. Without it, restore writes nothing.
  Neither command accepts a name.
- `activate` (account) tags `:local` by the ID the record names. It first keeps the image
  `:local` named before under a hold tag that embeds that image's own ID (so a hold tag
  never moves), then re-reads `:local` and the record. A rollback is `restore` followed by
  `activate`.

The image lock serializes these tools and U13c's Compose wrapper: an exclusive `flock` on
`/run/user/<account UID>/brandsentinel/image.lock`, the same path for both sides (never
taken from the environment). The account creates it (0600, no symlinks, its own); root
opens the existing file read-only, without following links, with the anchor account's
UID, and never creates anything in the account's directory. Waiting is bounded
(`--lock-timeout`), and a timeout is its own exit code. The record and `:local` are read
only after the lock is held.

The record is written as root documents for the anchor: a temporary file in the same
root-only directory, created exclusively without following links, written, flushed to
disk, renamed over the record and the directory flushed. A reader sees the old record or
the new one, never part of one (the sentinel line comes last); a crash leaves at most the
temporary file, which the next write removes.

Docker is called as `<docker> --host <host> ...` with a fixed environment (no `DOCKER_*`
variable, no inherited `PATH`). The account controls its own daemon: a manual `docker
load`, `tag` or `run` outside these tools bypasses them (an accident control, AGENTS.md
section 3). The tools never prune, remove or untag an image.

Exit codes: 0 pass; 2 usage; 3 refused (a precondition failed before anything eligible
changed); 4 Docker, the filter or a re-read failed (the report says what the record or
`:local` is now); 5 interrupted (likewise); 6 any other error (named by its exception
type); 7 the image lock was not obtained in time. A child the tool starts (the filter,
the verifier) dies with it.
"""

import argparse
import contextlib
import fcntl
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

EXIT_PASS, EXIT_USAGE, EXIT_REFUSED, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_ERROR = 0, 2, 3, 4, 5, 6
EXIT_LOCK_TIMEOUT = 7

IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
LOCAL_TAG = "brandsentinel-sandbox:local"
HOLD_PREFIX = "brandsentinel-sandbox:held-"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
DOCKER = "/usr/bin/docker"
PREFIX = Path("/opt/brandsentinel")
HERE = Path(__file__).resolve().parent
FILTER = HERE / "stream_filter.py"
FILTER_EXIT_REFUSED = 3  # stream_filter.EXIT_REFUSED (pinned by a test)
VERIFY_GRACE = 90.0  # seconds a stopped verifier gets to remove its container (60 s + margin)

ROLLBACK_NAME = "image-rollback.yaml"  # beside the approval record (read_rollback_binding)
LOCK_DIR = "brandsentinel"
LOCK_NAME = "image.lock"
RUNTIME_ROOT = Path("/run/user")  # root finds the account's lock under <this>/<uid>
RUNTIME_CHAIN_ROOT = Path("/")  # trusted start of the walk to RUNTIME_ROOT; tests replace it
RUNTIME_ROOT_OWNER = 0  # owner of every directory below the chain root; tests replace this
REQUIRED_EUID = 0  # approve and restore run as root; tests replace this
DEFAULT_LOCK_TIMEOUT = 120.0
MAX_LOCK_TIMEOUT = 3600.0
DOCKER_TIMEOUT = 120.0
VERIFY_TIMEOUT = 1800.0
MAX_REPORT = 8 * 1024 * 1024
MAX_OUTPUT = 64 * 1024
REPORT_TEXT = 512
SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


class Refused(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason


class Failed(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason


class LockTimeout(Exception):
    pass


class Interrupted(Exception):
    pass


def safe(value: object, limit: int = REPORT_TEXT) -> str:
    """Untrusted bytes or text as printable ASCII, bounded."""
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    elif not isinstance(value, str):
        value = repr(value)
    text = "".join(c if " " <= c <= "~" and c != "\\" else f"\\x{ord(c):02x}" for c in value)
    return text if len(text) <= limit else text[:limit] + "..."


def image_id(value: str) -> str:
    """An ID argument: `sha256:` and 64 lowercase hex digits, nothing else (no name)."""
    if not isinstance(value, str) or not IMAGE_ID.fullmatch(value):
        raise argparse.ArgumentTypeError("must be sha256:<64 lowercase hex digits>, not a name")
    return value


def hold_tag(held: str) -> str:
    return HOLD_PREFIX + held[7:]


# --- Docker ------------------------------------------------------------------------------


class Docker:
    """`<exe> --host <host> ...` with a fixed environment and bounded output."""

    def __init__(self, exe: str, host: str, timeout: float = DOCKER_TIMEOUT) -> None:
        if not os.path.isabs(exe):
            raise Refused("usage", "--docker must be an absolute path")
        if not host.startswith("unix:///"):
            raise Refused("usage", "--host must be unix:///<absolute socket path>")
        self.exe, self.host, self.timeout = exe, host, timeout

    def run(self, *args: str) -> tuple[int, str, str]:
        try:
            done = subprocess.run(  # noqa: S603 - fixed argv, absolute executable
                [self.exe, "--host", self.host, *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=dict(CHILD_ENV),
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise Failed("docker_timeout", f"docker {args[0]} did not finish") from None
        except OSError as exc:
            raise Failed("docker_unavailable", type(exc).__name__) from None
        out = done.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
        err = done.stderr[:MAX_OUTPUT].decode("utf-8", "replace")
        return done.returncode, out, err

    def resolve(self, ref: str) -> str | None:
        """The ID `ref` names now, or None if it names nothing."""
        rc, out, err = self.run("image", "inspect", "--format", "{{.Id}}", ref)
        if rc != 0:
            if "No such image" in err:
                return None
            raise Failed("docker_failed", f"image inspect {safe(ref)}: {safe(err.strip())}")
        value = out.strip()
        if not IMAGE_ID.fullmatch(value):
            raise Failed("docker_output", f"image inspect {safe(ref)}: {safe(value)}")
        return value

    def tags(self, image: str) -> list[str]:
        rc, out, err = self.run("image", "inspect", "--format", "{{json .RepoTags}}", image)
        if rc != 0:
            raise Failed("docker_failed", f"image inspect {safe(image)}: {safe(err.strip())}")
        try:
            value = json.loads(out)
        except ValueError:
            raise Failed("docker_output", "RepoTags is not JSON") from None
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(t, str) for t in value):
            raise Failed("docker_output", "RepoTags is not a list of strings")
        return sorted(value)

    def tag(self, source_id: str, target: str) -> None:
        rc, _, err = self.run("tag", source_id, target)
        if rc != 0:
            raise Failed("docker_failed", f"tag {safe(target)}: {safe(err.strip())}")

    def root_dir(self) -> str:
        rc, out, err = self.run("info", "--format", "{{.DockerRootDir}}")
        if rc != 0 or not out.strip().startswith("/"):
            raise Failed("docker_failed", f"info: {safe(err.strip() or out.strip())}")
        return out.strip()


# --- the image lock ------------------------------------------------------------------------

_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_dir(name: str, dir_fd: int | None, owner: int, *, private: bool) -> int:
    try:
        fd = os.open(name, _DIR, dir_fd=dir_fd)
    except FileNotFoundError:
        raise Refused("lock_missing", "the image lock's directory does not exist") from None
    except OSError as exc:
        raise Refused("lock_unsafe", f"lock directory: {type(exc).__name__}") from None
    st = os.fstat(fd)
    bad = st.st_mode & (stat.S_IWGRP | stat.S_IWOTH | (0o077 if private else 0))
    if st.st_uid != owner or bad:
        os.close(fd)
        raise Refused("lock_unsafe", "a lock directory has the wrong owner or mode")
    return fd


def _check_lock_file(fd: int, owner: int) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1:
        raise Refused("lock_unsafe", "the image lock is not a single regular file of its account")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise Refused("lock_unsafe", "the image lock is writable by others")
    return st


def _flock(fd: int, dir_fd: int, st: os.stat_result, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise LockTimeout from None
            time.sleep(0.05)
    # The name must still be this file: a lock on a replaced inode serializes nothing.
    try:
        now = os.stat(LOCK_NAME, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        raise Refused("lock_unsafe", "the image lock was removed while waiting") from None
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        raise Refused("lock_unsafe", "the image lock was replaced while waiting")


def _open_lock(account_uid: int, timeout: float, *, create: bool) -> int:
    """The held lock on RUNTIME_ROOT/<uid>/brandsentinel/image.lock, for both sides.

    The path is the same for the account and for root, so they always lock the same file:
    it is never taken from XDG_RUNTIME_DIR. From the trusted chain root, every directory
    is opened without following links and checked on its descriptor: RUNTIME_ROOT's own
    directories belong to RUNTIME_ROOT_OWNER and are not writable by others; the
    account's directories are its own and private. The account (`create`) makes the
    directory and file if missing and opens the file read-write; root opens it
    read-only and creates nothing."""
    parts = RUNTIME_ROOT.relative_to(RUNTIME_CHAIN_ROOT).parts
    fd = os.open(RUNTIME_CHAIN_ROOT, _DIR)
    try:
        for name in parts:
            nxt = _open_dir(name, fd, RUNTIME_ROOT_OWNER, private=False)
            os.close(fd)
            fd = nxt
        nxt = _open_dir(str(account_uid), fd, account_uid, private=True)
        os.close(fd)
        fd = nxt
        if create:
            with contextlib.suppress(FileExistsError):
                os.mkdir(LOCK_DIR, 0o700, dir_fd=fd)
        nxt = _open_dir(LOCK_DIR, fd, account_uid, private=True)
        os.close(fd)
        fd = nxt
        flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
        flags |= (os.O_RDWR | os.O_CREAT) if create else os.O_RDONLY
        try:
            lock = os.open(LOCK_NAME, flags, 0o600, dir_fd=fd)
        except FileNotFoundError:
            raise Refused("lock_missing", "the image lock does not exist (run init-lock)") from None
        except OSError as exc:
            raise Refused("lock_unsafe", f"image lock: {type(exc).__name__}") from None
        try:
            st = _check_lock_file(lock, account_uid)
            _flock(lock, fd, st, timeout)
        except BaseException:
            os.close(lock)
            raise
        return lock
    finally:
        os.close(fd)


def account_lock(timeout: float) -> int:
    """The account's own lock, created if missing."""
    return _open_lock(os.geteuid(), timeout, create=True)


def root_lock(account_uid: int, timeout: float) -> int:
    """Root's hold on the account's existing lock: read-only, never created."""
    return _open_lock(account_uid, timeout, create=False)


# --- the approval record -------------------------------------------------------------------


def _approval():
    from brandsentinel.store import approval

    return approval


def read_record() -> str | None:
    """The approved ID, or None. An unsafe or malformed record is a refusal."""
    approval = _approval()
    try:
        record = approval.load_approval()
    except approval.ApprovalRefused as exc:
        raise Refused("record_" + exc.check.split("_", 1)[1], "the approval record") from None
    return None if record is None else record.image_id


def _record_directory() -> tuple[int, str]:
    """(descriptor of the record's directory, the record's name), opened exactly as the
    reader opens it: from the chain root, each directory without following links and
    checked on its descriptor (root-owned, not writable by others)."""
    approval = _approval()
    parts = approval._components()
    if parts is None:
        raise Refused("record_unsafe", "the record path")
    root, directories, name = parts
    fd = approval._open_directory(root, None)
    if fd is None:
        raise Refused("record_unsafe", "the record's directory chain")
    try:
        for directory in directories:
            try:
                nxt = approval._open_directory(directory, fd)
            except FileNotFoundError:
                raise Refused("record_dir_missing", "create it as for the anchor") from None
            if nxt is None:
                raise Refused("record_unsafe", "the record's directory chain")
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd, name


def write_record(fd: int, name: str, new_id: str) -> None:
    """Replace the record with one naming `new_id`, atomically and durably."""
    _replace(fd, name, f"image_id: {new_id}\ncomplete: true\n".encode("ascii"))


def read_rollback_binding() -> str:
    """The one ID `restore` may write: the sealed M8 ID, which root records beside the
    approval record (ROLLBACK_NAME, the approval record's exact format and checks) from
    the sealed M8 promotion record before any rollback is needed. Missing is a refusal."""
    approval = _approval()
    try:
        fd, _ = _record_directory()
    except Refused as exc:
        raise Refused("rollback_unbound", exc.reason) from None
    try:
        data = approval._read_record(ROLLBACK_NAME, fd)
    except approval.ApprovalRefused:
        raise Refused("rollback_binding_unsafe", "the rollback binding") from None
    finally:
        os.close(fd)
    if data is None:
        raise Refused("rollback_unbound", "no rollback binding: restore writes nothing")
    match = approval._RECORD.fullmatch(data)
    if match is None:
        raise Refused("rollback_binding_malformed", "the rollback binding")
    return match.group(1).decode("ascii")


def check_temp(dir_fd: int, name: str) -> None:
    """Before writing: the temporary name is free, or holds a file an interrupted write
    left (root's own, regular, in a root-only directory). Anything else is refused."""
    approval = _approval()
    try:
        old = os.stat("." + name + ".new", dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(old.st_mode) or old.st_uid != approval.TRUSTED_UID:
        raise Refused("record_unsafe", "an unexpected file holds the temporary name")


def _replace(dir_fd: int, name: str, data: bytes) -> None:
    temp = "." + name + ".new"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(temp, dir_fd=dir_fd)  # checked by check_temp under the same lock
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temp, flags, 0o644, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o644)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    # The chain descriptors are O_PATH, which fsync refuses: flush through a real one.
    sync = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        os.fsync(sync)
    finally:
        os.close(sync)


def anchor_account_uid() -> int:
    """The anchor account's UID, for root to find the account's lock."""
    from brandsentinel.store import identity, policy

    try:
        anchor = identity.load_anchor()
    except (identity.StoreRefused, OSError):
        raise Refused("anchor_unsafe", "the production anchor") from None
    if anchor is None:
        raise Refused("anchor_missing", "approval needs the production anchor")
    try:
        uid = policy.account_uid(anchor)
    except (OSError, ValueError):
        uid = None
    if uid is None:
        raise Refused("anchor_account_unknown", "the anchor's account")
    return uid


# --- G5a reports ---------------------------------------------------------------------------


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def check_g5a(data: bytes, expected: str) -> None:
    """A load-profile report that passed, for exactly `expected`, bound to it."""
    try:
        report = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        raise Refused("g5a_report_malformed", "not one JSON object") from None
    if not isinstance(report, dict):
        raise Refused("g5a_report_malformed", "not one JSON object")
    binding = report.get("binding")
    totals = report.get("totals")
    checks = {
        "profile": report.get("profile") == "load",
        "verdict": report.get("verdict") == "ok",
        "image_id": report.get("image_id") == expected,
        "id_matches": report.get("id_matches") is True,
        "bound": isinstance(binding, dict) and binding.get("image_id") == "bound to --expect-id",
        "violations": isinstance(totals, dict) and totals.get("violations") == 0,
        "complete": "incomplete" not in report,
    }
    failed = sorted(k for k, ok in checks.items() if not ok)
    if failed:
        raise Refused("g5a_report_not_passing", f"failed: {', '.join(failed)}")


def read_report(path: str) -> bytes:
    """The report's bytes. Root reads a file the account wrote, at a path the operator
    chose: it is located with O_PATH (no open of a device or FIFO happens), checked to be
    a regular file within the cap, and only then opened for reading through that same
    descriptor, so the checked file is the read file."""
    try:
        located = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise Refused("g5a_report_unreadable", type(exc).__name__) from None
    try:
        st = os.fstat(located)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_REPORT:
            raise Refused("g5a_report_unreadable", "not a regular file within the size cap")
        try:
            fd = os.open(f"/proc/self/fd/{located}", os.O_RDONLY | os.O_CLOEXEC)
        except OSError as exc:
            raise Refused("g5a_report_unreadable", type(exc).__name__) from None
    finally:
        os.close(located)
    try:
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > MAX_REPORT:
                raise Refused("g5a_report_unreadable", "over the size cap")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


# --- the subcommands -----------------------------------------------------------------------


def _die_with_parent():
    """A preexec function: the child gets SIGKILL if this process dies, so a filter (and,
    through its own parent-death signal, its load) or a verifier never outlives the tool
    or its image lock. Linux prctl(PR_SET_PDEATHSIG), as stream_filter.py does."""
    import ctypes  # standard library; only needed when a child is started

    libc = ctypes.CDLL(None, use_errno=True)
    parent = os.getpid()

    def in_child() -> None:
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(127)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)

    return in_child


def _need_root() -> None:
    if os.geteuid() != REQUIRED_EUID:
        raise Refused("not_root", "this step is root's")


def _need_account() -> None:
    if os.geteuid() == 0:
        raise Refused("root_refused", "this step is the account's, never root's")


def cmd_init_lock(a, report: dict) -> None:
    _need_account()
    os.close(account_lock(a.lock_timeout))


def cmd_stage(a, report: dict) -> None:
    _need_account()
    docker = Docker(a.docker, a.host)
    report["expected_id"] = a.expect_id
    fd = account_lock(a.lock_timeout)
    try:
        root = docker.root_dir()
        free = os.statvfs(root)
        free_gib = free.f_bavail * free.f_frsize / 1024**3
        report["free_gib_before"] = round(free_gib, 1)
        if free_gib < a.min_free_gib:
            raise Refused("disk_space", f"{free_gib:.1f} GiB free, need {a.min_free_gib}")
        local_before = docker.resolve(LOCAL_TAG)
        present = docker.resolve(a.expect_id) == a.expect_id
        tags_before = docker.tags(a.expect_id) if present else []
        report.update(local_before=local_before, already_present=present)
        cmd = [sys.executable, "-I", "-B", str(FILTER), "--expect-id", a.expect_id]
        cmd += ["--docker", a.docker, "--host", a.host, "--timeout", str(a.filter_timeout)]
        try:
            done = subprocess.run(  # noqa: S603 - fixed argv
                cmd,
                stdin=sys.stdin.fileno(),
                capture_output=True,
                env=dict(CHILD_ENV),
                check=False,
                preexec_fn=_die_with_parent(),
            )
        except OSError as exc:
            raise Failed("filter_unavailable", type(exc).__name__) from None
        lines = done.stdout.decode("utf-8", "replace").splitlines()
        try:
            filtered = json.loads(lines[-1]) if lines else None
        except ValueError:
            filtered = None
        report["filter_exit"] = done.returncode
        report["filter"] = filtered if isinstance(filtered, dict) else safe(done.stdout)
        if done.returncode == FILTER_EXIT_REFUSED:
            raise Refused("filter_refused", "the archive was refused; nothing was named")
        if (
            done.returncode != 0
            or not isinstance(filtered, dict)
            or filtered.get("verdict") != "pass"
            or filtered.get("loaded_id") != a.expect_id
        ):
            raise Failed("filter_failed", "the filtered load did not pass")
        # Detection after the fact: present by ID, no new name, :local unmoved.
        if docker.resolve(a.expect_id) != a.expect_id:
            raise Failed("staged_image_missing", "the image is not present by its ID")
        tags = docker.tags(a.expect_id)
        report["tags_after"] = [safe(t) for t in tags]
        if tags != tags_before:
            raise Failed("staged_image_named", "the staged image gained a name: STOP")
        local_after = docker.resolve(LOCAL_TAG)
        if local_after != local_before:
            raise Failed("local_moved", "brandsentinel-sandbox:local moved during staging: STOP")
        report["staged_id"] = a.expect_id
    finally:
        os.close(fd)


def cmd_verify(a, report: dict) -> None:
    _need_account()
    report["expected_id"] = a.expect_id
    verifier = a.prefix / "src" / "scripts" / "service-account" / "image_manifest.py"
    cmd = [sys.executable, "-I", "-B", str(verifier), "--profile", "load"]
    cmd += ["--docker-host", a.host, "--source", str(a.prefix / "src")]
    cmd += ["--installed", str(a.prefix), "--image", a.expect_id, "--expect-id", a.expect_id]
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        out = os.open(a.report, flags, 0o644)
    except OSError as exc:
        raise Refused("report_path", f"--report must be a new file: {type(exc).__name__}") from None
    try:
        try:
            child = subprocess.Popen(  # noqa: S603 - fixed argv
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=dict(CHILD_ENV),
                preexec_fn=_die_with_parent(),
            )
        except OSError as exc:
            raise Failed("verifier_unavailable", type(exc).__name__) from None
        try:
            stdout, _ = child.communicate(timeout=VERIFY_TIMEOUT)
        except BaseException as exc:
            # Stop it the way it cleans up (SIGTERM removes its measurement container),
            # and only then kill it.
            child.terminate()
            try:
                child.wait(timeout=VERIFY_GRACE)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            if isinstance(exc, subprocess.TimeoutExpired):
                raise Failed("verify_timeout", "the verifier did not finish") from None
            raise
        data = stdout[:MAX_REPORT]
        view = memoryview(data)
        while view:
            view = view[os.write(out, view) :]
        os.fsync(out)
    finally:
        os.close(out)
    report["verifier_exit"] = child.returncode
    check_g5a(data, a.expect_id)
    if child.returncode != 0:
        raise Refused("g5a_report_not_passing", f"verifier exit {child.returncode}")
    report["verified_id"] = a.expect_id


def _write_under_lock(a, report: dict, new_id: str) -> None:
    uid = anchor_account_uid()
    fd = root_lock(uid, a.lock_timeout)
    try:
        if a.command == "restore":
            bound = read_rollback_binding()  # under the lock, like the record
            if bound != new_id:
                raise Refused("restore_not_bound", "restore writes only the bound M8 ID")
        report["record_before"] = read_record_or_state()
        directory, name = _record_directory()
        try:
            check_temp(directory, name)  # a precondition: a refusal here changed nothing
        except BaseException:
            os.close(directory)
            raise
        try:
            try:
                write_record(directory, name, new_id)
            finally:
                os.close(directory)
            after = read_record()
        except BaseException as exc:
            # The record may have changed: say what it is now, never "nothing changed".
            report["record_after"] = read_record_or_state()
            if isinstance(exc, Refused):
                raise Failed("record_reread", exc.reason) from None
            raise
        report["record_after"] = after
        if after != new_id:
            raise Failed("record_reread", "the record does not read back as written")
    finally:
        os.close(fd)


def read_record_or_state() -> str | None:
    """For the report only: the ID, None, or the refusal's reason."""
    try:
        return read_record()
    except Refused as exc:
        return exc.reason
    except Exception as exc:
        return type(exc).__name__


def cmd_approve(a, report: dict) -> None:
    _need_root()
    report["id"] = a.id
    check_g5a(read_report(a.g5a_report), a.id)
    _write_under_lock(a, report, a.id)


def cmd_restore(a, report: dict) -> None:
    _need_root()
    report["id"] = a.id
    _write_under_lock(a, report, a.id)


def cmd_activate(a, report: dict) -> None:
    _need_account()
    docker = Docker(a.docker, a.host)
    report["id"] = a.id
    fd = account_lock(a.lock_timeout)
    try:
        record = read_record()  # only now, under the lock
        if record is None:
            raise Refused("record_missing", "no approval record: nothing may be activated")
        if record != a.id:
            raise Refused("record_mismatch", "the record names another ID")
        if docker.resolve(a.id) != a.id:
            raise Refused("image_missing", "the approved image is not present by its ID")
        current = docker.resolve(LOCAL_TAG)
        report["local_before"] = current
        try:
            _retag(docker, a, report, current)
        except BaseException as exc:
            # A tag may have moved: say where :local is now, never "nothing changed".
            try:
                report["local_after"] = docker.resolve(LOCAL_TAG)
            except Exception:
                report["local_after"] = "unknown"
            if isinstance(exc, Refused):
                raise Failed(exc.reason, str(exc)) from None
            raise
    finally:
        os.close(fd)


def _retag(docker: "Docker", a, report: dict, current: str | None) -> None:
    """Hold the previous image by its ID, tag :local by the record's ID, re-read both."""
    if current is not None and current != a.id:
        hold = hold_tag(current)
        held = docker.resolve(hold)
        if held is None:
            docker.tag(current, hold)
        elif held != current:
            raise Failed("hold_tag_conflict", "a hold tag names another image: STOP")
        if docker.resolve(hold) != current:
            raise Failed("hold_reread", "the hold tag does not name the previous image")
        report["held"] = hold
    if current != a.id:
        docker.tag(a.id, LOCAL_TAG)
    if docker.resolve(LOCAL_TAG) != a.id:
        raise Failed("local_reread", "brandsentinel-sandbox:local does not name the ID")
    if read_record() != a.id:
        raise Failed("record_changed", "the record changed under the lock: STOP")
    report["local_after"] = a.id


# --- command line --------------------------------------------------------------------------


def _timeout(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("not a number") from None
    if not 0 < number <= MAX_LOCK_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be in (0, {MAX_LOCK_TIMEOUT:g}]")
    return number


def _gib(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("not a number") from None
    if not 0 <= number < float("inf"):  # also refuses nan
        raise argparse.ArgumentTypeError("must be a finite number >= 0")
    return number


def _filter_timeout(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("not an integer") from None
    if not 0 < number <= 7 * 24 * 3600:  # stream_filter.MAX_TIMEOUT
        raise argparse.ArgumentTypeError("must be in (0, 604800]")
    return number


class _Parser(argparse.ArgumentParser):
    """Usage errors are refusals with a report, like every other outcome."""

    def error(self, message: str) -> None:
        raise Refused("usage", message)


def parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="image_gate.py", add_help=True)
    sub = ap.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def common(p: argparse.ArgumentParser, *, docker: bool, host: bool | None = None) -> None:
        p.add_argument("--lock-timeout", type=_timeout, default=DEFAULT_LOCK_TIMEOUT)
        if docker or host:
            p.add_argument("--host", required=True)
        if docker:
            p.add_argument("--docker", default=DOCKER)

    p = sub.add_parser("stage")
    common(p, docker=True)
    p.add_argument("--expect-id", type=image_id, required=True)
    p.add_argument("--min-free-gib", type=_gib, default=8.0)
    p.add_argument("--filter-timeout", type=_filter_timeout, default=3600)
    p = sub.add_parser("verify")
    common(p, docker=False, host=True)
    p.add_argument("--expect-id", type=image_id, required=True)
    p.add_argument("--report", required=True)
    p.add_argument("--prefix", type=Path, default=PREFIX)
    p = sub.add_parser("approve")
    common(p, docker=False)
    p.add_argument("--id", type=image_id, required=True)
    p.add_argument("--g5a-report", required=True)
    p = sub.add_parser("restore")
    common(p, docker=False)
    p.add_argument("--id", type=image_id, required=True)
    p = sub.add_parser("activate")
    common(p, docker=True)
    p.add_argument("--id", type=image_id, required=True)
    p = sub.add_parser("init-lock")
    common(p, docker=False)
    return ap


COMMANDS = {
    "stage": cmd_stage,
    "verify": cmd_verify,
    "approve": cmd_approve,
    "restore": cmd_restore,
    "activate": cmd_activate,
    "init-lock": cmd_init_lock,
}


def main(argv: list[str]) -> int:
    report: dict = {"command": argv[0] if argv and argv[0] in COMMANDS else None}
    code = EXIT_PASS
    try:
        try:
            a = parser().parse_args(argv)
        except SystemExit as exc:  # --help
            return EXIT_USAGE if exc.code else EXIT_PASS
        if hasattr(a, "docker"):
            Docker(a.docker, a.host)  # validates the form before anything else
        elif hasattr(a, "host") and not a.host.startswith("unix:///"):
            raise Refused("usage", "--host must be unix:///<absolute socket path>")
        COMMANDS[a.command](a, report)
        report.update(verdict="pass", reason=None)
    except Refused as exc:
        code = EXIT_USAGE if exc.reason == "usage" else EXIT_REFUSED
        report.update(verdict="refused", reason=exc.reason, detail=safe(str(exc)))
    except Failed as exc:
        code = EXIT_FAILED
        report.update(verdict="failed", reason=exc.reason, detail=safe(str(exc)))
    except LockTimeout:
        code = EXIT_LOCK_TIMEOUT
        report.update(verdict="failed", reason="lock_timeout", detail="the image lock is held")
    except Interrupted as exc:
        code = EXIT_INTERRUPTED
        report.update(verdict="interrupted", reason="interrupted", detail=safe(str(exc)))
    except Exception as exc:  # any failure to act or look is never a pass
        code = EXIT_ERROR
        report.update(verdict="error", reason=type(exc).__name__)
    # The report is the outcome: when run as a program, signals are held off while it is
    # written (cli); a closed or full stdout never turns the exit code into another one.
    if _as_program:
        signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        print(json.dumps(report, sort_keys=True), flush=True)
    except (OSError, ValueError):
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return code


def _on_signal(signum: int, _frame: object) -> None:
    # Raise once, then hold off later signals (blocked, never re-registered as ignored:
    # CPython refuses that while one is pending). `finally` blocks and the kernel release
    # the lock and descriptors. A record write is atomic by rename; a tag is atomic in the
    # daemon; a killed filter withholds index.json, so a killed load names nothing.
    signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    raise Interrupted(signal.Signals(signum).name)


_as_program = False  # set by cli(): only a program changes its process's signal state


def cli(argv: list[str]) -> int:
    """The program: install the handlers, then run. main() alone never touches signals."""
    global _as_program
    _as_program = True
    for sig in SIGNALS:
        signal.signal(sig, _on_signal)
    return main(argv)


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
