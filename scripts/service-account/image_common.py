"""What the image gate and the Compose wrapper share (B7 U13b, U13c; KTD12, I-IMG).

Loaded by path from beside `image_gate.py` and `compose_gate.py` (never from
`sys.path`), standard library only, so `image_gate.py stage` still runs under the
installed M8 interpreter at G1. The sealed kit carries this file with the two tools.

- **The image lock** (`account_lock`, `root_lock`): one implementation, one path,
  `/run/user/<account UID>/brandsentinel/image.lock`, computed the same way by every
  side (never from the environment).
  - The account creates it: the directory 0700 and the file 0600, both its own. A lock
    file with any group or other permission bit, more than one link, another owner, or
    another type is refused (`lock_unsafe`).
  - Every directory from the chain root down is opened without following links and
    checked on its descriptor: `/run` and `/run/user` root's and not writable by others,
    the account's own directories its own and private.
  - Root opens the existing file read-only and never creates anything there.
  - Waiting is bounded; after locking, the name must still be the locked file.
  - The lock belongs to an open file description, not to a process: every process with a
    descriptor for it holds it, and it is free only when the last of them is closed. The
    wrapper gives that description to every child it starts while it holds the lock
    (`Docker.inherit`, compose_gate.py), so a child that outlives a killed wrapper keeps
    the lock until it ends (U13 P-1, PF-1). Any of them could also drop it for all with
    `flock(LOCK_UN)`; Docker and Compose never lock descriptors they did not open.
  - This is an accident control within the account (AGENTS.md section 3): it keeps
    the kit's own tools from interleaving. It does not resist the account deliberately
    replacing its own lock between steps; file permissions are the boundary between
    accounts.
- **Docker calls** (`Docker.run`): `<docker> --host <host> ...` with a fixed environment.
  Each call's child dies with the tool (SIGKILL by parent-death signal), so a call that
  has not reached the daemon yet cannot be sent after the tool is gone; with
  `inherit` set it also holds the lock until it has ended. It
  runs in its own process group, so a terminal's Ctrl-C reaches only the tool.
  When the tool runs as a program, TERM, INT and HUP are held off while a call runs, so
  the call finishes and the tool knows the state before it handles the signal. A call
  already sent to the daemon is never assumed cancelled by killing its CLI: the daemon
  may complete it (a timeout says so).
"""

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
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
DOCKER = "/usr/bin/docker"
DOCKER_TIMEOUT = 120.0
MAX_OUTPUT = 64 * 1024
REPORT_TEXT = 512
SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

LOCK_DIR = "brandsentinel"
LOCK_NAME = "image.lock"
RUNTIME_ROOT = Path("/run/user")  # the account's lock is under <this>/<uid>
RUNTIME_CHAIN_ROOT = Path("/")  # trusted start of the walk to RUNTIME_ROOT; tests replace it
RUNTIME_ROOT_OWNER = 0  # owner of every directory below the chain root; tests replace this
DEFAULT_LOCK_TIMEOUT = 120.0
MAX_LOCK_TIMEOUT = 3600.0

# Set by a tool's cli() only: a library caller's signal state is never changed.
program = {"active": False}


class Refused(Exception):
    """A precondition failed before anything changed."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason


class Failed(Exception):
    """Docker, a child or a re-read failed; something may have changed."""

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


def die_with_parent():
    """A preexec function: the child gets SIGKILL if this process dies, so a child the
    tool starts (a Docker CLI, the filter, the verifier, Compose) never outlives the tool
    or its image lock. Linux prctl(PR_SET_PDEATHSIG), as stream_filter.py does. The
    child's signals are unblocked whatever the tool held off."""
    import ctypes  # standard library; only needed when a child is started

    libc = ctypes.CDLL(None, use_errno=True)
    parent = os.getpid()

    def in_child() -> None:
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(127)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)

    return in_child


@contextlib.contextmanager
def signals_held():
    """As a program: hold off TERM, INT and HUP for the block, then restore the mask
    (a pending signal is handled when the block ends). In a library caller: nothing."""
    if not program["active"]:
        yield
        return
    old = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


class Docker:
    """`<exe> --host <host> ...` with a fixed environment and bounded output."""

    def __init__(
        self, exe: str, host: str, timeout: float = DOCKER_TIMEOUT, env: dict | None = None
    ) -> None:
        if not os.path.isabs(exe):
            raise Refused("usage", "--docker must be an absolute path")
        if not host.startswith("unix:///"):
            raise Refused("usage", "--host must be unix:///<absolute socket path>")
        self.exe, self.host, self.timeout = exe, host, timeout
        self.env = dict(CHILD_ENV if env is None else env)
        # Descriptors every child gets (the held lock, PF-1); none by default.
        self.inherit: tuple[int, ...] = ()

    def argv(self, *args: str) -> list[str]:
        return [self.exe, "--host", self.host, *args]

    def run(self, *args: str, timeout: float | None = None) -> tuple[int, str, str]:
        rc, out, err, _size = self.run_sized(*args, timeout=timeout)
        return rc, out, err

    def run_sized(self, *args: str, timeout: float | None = None) -> tuple[int, str, str, int]:
        """As run, plus how many bytes the CLI wrote on stdout (more than MAX_OUTPUT means
        the text returned is cut short)."""
        try:
            with signals_held():
                done = subprocess.run(  # noqa: S603 - fixed argv, absolute executable
                    self.argv(*args),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    env=dict(self.env),
                    timeout=self.timeout if timeout is None else min(timeout, self.timeout),
                    check=False,
                    process_group=0,  # a terminal's Ctrl-C reaches the tool, not the CLI
                    preexec_fn=die_with_parent(),
                    pass_fds=self.inherit,
                )
        except subprocess.TimeoutExpired:
            # The CLI was killed; a request it had sent may still complete in the daemon.
            raise Failed(
                "docker_timeout", f"docker {args[0]} did not finish; it may still complete"
            ) from None
        except OSError as exc:
            raise Failed("docker_unavailable", type(exc).__name__) from None
        out = done.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
        err = done.stderr[:MAX_OUTPUT].decode("utf-8", "replace")
        return done.returncode, out, err, len(done.stdout)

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
    if st.st_mode & 0o077:
        raise Refused("lock_unsafe", "the image lock has group or other permissions (need 0600)")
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
    """The held lock (see _open_lock_in_dir); its directory is closed."""
    lock, directory = _open_lock_in_dir(account_uid, timeout, create=create)
    os.close(directory)
    return lock


def _open_lock_in_dir(account_uid: int, timeout: float, *, create: bool) -> tuple[int, int]:
    """The held lock on RUNTIME_ROOT/<uid>/brandsentinel/image.lock, for every side, and
    a descriptor for its checked directory (the caller closes both).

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
        fd, directory = -1, fd
        return lock, directory
    finally:
        if fd >= 0:
            os.close(fd)


def account_lock(timeout: float) -> int:
    """The account's own lock, created if missing."""
    return _open_lock(os.geteuid(), timeout, create=True)


def lock_path(account_uid: int) -> Path:
    """Where the account's lock is (for reports; the lock itself is opened by the walk)."""
    return RUNTIME_ROOT / str(account_uid) / LOCK_DIR / LOCK_NAME


def account_lock_in_dir(timeout: float) -> tuple[int, int]:
    """The account's own lock, created if missing, and its checked private directory
    (where compose_gate keeps its recovery marker)."""
    return _open_lock_in_dir(os.geteuid(), timeout, create=True)


def root_lock(account_uid: int, timeout: float) -> int:
    """Root's hold on the account's existing lock: read-only, never created."""
    return _open_lock(account_uid, timeout, create=False)


# --- the program scaffold (both tools) ---------------------------------------------------


def emit(report: dict) -> None:
    """Print the one JSON report line. As a program, signals are held off from here on,
    and a closed or full stdout never turns the exit code into another one."""
    if program["active"]:
        signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        print(json.dumps(report, sort_keys=True), flush=True)
    except (OSError, ValueError):
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def on_signal(signum: int, _frame: object) -> None:
    # Raise once, then hold off later signals (blocked, never re-registered as ignored:
    # CPython refuses that while one is pending). `finally` blocks and the kernel release
    # the lock and descriptors.
    signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    raise Interrupted(signal.Signals(signum).name)


def run_program(main, argv: list[str]) -> int:
    """A tool's program entry: mark the process as a program, install the handlers, then
    run `main`. `main` alone never changes the caller's signal state."""
    program["active"] = True
    for sig in SIGNALS:
        signal.signal(sig, on_signal)
    return main(argv)
