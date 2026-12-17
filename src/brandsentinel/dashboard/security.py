"""Local access control for the served dashboard (PV5-1).

**Threat model (development, same host).** The listener is loopback-only, but localhost is
not an authentication boundary: any local process can connect, and a web page in the
analyst's browser can make requests to loopback addresses. So:

- **One canonical origin**: `http://<host>:<port>` from the trusted configuration. Any
  other Host header (another name, `localhost`, a rebinding domain) gets 421 and no data.
- **Sign-in** is a narrowly scoped `POST /login` that carries a one-time token pasted from
  a 0600 file in the dashboard account's runtime directory. The token never appears in a
  URL, a log line or browser history. It is compared in constant time and consumed
  atomically under a lock: concurrent attempts with the same token produce exactly one
  session, and a new token is written for the next sign-in. After 5 failures, sign-in is
  refused for 30 s and the token is replaced.
- **Session**: a random 256-bit identifier in an `HttpOnly; SameSite=Strict; Path=/` cookie,
  held in memory with an absolute expiry; a restart ends every session. At most 16 live.
- **Cookies are not isolated by port.** Another service that the browser visits on the
  same host name receives this cookie. The bounded development model: an isolated browser
  profile used only for the dashboard, and pages that link nowhere else. A dedicated
  loopback address not used by other services (for example `127.77.0.1`, if the host does
  not use that range) narrows the exposure further. This is residual R3 (before real data).
- **Cross-origin**: `Sec-Fetch-Site` must be `same-origin` or `none` when present
  (another local port is `same-site`, so it is refused). An `Origin` header, when present,
  must equal the canonical origin; it is required on the sign-in POST.
- **Methods**: GET and HEAD for every data route; POST only for `/login`, which changes
  only authentication state. No analyst data is ever written.
"""

from __future__ import annotations

import hmac
import os
import secrets
import stat
import threading
import time
from pathlib import Path

TOKEN_FILE = "login-token"  # noqa: S105 - a file name, not a secret
MAX_FAILURES = 5
LOCKOUT_SECONDS = 30.0
MAX_SESSIONS = 16


class AuthError(Exception):
    pass


def _prepare_runtime_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise AuthError("the runtime directory must be this account's, mode 0700")


class LoginTokens:
    def __init__(self, runtime_dir: str, *, clock=time.monotonic):
        self.dir = Path(runtime_dir)
        _prepare_runtime_dir(self.dir)
        self._lock = threading.Lock()
        self._token = ""
        self._failures = 0
        self._locked_until = 0.0
        self._clock = clock
        self.issue()

    @property
    def path(self) -> Path:
        return self.dir / TOKEN_FILE

    def issue(self) -> None:
        """Write a fresh token atomically (0600), replacing the previous one."""
        token = secrets.token_urlsafe(32)
        tmp = self.dir / f".{TOKEN_FILE}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(token + "\n")
        os.replace(tmp, self.path)
        self._token = token

    def consume(self, presented: str) -> bool:
        """True exactly once per issued token. Constant-time comparison."""
        with self._lock:
            now = self._clock()
            if now < self._locked_until:
                return False
            ok = bool(self._token) and hmac.compare_digest(
                presented.encode("ascii", "replace"), self._token.encode("ascii")
            )
            if ok:
                self._failures = 0
                self.issue()  # single use: the presented token is now spent
                return True
            self._failures += 1
            if self._failures >= MAX_FAILURES:
                self._failures = 0
                self._locked_until = now + LOCKOUT_SECONDS
                self.issue()
            return False

    def remove(self) -> None:
        with self._lock:
            self._token = ""
            self.path.unlink(missing_ok=True)


class Sessions:
    def __init__(self, lifetime: float, *, clock=time.monotonic):
        self.lifetime = lifetime
        self._clock = clock
        self._lock = threading.Lock()
        self._live: dict[str, float] = {}

    def create(self) -> str:
        with self._lock:
            now = self._clock()
            self._live = {s: t for s, t in self._live.items() if t > now}
            while len(self._live) >= MAX_SESSIONS:  # drop the oldest
                self._live.pop(min(self._live, key=self._live.get))
            sid = secrets.token_urlsafe(32)
            self._live[sid] = now + self.lifetime
            return sid

    def valid(self, sid: str | None) -> bool:
        if not sid or len(sid) > 64:
            return False
        with self._lock:
            expiry = self._live.get(sid)
            if expiry is None:
                return False
            if expiry <= self._clock():
                self._live.pop(sid, None)
                return False
            return True
