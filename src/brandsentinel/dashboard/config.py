"""The dashboard's trusted configuration (PV5-1).

Production intent: root owns the file (0644, in a root-owned directory) and it names the
publisher account. The dashboard account can read it and cannot change it, so it cannot
change which publisher it trusts, which root it reads or which address it binds.

Development (`development: true`): one account plays every role, so the file may belong
to that account. The pages say so in their banner, and only development snapshots open.
"""

from __future__ import annotations

import ipaddress
import json
import os
import stat
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

MAX_CONFIG_BYTES = 16 * 1024


class ConfigError(Exception):
    pass


class DashboardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    snapshot_root: str
    publisher_uid: int = Field(ge=0)
    host: str = "127.0.0.1"
    port: int = Field(ge=1024, le=65535)
    runtime_dir: str  # where the one-time login token is written (0700, the dashboard's)
    development: bool = False
    max_snapshot_bytes: int = Field(default=128 * 1024 * 1024, gt=0, le=128 * 1024 * 1024)
    max_cases: int = Field(default=50_000, gt=0, le=50_000)
    refresh_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    session_seconds: float = Field(default=8 * 3600.0, ge=60.0, le=12 * 3600.0)

    @field_validator("host")
    @classmethod
    def _loopback_only(cls, v: str) -> str:
        try:
            address = ipaddress.ip_address(v)
        except ValueError as e:
            raise ValueError("host must be a literal IPv4 loopback address") from e
        if address.version != 4 or not address.is_loopback:
            raise ValueError("host must be an IPv4 loopback address (127.0.0.0/8)")
        return v

    @field_validator("snapshot_root", "runtime_dir")
    @classmethod
    def _absolute(cls, v: str) -> str:
        if not os.path.isabs(v) or any(p in (".", "..") for p in v.split("/")):
            raise ValueError("must be an absolute path without . or ..")
        return v

    @property
    def origin(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def host_header(self) -> str:
        return f"{self.host}:{self.port}"


def load(path: str) -> DashboardConfig:
    """Read and check the trusted configuration, or raise ConfigError."""
    if not os.path.isabs(path):
        raise ConfigError("the configuration path must be absolute")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise ConfigError(f"cannot open the configuration ({e.errno})") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CONFIG_BYTES:
            raise ConfigError("the configuration is not a small regular file")
        data = os.read(fd, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    try:
        config = DashboardConfig.model_validate(json.loads(data.decode("utf-8")))
    except (ValueError, ValidationError) as e:
        raise ConfigError("the configuration is invalid") from e
    _check_trust(Path(path), st, config)
    return config


def _check_trust(path: Path, st: os.stat_result, config: DashboardConfig) -> None:
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError("the configuration is writable by the group or others")
    parent = os.stat(path.parent)
    if parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not (
        parent.st_uid == 0 and parent.st_mode & stat.S_ISVTX
    ):
        raise ConfigError("the configuration's directory is writable by others")
    if config.development:
        if st.st_uid not in (0, os.geteuid()):
            raise ConfigError("the configuration belongs to another account")
        return
    if st.st_uid != 0 or parent.st_uid != 0:
        raise ConfigError("the configuration and its directory must belong to root")
    if os.access(path, os.W_OK):
        raise ConfigError("the dashboard account can write its configuration")
    if config.publisher_uid == os.geteuid():
        raise ConfigError("the dashboard must not run as the publisher account")
