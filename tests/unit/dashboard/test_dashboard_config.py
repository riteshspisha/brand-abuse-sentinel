"""PV5-1 trusted configuration (U6): loopback-only bind, and a file the dashboard account
cannot change. Development mode accepts the developer's own file; production mode needs
root's."""

from __future__ import annotations

import json
import os

import pytest

from brandsentinel.dashboard.config import ConfigError, DashboardConfig, load


def _write(dirpath, values: dict, *, mode: int = 0o644, name: str = "dashboard.json"):
    dirpath.mkdir(mode=0o700, exist_ok=True)
    path = dirpath / name
    path.write_text(json.dumps(values), encoding="utf-8")
    os.chmod(path, mode)
    return path


def _values(tmp_path, **over) -> dict:
    v = {
        "snapshot_root": str(tmp_path / "snapshots"),
        "publisher_uid": os.geteuid(),
        "port": 18765,
        "runtime_dir": str(tmp_path / "run"),
        "development": True,
    }
    v.update(over)
    return v


def test_a_development_config_owned_by_this_account_loads(tmp_path):
    config = load(str(_write(tmp_path / "cfg", _values(tmp_path))))
    assert config.host == "127.0.0.1" and config.origin == "http://127.0.0.1:18765"


ANY = "0.0.0.0"  # noqa: S104 - a refused case
REFUSED_HOSTS = [ANY, "::", "::1", "10.0.0.1", "192.0.2.1", "localhost", "127.0.0.1 ", ""]


@pytest.mark.parametrize("host", REFUSED_HOSTS)  # every one of them is refused
def test_every_non_loopback_or_non_literal_bind_is_refused(tmp_path, host):
    with pytest.raises(ConfigError):
        load(str(_write(tmp_path / "cfg", _values(tmp_path, host=host))))
    with pytest.raises(ValueError):
        DashboardConfig(**_values(tmp_path, host=host))


@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
def test_a_group_or_world_writable_config_is_refused(tmp_path, mode):
    with pytest.raises(ConfigError, match="writable"):
        load(str(_write(tmp_path / "cfg", _values(tmp_path), mode=mode)))


def test_a_config_in_a_directory_others_can_write_is_refused(tmp_path):
    path = _write(tmp_path / "cfg", _values(tmp_path))
    os.chmod(path.parent, 0o777)  # noqa: S103 - the refused case
    try:
        with pytest.raises(ConfigError, match="directory"):
            load(str(path))
    finally:
        os.chmod(path.parent, 0o700)


def test_a_production_config_must_belong_to_root(tmp_path):
    path = _write(tmp_path / "cfg", _values(tmp_path, development=False, publisher_uid=0))
    with pytest.raises(ConfigError, match="root"):
        load(str(path))


def test_a_linked_relative_or_oversized_config_is_refused(tmp_path):
    real = _write(tmp_path / "cfg", _values(tmp_path))
    link = tmp_path / "cfg" / "link.json"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="cannot open"):
        load(str(link))
    with pytest.raises(ConfigError, match="absolute"):
        load(os.path.relpath(real))
    big = _write(tmp_path / "cfg", {"pad": "x" * 20_000}, name="big.json")
    with pytest.raises(ConfigError, match="small regular file"):
        load(str(big))


@pytest.mark.parametrize(
    "over",
    [
        {"unknown_key": 1},
        {"port": 80},
        {"port": "18765"},
        {"snapshot_root": "relative/root"},
        {"runtime_dir": "/tmp/../etc"},
        {"max_snapshot_bytes": 256 * 1024 * 1024},
        {"publisher_uid": -1},
    ],
)
def test_invalid_values_are_refused_not_coerced(tmp_path, over):
    with pytest.raises(ConfigError, match="invalid"):
        load(str(_write(tmp_path / "cfg", _values(tmp_path, **over))))
