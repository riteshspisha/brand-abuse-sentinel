"""Lab-map keys must be canonical hostnames (B7 K19 finding 5, 2026-11-28).

netguard compares a host with the lab map verbatim; an IP-shaped key would make that
literal count as a lab host with the literal as its own address. Configuration only:
the shipped config/lab.yaml has none. Refused when the configuration is validated."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from brandsentinel.config import LabSettings, load_config

REPO = Path(__file__).parents[2]
ADDR = "172.31.250.10"


@pytest.mark.parametrize(
    "key",
    [
        "172.31.250.10", "127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1",
        "::1", "[::1]", "fe80::1%eth0", "LuminaFoundation.test", "luminafoundation.test.",
        "-bad.test", "bad-.test", "a..test", "", "lumina foundation.test", "lumina_x.test",
        "x" * 64 + ".test", "test", "luminafoundation.123",
    ],
)  # fmt: skip
def test_a_non_hostname_lab_key_is_refused(key):
    with pytest.raises(ValidationError):
        LabSettings(enabled=True, hosts={key: ADDR})


@pytest.mark.parametrize("key", ["luminafoundation.test", "a-b.c-d.test", "x1.test"])
def test_canonical_hostnames_are_accepted(key):
    assert LabSettings(enabled=True, hosts={key: ADDR}).hosts == {key: ADDR}


def test_the_shipped_lab_configuration_still_loads():
    config = load_config(REPO / "config" / "lab.yaml")
    assert config.net.lab.enabled and config.net.lab.hosts


def test_a_hostname_longer_than_253_characters_is_refused():
    key = ".".join(["a" * 60] * 5) + ".test"  # valid labels, too long overall
    assert len(key) > 253
    with pytest.raises(ValidationError):
        LabSettings(enabled=True, hosts={key: ADDR})
