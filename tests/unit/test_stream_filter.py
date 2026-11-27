"""The G1 stream filter (scripts/service-account/stream_filter.py; B7 U13a).

Every archive here is real tar bytes, built the way `docker save <ID>` wrote them on the
U15 daemon (DV1/DV8: ustar headers, `%06o\\0 ` checksums, `blobs/`, `blobs/sha256/`, the
blobs, then `index.json`, `manifest.json`, `oci-layout` and two zero blocks). The
`docker load` child is an inert stub script that records what it received; no test runs
a real `docker` or reaches a daemon. A tripwire `docker` on PATH proves the filter never
looks one up.

These tests show the filter's own behaviour only. They do not prove what a real daemon
does with any archive: that is U13's real-daemon filter acceptance test.
"""

import gzip
import hashlib
import importlib.util
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
SCRIPT = REPO / "scripts" / "service-account" / "stream_filter.py"

EXIT_PASS = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_LOAD_FAILED = 4
EXIT_INTERRUPTED = 5

HOST = "unix:///run/user/4242/docker.sock"

INDEX_MT = "application/vnd.oci.image.index.v1+json"
MANIFEST_MT = "application/vnd.oci.image.manifest.v1+json"
CONFIG_MT = "application/vnd.oci.image.config.v1+json"
LAYER_MT = "application/vnd.oci.image.layer.v1.tar+gzip"
# The legacy builder's `COPY dir:` layer in the representative build (Phase C, 2026-11-27).
DOCKER_LAYER_MT = "application/vnd.docker.image.rootfs.diff.tar.gzip"


# --- archive construction (Go archive/tar ustar, as DV1 recorded) ------------------


def _octal(value: int, width: int) -> bytes:
    return b"%0*o\0" % (width - 1, value)


def header(
    name: str | bytes,
    typeflag: bytes,
    size: int,
    *,
    mode: int | None = None,
    magic: bytes = b"ustar\x0000",
    linkname: bytes = b"",
    prefix: bytes = b"",
    uname: bytes = b"",
    size_field: bytes | None = None,
    checksum: bytes | None = None,
    tail: bytes = b"",
) -> bytes:
    raw_name = name.encode() if isinstance(name, str) else name
    if mode is None:
        mode = 0o755 if typeflag == b"5" else 0o444
    block = bytearray(512)
    block[0 : len(raw_name)] = raw_name
    block[100:108] = _octal(mode, 8)
    block[108:116] = _octal(0, 8)
    block[116:124] = _octal(0, 8)
    block[124:136] = size_field if size_field is not None else _octal(size, 12)
    block[136:148] = _octal(0, 12)
    block[148:156] = b" " * 8
    block[156:157] = typeflag
    block[157 : 157 + len(linkname)] = linkname
    block[257:265] = magic
    block[265 : 265 + len(uname)] = uname
    block[329:337] = _octal(0, 8)
    block[337:345] = _octal(0, 8)
    block[345 : 345 + len(prefix)] = prefix
    block[500 : 500 + len(tail)] = tail
    block[148:156] = checksum if checksum is not None else b"%06o\0 " % sum(block)
    return bytes(block)


def member(name: str | bytes, data: bytes = b"", typeflag: bytes = b"0", **kw) -> bytes:
    pad = (-len(data)) % 512
    return header(name, typeflag, len(data), **kw) + data + b"\0" * pad


def dumps(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def gz_layer(seed: bytes) -> bytes:
    return gzip.compress(b"layer:" + seed, mtime=0)


@dataclass
class Image:
    """A name-free image in the shape DV1 recorded, with hooks to damage it."""

    layers: list[bytes] = field(default_factory=lambda: [gz_layer(b"one"), gz_layer(b"two")])
    labels: dict = field(default_factory=lambda: {"brandsentinel.u15": "probe"})
    config_extra: dict = field(default_factory=dict)
    manifest_extra: dict = field(default_factory=dict)
    index_entry_extra: dict = field(default_factory=dict)
    index_extra: dict = field(default_factory=dict)
    repo_tags: object = None
    drop_repo_tags: bool = False
    raw_config: bytes | None = None  # used verbatim in place of config_obj()
    media_types: list | None = None  # per layer; LAYER_MT for each if None
    manifest_indent: int | None = None  # the representative manifest is indented
    raw_manifest: bytes | None = None  # used verbatim in place of manifest_obj()

    def config_obj(self) -> dict:
        obj = {
            "created": "2026-11-19T19:52:45.321870685Z",
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                # The filter does not decompress layers, so any distinct digest serves.
                "diff_ids": [digest(b"diff:" + layer) for layer in self.layers],
            },
            "history": [{"created": "2026-11-19T19:52:45Z", "comment": "Imported from -"}],
            "config": {"Labels": dict(self.labels)},
        }
        obj.update(self.config_extra)
        return obj

    def config(self) -> bytes:
        return self.raw_config if self.raw_config is not None else dumps(self.config_obj())

    def manifest_obj(self) -> dict:
        cfg = self.config()
        obj = {
            "schemaVersion": 2,
            "mediaType": MANIFEST_MT,
            "config": {"mediaType": CONFIG_MT, "digest": digest(cfg), "size": len(cfg)},
            "layers": [
                {"mediaType": mt, "digest": digest(lay), "size": len(lay)}
                for mt, lay in zip(
                    self.media_types or [LAYER_MT] * len(self.layers), self.layers, strict=True
                )
            ],
        }
        obj.update(self.manifest_extra)
        return obj

    def manifest(self) -> bytes:
        if self.raw_manifest is not None:
            return self.raw_manifest
        obj = self.manifest_obj()
        if self.manifest_indent is None:
            return dumps(obj)
        # The representative manifest's key order and layout (Go's json.MarshalIndent).
        first = {k: obj[k] for k in ("mediaType", "schemaVersion") if k in obj}
        return json.dumps(first | obj, indent=self.manifest_indent).encode()

    @property
    def id(self) -> str:
        return digest(self.manifest())

    def blobs(self) -> dict[str, bytes]:
        out = {digest(lay)[7:]: lay for lay in self.layers}
        out[digest(self.config())[7:]] = self.config()
        out[self.id[7:]] = self.manifest()
        return out

    def index_obj(self) -> dict:
        man = self.manifest()
        entry = {"mediaType": MANIFEST_MT, "digest": self.id, "size": len(man)}
        entry.update(self.index_entry_extra)
        obj = {"schemaVersion": 2, "mediaType": INDEX_MT, "manifests": [entry]}
        obj.update(self.index_extra)
        return obj

    def index(self) -> bytes:
        return dumps(self.index_obj())

    def docker_manifest(self) -> bytes:
        entry = {"Config": "blobs/sha256/" + digest(self.config())[7:]}
        if not self.drop_repo_tags:
            entry["RepoTags"] = self.repo_tags
        entry["Layers"] = ["blobs/sha256/" + digest(lay)[7:] for lay in self.layers]
        return dumps([entry])

    def members(self) -> list[bytes]:
        out = [member("blobs/", typeflag=b"5"), member("blobs/sha256/", typeflag=b"5")]
        out += [member("blobs/sha256/" + h, b) for h, b in sorted(self.blobs().items())]
        out.append(member("index.json", self.index(), mode=0o644))
        out.append(member("manifest.json", self.docker_manifest(), mode=0o644))
        out.append(member("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'))
        return out

    def archive(self) -> bytes:
        return b"".join(self.members()) + EOA


EOA = b"\0" * 1024


def body(image: Image) -> list[bytes]:
    return image.members()


# --- the inert docker stub ----------------------------------------------------------

STUB = textwrap.dedent(
    """\
    #!{python} -I
    import json, os, sys, time
    LOG = {log!r}
    CFG = {cfg!r}
    with open(os.path.join(LOG, "pid"), "w") as f:
        f.write(str(os.getpid()))
    with open(os.path.join(LOG, "argv.json"), "w") as f:
        json.dump({{"argv": sys.argv, "env": dict(os.environ)}}, f)
    if CFG.get("exit_early"):
        sys.exit(CFG["exit_early"])
    if CFG.get("no_read"):
        time.sleep(3600)
    with open(os.path.join(LOG, "received"), "wb") as out:
        while True:
            chunk = os.read(0, 65536)
            if not chunk:
                break
            out.write(chunk)
            out.flush()
    open(os.path.join(LOG, "eof"), "w").close()
    if CFG.get("hang"):
        time.sleep(3600)
    if CFG.get("spam"):
        sys.stdout.write("x" * CFG["spam"])
        sys.stderr.write("y" * CFG["spam"])
    sys.stdout.write(CFG.get("stdout", ""))
    sys.stdout.flush()
    sys.exit(CFG.get("rc", 0))
    """
)


@dataclass
class Run:
    rc: int
    report: dict
    stderr: str
    log: Path
    data: bytes = b""

    @property
    def received(self) -> bytes:
        path = self.log / "received"
        return path.read_bytes() if path.exists() else b""

    @property
    def saw_eof(self) -> bool:
        return (self.log / "eof").exists()

    @property
    def started(self) -> bool:
        return (self.log / "pid").exists()

    @property
    def child(self) -> dict:
        return json.loads((self.log / "argv.json").read_text())


@pytest.fixture
def tripwire(tmp_path):
    """A `docker` on PATH that records any call: the filter must never use one."""
    bindir = tmp_path / "pathbin"
    bindir.mkdir()
    hit = tmp_path / "tripwire-hit"
    exe = bindir / "docker"
    exe.write_text(f"#!/bin/sh\ntouch {hit}\nexit 99\n")
    exe.chmod(0o755)
    yield bindir
    assert not hit.exists(), "the filter ran a docker found on PATH"


@pytest.fixture
def filt(tmp_path, tripwire):
    counter = iter(range(1000))

    def make_stub(cfg: dict) -> tuple[Path, Path]:
        log = tmp_path / f"stub{next(counter)}"
        log.mkdir()
        stub = log / "docker"
        stub.write_text(STUB.format(python=sys.executable, log=str(log), cfg=cfg))
        stub.chmod(0o755)
        return stub, log

    def env() -> dict:
        return {
            "PATH": f"{tripwire}:/usr/bin:/bin",
            "DOCKER_HOST": "tcp://192.0.2.1:2375",
            "DOCKER_CONTEXT": "elsewhere",
            "HOME": str(tmp_path),
        }

    def argv(expect: str, stub: Path | None, extra: list[str]) -> list[str]:
        cmd = [sys.executable, "-I", "-B", str(SCRIPT), "--expect-id", expect]
        if stub is None:
            cmd.append("--dry-run")
        else:
            cmd += ["--docker", str(stub), "--host", HOST]
        return cmd + extra

    def run(
        data: bytes,
        expect: str,
        *,
        stub_cfg: dict | None = None,
        dry_run: bool = False,
        extra: list[str] = (),
        timeout: float = 60,
    ) -> Run:
        cfg = {"stdout": f"Loaded image ID: {expect}\n"} if stub_cfg is None else stub_cfg
        stub, log = make_stub(cfg)
        proc = subprocess.run(  # noqa: S603
            argv(expect, None if dry_run else stub, list(extra)),
            input=data,
            capture_output=True,
            env=env(),
            timeout=timeout,
            check=False,
        )
        lines = proc.stdout.decode().splitlines()
        assert len(lines) == 1, proc.stdout
        return Run(proc.returncode, json.loads(lines[0]), proc.stderr.decode(), log, data)

    run.make_stub = make_stub
    run.argv = argv
    run.env = env
    return run


def assert_printable(value) -> None:
    """Decoded report strings hold printable ASCII only (json.dumps hides raw ESC)."""
    if isinstance(value, dict):
        for key, item in value.items():
            assert_printable(key)
            assert_printable(item)
    elif isinstance(value, list):
        for item in value:
            assert_printable(item)
    elif isinstance(value, str):
        assert all(" " <= c <= "~" for c in value), repr(value)


def index_offset(data: bytes) -> int:
    """Offset of the first block-aligned header named index.json (or the length)."""
    for off in range(0, len(data) - 511, 512):
        if data[off : off + 11] == b"index.json\0":
            return off
    return len(data)


def refused(run: Run, reason: str) -> None:
    assert run.rc == EXIT_REFUSED, (run.rc, run.report, run.stderr)
    assert run.report["verdict"] == "refused"
    assert run.report["reason"] == reason, run.report
    # A refusal never ends the stream cleanly, never forwards index.json, and the
    # load child never reports anything.
    assert not run.saw_eof
    assert b"index.json" not in run.received
    # Deterministic, from the filter's own count: nothing from index.json on was sent.
    assert run.report["bytes_forwarded"] <= index_offset(run.data), run.report
    assert run.report["index_sent"] is False
    assert "Loaded image" not in json.dumps(run.report.get("load_stdout", ""))
    assert_printable(run.report)
    if "load_exit" in run.report:  # not a dry run: the load was killed, never ended
        assert run.report["load_exit"] == -signal.SIGKILL, run.report


# --- the accepted archive -----------------------------------------------------------


def test_name_free_archive_is_forwarded_hash_equal_and_loads(filt):
    image = Image()
    data = image.archive()
    run = filt(data, image.id)
    assert run.rc == EXIT_PASS, (run.report, run.stderr)
    assert run.report["verdict"] == "pass"
    assert run.report["loaded_id"] == image.id
    assert run.received == data
    assert run.saw_eof
    assert run.report["sha256_in"] == run.report["sha256_forwarded"] == digest(data)[7:]
    assert run.report["bytes_forwarded"] == len(data)


def test_single_layer_archive_like_dv1_passes(filt):
    image = Image(layers=[gz_layer(b"only")])
    run = filt(image.archive(), image.id)
    assert run.rc == EXIT_PASS, run.report


@pytest.mark.parametrize("repo_tags", ["absent", None, []])
def test_repotags_absent_null_or_empty_is_accepted(filt, repo_tags):
    image = Image(drop_repo_tags=repo_tags == "absent", repo_tags=repo_tags)
    run = filt(image.archive(), image.id)
    assert run.rc == EXIT_PASS, run.report


def test_child_gets_fixed_argv_host_and_a_cleared_environment(filt):
    image = Image()
    run = filt(image.archive(), image.id)
    assert run.rc == EXIT_PASS
    child = run.child
    assert child["argv"][1:] == ["--host", HOST, "load"]
    assert not any(k.startswith("DOCKER_") for k in child["env"]), child["env"]
    assert "pathbin" not in child["env"].get("PATH", "")


def test_dry_run_accepts_without_any_child(filt):
    image = Image()
    run = filt(image.archive(), image.id, dry_run=True)
    assert run.rc == EXIT_PASS, run.report
    assert run.report["verdict"] == "dry_run_pass"
    assert not run.started
    assert run.report["sha256_forwarded"] == digest(image.archive())[7:]


def test_dry_run_refuses_like_a_real_run(filt):
    image = Image(index_entry_extra={"annotations": {"io.containerd.image.name": "x:local"}})
    run = filt(image.archive(), image.id, dry_run=True)
    assert run.rc == EXIT_REFUSED
    assert run.report["reason"] == "schema"
    assert not run.started


# --- DV8 name routes and metadata schemas ------------------------------------------


@pytest.mark.parametrize(
    "annotations",
    [
        {"io.containerd.image.name": "docker.io/library/brandsentinel-sandbox:local"},
        {"org.opencontainers.image.ref.name": "local"},
        {"org.opencontainers.image.ref.name": "u15/x:1", "io.containerd.image.name": "u15/x:1"},
        {"com.example.unknown": "v"},
        {},
    ],
    ids=["containerd-name", "ref-name", "both", "unknown-key", "empty"],
)
def test_index_descriptor_annotations_are_refused(filt, annotations):
    image = Image(index_entry_extra={"annotations": annotations})
    refused(filt(image.archive(), image.id), "schema")


@pytest.mark.parametrize(
    "extra",
    [
        {"annotations": {"org.opencontainers.image.ref.name": "local"}},
        {"Annotations": {"org.opencontainers.image.ref.name": "local"}},
        {"ANNOTATIONS": {}},
        {"platform": {"architecture": "amd64", "os": "linux"}},
        {"urls": []},
    ],
    ids=["annotations", "case-folded", "upper", "platform", "urls"],
)
def test_unknown_index_descriptor_keys_are_refused(filt, extra):
    # Go's encoding/json matches keys case-insensitively; an exact-case allowlist
    # with no unknown keys leaves nothing for it to fold.
    image = Image(index_entry_extra=extra)
    refused(filt(image.archive(), image.id), "schema")


def test_index_top_level_annotations_are_refused(filt):
    image = Image(index_extra={"annotations": {"org.opencontainers.image.ref.name": "local"}})
    refused(filt(image.archive(), image.id), "schema")


def test_manifest_annotation_is_refused(filt):
    image = Image(manifest_extra={"annotations": {"org.opencontainers.image.ref.name": "x"}})
    refused(filt(image.archive(), image.id), "schema")


def test_nested_index_blob_with_name_annotation_is_refused(filt):
    image = Image()
    nested = dumps(
        {
            "schemaVersion": 2,
            "mediaType": INDEX_MT,
            "manifests": [
                {
                    "mediaType": MANIFEST_MT,
                    "digest": image.id,
                    "size": len(image.manifest()),
                    "annotations": {"io.containerd.image.name": "x:local"},
                }
            ],
        }
    )
    members = body(image)
    members.insert(2, member("blobs/sha256/" + digest(nested)[7:], nested))
    refused(filt(b"".join(members) + EOA, image.id), "schema")


def test_nested_manifest_blob_other_than_the_expected_one_is_refused(filt):
    image = Image()
    other = Image(layers=[gz_layer(b"other")])
    members = body(image)
    members.insert(2, member("blobs/sha256/" + other.id[7:], other.manifest()))
    refused(filt(b"".join(members) + EOA, image.id), "schema")


@pytest.mark.parametrize("tags", [["brandsentinel-sandbox:local"], ["x:1", "y:2"], [""]])
def test_nonempty_repotags_is_refused(filt, tags):
    image = Image(repo_tags=tags)
    refused(filt(image.archive(), image.id), "schema")


def test_repositories_member_is_refused(filt):
    image = Image()
    members = body(image)
    members.insert(-1, member("repositories", dumps({"x": {"local": image.id[7:]}})))
    refused(filt(b"".join(members) + EOA, image.id), "path")


@pytest.mark.parametrize(
    ("where", "extra"),
    [
        ("config", {"author": "x"}),
        ("config", {"config": {"Labels": {}, "Entrypoint": ["/bin/sh"]}}),
        ("config", {"history": [{"created": "x", "author": "x"}]}),
        ("config", {"rootfs": {"type": "layers", "diff_ids": [], "extra": 1}}),
        ("config", {"architecture": "arm64"}),
        ("manifest", {"subject": {}}),
        ("manifest", {"artifactType": "x"}),
        ("index", {"subject": {}}),
    ],
)
def test_unknown_key_or_value_in_any_schema_is_refused(filt, where, extra):
    image = Image(**{f"{where}_extra": extra})
    refused(filt(image.archive(), image.id), "schema")


@pytest.mark.parametrize("key", ["io.containerd.image.name", "org.opencontainers.image.ref.name"])
def test_config_label_with_a_name_annotation_key_is_refused(filt, key):
    image = Image(labels={key: "brandsentinel-sandbox:local"})
    refused(filt(image.archive(), image.id), "schema")


def test_docker_manifest_with_extra_key_is_refused(filt):
    image = Image()
    entry = json.loads(image.docker_manifest())[0]
    entry["Parent"] = "x"
    members = body(image)
    members[-2] = member("manifest.json", dumps([entry]), mode=0o644)
    refused(filt(b"".join(members) + EOA, image.id), "schema")


@pytest.mark.parametrize("change", ["two-entries", "config", "layers-order", "not-a-list"])
def test_docker_manifest_must_mirror_the_manifest(filt, change):
    image = Image()
    entry = json.loads(image.docker_manifest())[0]
    if change == "two-entries":
        doc = [entry, entry]
    elif change == "config":
        doc = [{**entry, "Config": entry["Layers"][0]}]
    elif change == "layers-order":
        doc = [{**entry, "Layers": entry["Layers"][::-1]}]
    else:
        doc = entry
    members = body(image)
    members[-2] = member("manifest.json", dumps(doc), mode=0o644)
    refused(filt(b"".join(members) + EOA, image.id), "schema")


@pytest.mark.parametrize("layout", [b'{"imageLayoutVersion":"1.1.0"}', b'{"x":1}', b"[]"])
def test_oci_layout_must_match(filt, layout):
    image = Image()
    members = body(image)
    members[-1] = member("oci-layout", layout)
    refused(filt(b"".join(members) + EOA, image.id), "schema")


# --- JSON parser-differential points ------------------------------------------------


def _replace_index(image: Image, raw: bytes) -> bytes:
    members = body(image)
    members[-3] = member("index.json", raw, mode=0o644)
    return b"".join(members) + EOA


@pytest.mark.parametrize(
    "mutate",
    [
        # A duplicate key: Python keeps the last, Go keeps the last; either way refuse.
        lambda s: s.replace(b'"schemaVersion":2', b'"schemaVersion":2,"schemaVersion":2', 1),
        lambda s: s.replace(b'"size":', b'"size":1,"size":', 1),
        lambda s: s.replace(b'"size":', b'"Size":1,"size":', 1),
        lambda s: s.replace(b'"schemaVersion":2', b'"schemaVersion":2.0', 1),
        lambda s: s.replace(b'"schemaVersion":2', b'"schemaVersion":true', 1),
        lambda s: s.replace(b'"schemaVersion":2', b'"schemaVersion":NaN', 1),
        lambda s: s + b" {}",
        lambda s: b"\xef\xbb\xbf" + s,
        lambda s: s.replace(b'"mediaType"', b'"\\ud800mediaType"', 1),
        lambda s: s[:-1],
        lambda s: s.replace(b"sha256:", b"SHA256:", 1),
        lambda s: s.replace(b"sha256:", b"sha512:", 1),
    ],
    ids=[
        "dup-key",
        "dup-size",
        "case-dup",
        "float-int",
        "bool-int",
        "nan",
        "trailing",
        "bom",
        "lone-surrogate",
        "truncated-json",
        "upper-digest",
        "sha512",
    ],
)
def test_index_json_parser_differential_points_are_refused(filt, mutate):
    image = Image()
    refused(filt(_replace_index(image, mutate(image.index())), image.id), "schema")


def test_deeply_nested_json_is_refused_cleanly(filt):
    image = Image()
    run = filt(_replace_index(image, b"[" * 30000 + b"]" * 30000), image.id)
    refused(run, "schema")
    assert "Traceback" not in run.stderr


def test_digest_with_trailing_newline_is_refused(filt):
    image = Image()
    raw = image.index().replace(image.id.encode(), image.id.encode() + b"\\n")
    refused(filt(_replace_index(image, raw), image.id), "schema")


# --- manifest identity and digest binding (U15 constraint 1) -----------------------


def test_archive_of_another_image_is_refused(filt):
    # Its manifest is a manifest-shaped blob that is not the expected one.
    image = Image()
    other = Image(layers=[gz_layer(b"other")])
    refused(filt(image.archive(), other.id), "schema")


def test_index_naming_another_digest_is_refused(filt):
    image = Image()
    other = Image(layers=[gz_layer(b"other")])
    image.index_entry_extra = {"digest": other.id}
    refused(filt(image.archive(), image.id), "identity")


def test_config_digest_given_as_expected_id_is_refused(filt):
    # Under the containerd store the ID is the manifest digest; the config digest is not.
    image = Image()
    refused(filt(image.archive(), digest(image.config())), "schema")


def test_index_with_two_manifests_is_refused(filt):
    image = Image()
    entry = image.index_obj()["manifests"][0]
    image.index_extra = {"manifests": [entry, entry]}
    refused(filt(image.archive(), image.id), "schema")


def test_index_manifest_size_mismatch_is_refused(filt):
    image = Image()
    image.index_entry_extra = {"size": len(image.manifest()) + 1}
    refused(filt(image.archive(), image.id), "identity")


def test_expected_manifest_blob_missing_is_refused(filt):
    image = Image()
    members = [m for m in body(image) if image.id[7:].encode() not in m[:100]]
    refused(filt(b"".join(members) + EOA, image.id), "identity")


def test_unreferenced_extra_blob_is_refused(filt):
    image = Image()
    extra = gz_layer(b"stray")
    members = body(image)
    members.insert(2, member("blobs/sha256/" + digest(extra)[7:], extra))
    refused(filt(b"".join(members) + EOA, image.id), "identity")


def test_missing_layer_blob_is_refused(filt):
    image = Image()
    gone = digest(image.layers[0])[7:].encode()
    members = [m for m in body(image) if gone not in m[:100]]
    refused(filt(b"".join(members) + EOA, image.id), "identity")


def test_config_descriptor_size_mismatch_is_refused(filt):
    image = Image()
    cfg = image.config()
    image.manifest_extra = {
        "config": {"mediaType": CONFIG_MT, "digest": digest(cfg), "size": len(cfg) + 1}
    }
    refused(filt(image.archive(), image.id), "identity")


def test_diff_ids_count_must_match_layers(filt):
    image = Image()
    image.config_extra = {"rootfs": {"type": "layers", "diff_ids": []}}
    refused(filt(image.archive(), image.id), "identity")


def test_layer_whose_sha256_differs_from_its_name_is_refused_before_its_end(filt):
    image = Image(layers=[gz_layer(b"one"), b"\x1f\x8b" + os.urandom(5000)])
    members = body(image)
    bad = digest(image.layers[1])[7:]
    for i, m in enumerate(members):
        if bad.encode() in m[:100]:
            data = bytearray(m[512 : 512 + len(image.layers[1])])
            data[-1] ^= 0xFF
            members[i] = member("blobs/sha256/" + bad, bytes(data))
            prefix = b"".join(members[:i])
            break
    run = filt(b"".join(members) + EOA, image.id)
    refused(run, "digest")
    # The damaged member's last data block was withheld: the child saw a short member.
    assert len(run.received) < len(prefix) + 512 + len(image.layers[1])


def test_layer_not_gzip_is_refused(filt):
    image = Image(layers=[b"\x00not gzip"])
    refused(filt(image.archive(), image.id), "content")


def test_oversized_json_blob_is_refused(filt):
    image = Image(labels={"pad": "x" * (2 * 1024 * 1024)})
    refused(filt(image.archive(), image.id), "size")


def test_empty_blob_is_refused(filt):
    image = Image()
    members = body(image)
    members.insert(2, member("blobs/sha256/" + digest(b"")[7:], b""))
    refused(filt(b"".join(members) + EOA, image.id), "content")


# --- tar structure and its parser-differential points -------------------------------


def _with(image: Image, index: int, raw: bytes) -> bytes:
    members = body(image)
    members.insert(index, raw)
    return b"".join(members) + EOA


@pytest.mark.parametrize(
    "raw",
    [
        member("index.json", b"{}", typeflag=b"2", linkname=b"blobs/sha256/x"),
        member("blobs/sha256/" + "a" * 64, typeflag=b"1", linkname=b"index.json"),
        member("dev", typeflag=b"3"),
        member("dev", typeflag=b"4"),
        member("fifo", typeflag=b"6"),
        member("blobs/sha256/" + "a" * 64, b"\x1f\x8b", typeflag=b"7"),
        member("blobs/sha256/" + "a" * 64, b"\x1f\x8b", typeflag=b"\0"),
        member("blobs/sha256/" + "a" * 64, b"\x1f\x8b", typeflag=b"S"),
        member("././@LongLink", b"index.json\0", typeflag=b"L"),
        member("././@LongLink", b"x\0", typeflag=b"K"),
        member("pax", b"30 path=index.json\n", typeflag=b"x"),
        member("pax", b"20 comment=hello\n", typeflag=b"g"),
    ],
    ids=[
        "symlink",
        "hardlink",
        "chardev",
        "blockdev",
        "fifo",
        "contiguous",
        "old-regular",
        "gnu-sparse",
        "gnu-longname",
        "gnu-longlink",
        "pax-path",
        "pax-global",
    ],
)
def test_disallowed_member_types_are_refused(filt, raw):
    image = Image()
    refused(filt(_with(image, 2, raw), image.id), "type")


def test_pax_override_disagreeing_with_header_is_refused(filt):
    image = Image()
    pax = b"30 path=index.json\n"
    blob = member("blobs/sha256/" + "b" * 64, b"\x1f\x8b")
    raw = member("PaxHeaders/x", pax, typeflag=b"x") + blob
    refused(filt(_with(image, 2, raw), image.id), "type")


@pytest.mark.parametrize(
    "name",
    [
        "/index.json",
        "../index.json",
        "blobs/../index.json",
        "./index.json",
        "index.json/",
        "Index.json",
        "repositories",
        "foo",
        "blobs/sha512/" + "a" * 64,
        "blobs/sha256/" + "A" * 64,
        "blobs/sha256/" + "a" * 63,
        "blobs/sha256/" + "a" * 65,
        "blobs/sha256/" + "a" * 64 + "/",
        "blobs//sha256/" + "a" * 64,
        "blobs/sha256",
    ],
)
def test_paths_outside_the_dv1_layout_are_refused(filt, name):
    image = Image()
    typeflag = b"5" if name.endswith("/") else b"0"
    refused(filt(_with(image, 2, member(name, b"", typeflag=typeflag)), image.id), "path")


def test_name_with_bytes_after_its_terminator_is_refused(filt):
    image = Image()
    raw = member(b"blobs/sha256/" + b"c" * 64 + b"\0../index.json", b"\x1f\x8b")
    refused(filt(_with(image, 2, raw), image.id), "header")


def test_ustar_prefix_field_is_refused(filt):
    # Go joins prefix + "/" + name; the filter must never see a different path.
    image = Image()
    raw = member("index.json", b"{}", prefix=b"blobs")
    refused(filt(_with(image, 2, raw), image.id), "header")


@pytest.mark.parametrize(
    "kw",
    [
        {"magic": b"ustar  \0"},
        {"magic": b"ustar\x0001"},
        {"magic": b"\0" * 8},
        {"checksum": b"000000\0 "},
        {"checksum": "seven-digit"},  # a correct value in another field format
        {"size_field": b"\x80" + b"\0" * 10 + b"\x10"},
        {"size_field": b"0000000001x\0"},
        {"size_field": b" 0000000001\0"},
        {"linkname": b"index.json"},
        {"uname": b"root"},
        {"tail": b"\x01"},
    ],
    ids=[
        "gnu-magic",
        "ustar-version",
        "v7",
        "bad-checksum",
        "checksum-format",
        "base256-size",
        "non-octal-size",
        "space-padded-size",
        "linkname",
        "uname",
        "tail-bytes",
    ],
)
def test_header_field_formats_outside_dv1_are_refused(filt, kw):
    image = Image()
    lay = image.layers[0]
    name = "blobs/sha256/" + digest(lay)[7:]
    if kw.get("checksum") == "seven-digit":
        value = int(header(name, b"0", len(lay))[148:154], 8)
        kw = {"checksum": b"%07o\0" % value}
    raw = header(name, b"0", len(lay), **kw) + lay + b"\0" * ((-len(lay)) % 512)
    members = [m for m in body(image) if name.encode() not in m[:100]]
    members.insert(2, raw)
    refused(filt(b"".join(members) + EOA, image.id), "header")


def test_nonzero_padding_is_refused(filt):
    image = Image()
    lay = image.layers[0]
    name = "blobs/sha256/" + digest(lay)[7:]
    raw = header(name, b"0", len(lay)) + lay + b"\x01" * ((-len(lay)) % 512)
    members = [m for m in body(image) if name.encode() not in m[:100]]
    members.insert(2, raw)
    refused(filt(b"".join(members) + EOA, image.id), "header")


def test_directory_with_data_is_refused(filt):
    image = Image()
    members = body(image)
    members[0] = header("blobs/", b"5", 1) + b"x" + b"\0" * 511
    refused(filt(b"".join(members) + EOA, image.id), "header")


@pytest.mark.parametrize("which", ["index.json", "manifest.json", "oci-layout", "blob", "dir"])
def test_duplicate_members_are_refused(filt, which):
    image = Image()
    members = body(image)
    if which == "dir":
        members.insert(1, members[0])
        refused(filt(b"".join(members) + EOA, image.id), "order")
        return
    if which == "blob":
        members.insert(3, members[2])
        refused(filt(b"".join(members) + EOA, image.id), "duplicate")
        return
    pick = {"index.json": -3, "manifest.json": -2, "oci-layout": -1}[which]
    members.append(members[pick])
    refused(filt(b"".join(members) + EOA, image.id), "order")


def test_dv8_duplicate_index_json_shape_is_refused(filt):
    # DV8: of two index.json members the daemon used the later one.
    image = Image()
    named = Image(index_entry_extra={"annotations": {"io.containerd.image.name": "x:local"}})
    members = [*body(image), member("index.json", named.index(), mode=0o644)]
    refused(filt(b"".join(members) + EOA, image.id), "order")


@pytest.mark.parametrize(
    "order",
    [
        ["manifest.json", "index.json", "oci-layout"],
        ["index.json", "oci-layout", "manifest.json"],
        ["oci-layout", "index.json", "manifest.json"],
    ],
)
def test_trailing_members_out_of_dv1_order_are_refused(filt, order):
    image = Image()
    members = body(image)
    by_name = {
        n: m
        for n, m in zip(["index.json", "manifest.json", "oci-layout"], members[-3:], strict=True)
    }
    data = b"".join(members[:-3] + [by_name[n] for n in order]) + EOA
    refused(filt(data, image.id), "order")


def test_blob_after_index_json_is_refused(filt):
    image = Image()
    stray = gz_layer(b"late")
    members = body(image)
    members.insert(-2, member("blobs/sha256/" + digest(stray)[7:], stray))
    refused(filt(b"".join(members) + EOA, image.id), "order")


def test_missing_directories_are_refused(filt):
    image = Image()
    refused(filt(b"".join(body(image)[2:]) + EOA, image.id), "order")


# --- truncation and end of archive (U15 DV3) ----------------------------------------


@pytest.mark.parametrize(
    "cut",
    ["empty", "first-header", "mid-blob", "before-index", "member-boundary", "one-zero-block"],
)
def test_truncated_streams_are_refused(filt, cut):
    image = Image()
    full = b"".join(body(image))
    tail = sum(len(m) for m in body(image)[-3:])
    data = {
        "empty": b"",
        "first-header": full[:300],
        "mid-blob": full[: 1024 + 600],
        "before-index": full[:-tail],
        # DV3: a clean end at the last member boundary loads. The filter must refuse it.
        "member-boundary": full,
        "one-zero-block": full + b"\0" * 512,
    }[cut]
    refused(filt(data, image.id), "truncated")


def test_data_after_end_of_archive_is_refused(filt):
    image = Image()
    refused(filt(image.archive() + b"\0" * 512, image.id), "trailing")


def test_nonzero_block_after_first_zero_block_is_refused(filt):
    image = Image()
    data = b"".join(body(image)) + b"\0" * 512 + member("index.json", b"{}") + b"\0" * 1024
    refused(filt(data, image.id), "trailing")


def test_refusal_at_the_last_member_kills_the_load(filt):
    image = Image()
    members = body(image)
    members[-1] = member("oci-layout", b'{"imageLayoutVersion":"1.0.0","x":1}')
    run = filt(b"".join(members) + EOA, image.id)
    refused(run, "schema")
    assert run.report["load_exit"] == -signal.SIGKILL
    assert run.received == b"".join(members[:-3])[: len(run.received)]


# --- the load child: its result, failure, and interruption --------------------------


@pytest.mark.parametrize(
    "stub_cfg",
    [
        {"stdout": "Loaded image: brandsentinel-sandbox:local\n"},
        {"stdout": "Loaded image ID: {id}\nLoaded image: x:local\n"},
        {"stdout": "Loaded image ID: {id}\nLoaded image ID: {id}\n"},
        {"stdout": "Loaded image ID: sha256:" + "0" * 64 + "\n"},
        {"stdout": ""},
        {"stdout": "Loaded image ID: {id}"},
        {"stdout": "Loaded image ID: {id}\n", "rc": 1},
    ],
    ids=["name", "id-and-name", "two-ids", "other-id", "silent", "no-newline", "nonzero"],
)
def test_only_exactly_the_expected_loaded_id_passes(filt, stub_cfg):
    image = Image()
    cfg = {k: v.format(id=image.id) if isinstance(v, str) else v for k, v in stub_cfg.items()}
    run = filt(image.archive(), image.id, stub_cfg=cfg)
    assert run.rc == EXIT_LOAD_FAILED, run.report
    assert run.report["verdict"] == "load_failed"


def test_child_that_exits_before_reading_fails_without_hanging(filt):
    image = Image(layers=[b"\x1f\x8b" + os.urandom(2 * 1024 * 1024)])
    run = filt(image.archive(), image.id, stub_cfg={"exit_early": 3})
    assert run.rc == EXIT_LOAD_FAILED, run.report
    assert run.report["reason"] in {"broken_pipe", "load_exit"}


def test_child_that_never_finishes_is_killed_at_the_timeout(filt):
    image = Image()
    t0 = time.monotonic()
    run = filt(image.archive(), image.id, stub_cfg={"hang": True}, extra=["--timeout", "2"])
    assert run.rc == EXIT_LOAD_FAILED
    assert run.report["reason"] == "timeout"
    assert time.monotonic() - t0 < 30
    pid = int((run.log / "pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_child_output_is_bounded_and_cannot_deadlock(filt):
    image = Image()
    cfg = {"spam": 8 * 1024 * 1024, "stdout": f"Loaded image ID: {image.id}\n"}
    run = filt(image.archive(), image.id, stub_cfg=cfg)
    assert run.rc == EXIT_LOAD_FAILED
    assert len(json.dumps(run.report)) < 200_000


def _start(filt, image: Image, stub_cfg: dict):
    stub, log = filt.make_stub(stub_cfg)
    proc = subprocess.Popen(  # noqa: S603
        filt.argv(image.id, stub, []),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=filt.env(),
    )
    data = image.archive()
    proc.stdin.write(data[:2048])
    proc.stdin.flush()
    deadline = time.monotonic() + 20
    while not (log / "received").exists() or (log / "received").stat().st_size < 1024:
        assert time.monotonic() < deadline, "the stub never received the first blocks"
        time.sleep(0.02)
    return proc, log


def _gone(pid: int) -> bool:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:
            with open(f"/proc/{pid}/stat") as f:
                if f.read().split(") ", 1)[1].startswith("Z"):
                    return True
        except FileNotFoundError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_signal_to_the_filter_kills_the_load(filt, sig):
    image = Image()
    proc, log = _start(filt, image, {"stdout": f"Loaded image ID: {image.id}\n"})
    proc.send_signal(sig)
    out, err = proc.communicate(timeout=20)
    assert proc.returncode == EXIT_INTERRUPTED, err
    assert json.loads(out.decode())["verdict"] == "interrupted"
    assert not (log / "eof").exists()
    assert _gone(int((log / "pid").read_text()))
    assert b"index.json" not in (log / "received").read_bytes()


def test_filter_killed_outright_takes_the_load_with_it(filt):
    image = Image()
    proc, log = _start(filt, image, {"stdout": f"Loaded image ID: {image.id}\n"})
    proc.kill()
    proc.wait(timeout=20)
    assert _gone(int((log / "pid").read_text())), "the load outlived its filter"
    # The kernel closes the pipe before it delivers the parent-death signal, so the
    # child may see EOF; what it can never have seen is index.json.
    assert b"index.json" not in (log / "received").read_bytes()


# --- bounded resources ---------------------------------------------------------------


def test_large_layer_streams_in_bounded_memory(filt, tmp_path):
    big = b"\x1f\x8b" + os.urandom(96 * 1024 * 1024)
    image = Image(layers=[big])
    data = image.archive()
    del big
    archive = tmp_path / "big.tar"
    archive.write_bytes(data)
    del data
    stub, log = filt.make_stub({"stdout": f"Loaded image ID: {image.id}\n"})
    # A wrapper whose only descendants are the filter and its child measures their
    # peak resident memory, not that of every child this test process ever had.
    wrapper = (
        "import resource, subprocess, sys\n"
        "with open(sys.argv[1], 'rb') as f:\n"
        "    rc = subprocess.run(sys.argv[2:], stdin=f, stdout=subprocess.DEVNULL).returncode\n"
        "print(rc, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)\n"
    )
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", wrapper, str(archive), *filt.argv(image.id, stub, [])],
        capture_output=True,
        env=filt.env(),
        timeout=180,
        check=True,
    )
    rc, maxrss_kib = (int(x) for x in proc.stdout.split())
    assert rc == EXIT_PASS
    assert (log / "received").stat().st_size == archive.stat().st_size
    assert maxrss_kib < 48 * 1024, f"peak RSS {maxrss_kib} KiB for a 96 MiB layer"


def test_member_count_is_capped(filt):
    image = Image()
    members = body(image)
    strays = (b"\x1f\x8b" + i.to_bytes(4, "big") for i in range(5000))
    stray = [member("blobs/sha256/" + digest(s)[7:], s) for s in strays]
    data = b"".join(members[:2] + stray + members[2:]) + EOA
    run = filt(data, image.id)
    refused(run, "size")


# --- usage ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["--expect-id", "sha256:" + "A" * 64, "--dry-run"],
        ["--expect-id", "sha256:" + "a" * 63, "--dry-run"],
        ["--expect-id", "sha256:" + "a" * 64 + "\n", "--dry-run"],
        ["--expect-id", "brandsentinel-sandbox:local", "--dry-run"],
        ["--expect-id", "sha256:" + "a" * 64],
        ["--expect-id", "sha256:" + "a" * 64, "--docker", "docker", "--host", HOST],
        ["--expect-id", "sha256:" + "a" * 64, "--docker", "/usr/bin/docker"],
        ["--expect-id", "sha256:" + "a" * 64, "--docker", "/x/docker", "--host", "tcp://h:2375"],
        ["--expect-id", "sha256:" + "a" * 64, "--docker", "/x/docker", "--host", "unix://rel"],
        ["--expect-id", "sha256:" + "a" * 64, "--dry-run", "--docker", "/x/docker"],
        ["--expect-id", "sha256:" + "a" * 64, "--dry-run", "--timeout", "0"],
    ],
)
def test_usage_errors_refuse_before_reading_or_starting_anything(filt, tmp_path, argv):
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-B", str(SCRIPT), *argv],
        input=Image().archive(),
        capture_output=True,
        env=filt.env(),
        timeout=30,
        check=False,
    )
    assert proc.returncode == EXIT_USAGE, (proc.stdout, proc.stderr)
    assert json.loads(proc.stdout.decode())["verdict"] == "usage"


def test_untrusted_member_names_are_escaped_in_the_report(filt):
    image = Image()
    raw = member(b"\x1b]0;pwned\x07evil", b"")
    run = filt(_with(image, 2, raw), image.id)
    assert run.rc == EXIT_REFUSED
    assert "\x1b" not in run.stderr
    assert_printable(run.report)


def test_filter_is_standard_library_only():
    import ast

    tree = ast.parse(SCRIPT.read_text())
    stdlib = set(sys.stdlib_module_names)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        else:
            continue
        for name in names:
            assert name.split(".")[0] in stdlib, name


def test_untrusted_json_keys_are_escaped_in_the_report(filt):
    image = Image(index_extra={"a\x1b]0;pwned\x07": 1})
    run = filt(image.archive(), image.id)
    refused(run, "schema")
    assert "\x1b" not in run.stderr
    assert_printable(run.report)


def test_unexpected_failure_is_a_named_error_with_a_report(filt, tmp_path):
    image = Image()
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-I",
            "-B",
            str(SCRIPT),
            "--expect-id",
            image.id,
            "--docker",
            str(tmp_path / "no-such-docker"),
            "--host",
            HOST,
        ],
        input=image.archive(),
        capture_output=True,
        env=filt.env(),
        timeout=30,
        check=False,
    )
    assert proc.returncode == 6, proc.stderr
    report = json.loads(proc.stdout.decode())
    assert report["verdict"] == "error"
    assert report["reason"] == "FileNotFoundError"
    assert "Traceback" not in proc.stderr.decode()


# --- review regressions (2026-11-25) --------------------------------------------------


def test_signals_back_to_back_still_kill_the_load_and_report(filt):
    image = Image()
    proc, log = _start(filt, image, {"stdout": f"Loaded image ID: {image.id}\n"})
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGTERM):
        proc.send_signal(sig)
    out, err = proc.communicate(timeout=20)
    assert proc.returncode == EXIT_INTERRUPTED, err
    lines = out.decode().splitlines()
    assert len(lines) == 1, out
    report = json.loads(lines[0])
    assert report["verdict"] == "interrupted"
    assert report["load_exit"] == -signal.SIGKILL
    assert not (log / "eof").exists()
    assert b"index.json" not in (log / "received").read_bytes()


def test_child_that_stops_reading_is_killed_at_the_timeout(filt):
    image = Image(layers=[b"\x1f\x8b" + os.urandom(4 * 1024 * 1024)])
    t0 = time.monotonic()
    run = filt(image.archive(), image.id, stub_cfg={"no_read": True}, extra=["--timeout", "2"])
    assert run.rc == EXIT_LOAD_FAILED, run.report
    assert run.report["reason"] == "timeout"
    assert run.report["load_exit"] == -signal.SIGKILL
    assert run.report["index_sent"] is False
    assert time.monotonic() - t0 < 30


def test_stalled_input_is_killed_at_the_timeout(filt):
    image = Image()
    stub, log = filt.make_stub({"stdout": f"Loaded image ID: {image.id}\n"})
    proc = subprocess.Popen(  # noqa: S603
        filt.argv(image.id, stub, ["--timeout", "2"]),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=filt.env(),
    )
    proc.stdin.write(image.archive()[:2048])
    proc.stdin.flush()
    try:
        proc.wait(timeout=30)  # stdin stays open: the input stalls, it does not end
        out = proc.stdout.read()
    finally:
        proc.kill()
        proc.stdin.close()
    assert proc.returncode == EXIT_LOAD_FAILED
    report = json.loads(out.decode())
    assert report["reason"] == "timeout"
    assert report["load_exit"] == -signal.SIGKILL
    assert not (log / "eof").exists()


@pytest.mark.parametrize("keep", [0, 1, 2], ids=["no-trailer", "index-only", "no-layout"])
def test_end_of_archive_before_the_trailer_is_refused(filt, keep):
    image = Image()
    members = body(image)
    data = b"".join(members[: len(members) - 3 + keep]) + EOA
    refused(filt(data, image.id), "truncated")


@pytest.mark.parametrize("field", [(329, 337), (337, 345)], ids=["devmajor", "devminor"])
def test_device_numbers_on_a_file_are_refused(filt, field):
    image = Image()
    lay = image.layers[0]
    name = "blobs/sha256/" + digest(lay)[7:]
    block = bytearray(header(name, b"0", len(lay)))
    block[field[0] : field[1]] = b"0000001\0"
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    raw = bytes(block) + lay + b"\0" * ((-len(lay)) % 512)
    members = [m for m in body(image) if name.encode() not in m[:100]]
    members.insert(2, raw)
    refused(filt(b"".join(members) + EOA, image.id), "header")


def test_lone_surrogate_in_an_allowed_value_is_refused(filt):
    # Only the surrogate check can refuse this: the key and its place are allowed.
    image = Image(labels={"brandsentinel.u15": "\ud800"})
    assert b"\\ud800" in image.config()
    refused(filt(image.archive(), image.id), "schema")


def test_child_output_is_escaped_in_the_report(filt):
    image = Image()
    cfg = {"stdout": "Loaded image ID: \x1b]0;x\x07\n", "rc": 0}
    run = filt(image.archive(), image.id, stub_cfg=cfg)
    assert run.rc == EXIT_LOAD_FAILED
    assert_printable(run.report)
    assert "\\x1b" in run.report["load_stdout"]
    assert run.report["index_sent"] is True


def test_oversized_index_json_is_refused(filt):
    image = Image()
    refused(filt(_replace_index(image, b" " * (64 * 1024 + 1)), image.id), "size")


def test_non_ascii_member_name_is_refused(filt):
    image = Image()
    refused(filt(_with(image, 2, member("blobs/sha256/\xe9".encode("latin-1"))), image.id), "path")


def test_expected_id_naming_a_layer_is_refused(filt):
    image = Image()
    layer_name = digest(image.layers[0])[7:].encode()
    members = body(image)
    blobs = sorted(members[2:-3], key=lambda m: layer_name not in m[:100])
    data = b"".join(members[:2] + blobs + members[-3:]) + EOA
    refused(filt(data, digest(image.layers[0])), "identity")


def test_member_names_escape_into_the_detail(filt):
    image = Image()
    run = filt(_with(image, 2, member(b"\x1b]0;pwned\x07evil", b"")), image.id)
    refused(run, "path")
    assert "\\x1b]0;pwned\\x07evil" in run.report["detail"]


@pytest.mark.parametrize("value", ["inf", "nan", "-1", "1e9"])
def test_timeout_must_be_finite_and_bounded(filt, value):
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-I",
            "-B",
            str(SCRIPT),
            "--expect-id",
            Image().id,
            "--dry-run",
            "--timeout",
            value,
        ],
        input=b"",
        capture_output=True,
        env=filt.env(),
        timeout=30,
        check=False,
    )
    assert proc.returncode == EXIT_USAGE, proc.stdout


def test_passing_run_reports_index_sent(filt):
    image = Image()
    run = filt(image.archive(), image.id)
    assert run.rc == EXIT_PASS
    assert run.report["index_sent"] is True


# --- the representative build's metadata (owner decisions of 2026-11-27) -----------
#
# Phase C built the sandbox image once from the accepted U13a commit with the actual
# Dockerfile (legacy builder, containerd image store) and characterized `docker save <ID>`.
# Its configuration has `config.config` keys Cmd, Env, User, WorkingDir and Labels, and
# history entries with created_by and empty_layer. One layer, the legacy builder's
# `COPY dir:` layer, has the Docker gzip media type; the other six have the OCI one.
# The owner approved exactly these shapes. The files under fixtures/g1_representative
# are that build's config, manifest, index.json and manifest.json, byte for byte, as
# preserved in the sealed Phase C evidence. The archive itself was deleted at teardown,
# so the archives below pair the verbatim config with small synthetic layers: they are
# shaped like the representative archive and are not it.

REP = Path(__file__).parent / "fixtures" / "g1_representative"
REP_SHA256 = {
    "config.json": "b610178f32ccfb754d2cc18e4bd828f1c1071d95f36f319cae1bfa1df3b19fa3",
    "manifest.json": "ec446bf532d636bce20d55e636d0d2536f65ca8cc5584b7219c1e9aa3a685d17",
    "index.json": "174caf4dd0b79892ef64b5782b5c41da014733d788f3f3e3aac722c6b97a7ecb",
    "docker-manifest.json": "303b34850ffe00dbe68150af80966eb9d4eda6e63d0aacead5540b9d6300770d",
}
REP_ID = "sha256:" + REP_SHA256["manifest.json"]
REP_MEDIA_TYPES = [LAYER_MT] * 5 + [DOCKER_LAYER_MT] + [LAYER_MT]
NAME = "docker.io/library/brandsentinel-sandbox:local"


def rep_bytes(name: str) -> bytes:
    return (REP / name).read_bytes()


def rep_config() -> dict:
    return json.loads(rep_bytes("config.json"))


def rep_image(
    config: dict | None = None,
    media_types: list | None = None,
    raw_config: bytes | None = None,
    **kw,
) -> Image:
    """Seven synthetic layers under the representative config (verbatim unless given)."""
    raw = raw_config or (rep_bytes("config.json") if config is None else dumps(config))
    return Image(
        layers=[gz_layer(b"rep%d" % i) for i in range(7)],
        raw_config=raw,
        media_types=list(REP_MEDIA_TYPES if media_types is None else media_types),
        manifest_indent=4,
        **kw,
    )


def filter_module():
    # Never leave bytecode beside the script: the service account runs it under -B.
    sys.dont_write_bytecode, saved = True, sys.dont_write_bytecode
    try:
        spec = importlib.util.spec_from_file_location("g1_stream_filter", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


def refused_for(run: Run, reason: str, detail: str) -> None:
    """Refused for `reason`, by the control named in `detail`, not an earlier one."""
    refused(run, reason)
    assert detail in run.report["detail"], run.report


def passes(filt, image: Image) -> None:
    data = image.archive()
    dry = filt(data, image.id, dry_run=True)
    assert dry.rc == EXIT_PASS, dry.report
    assert dry.report["sha256_forwarded"] == digest(data)[7:]
    run = filt(data, image.id)
    assert run.rc == EXIT_PASS, (run.report, run.stderr)
    assert run.report["loaded_id"] == image.id
    assert run.received == data
    assert run.saw_eof


def test_representative_fixtures_are_the_characterized_bytes():
    for name, sha in REP_SHA256.items():
        assert hashlib.sha256(rep_bytes(name)).hexdigest() == sha, name
    manifest = json.loads(rep_bytes("manifest.json"))
    assert [d["mediaType"] for d in manifest["layers"]] == REP_MEDIA_TYPES
    assert manifest["config"]["digest"] == "sha256:" + REP_SHA256["config.json"]
    config = rep_config()
    assert sorted(config["config"]) == ["Cmd", "Env", "Labels", "User", "WorkingDir"]
    assert {k for e in config["history"] for k in e} == {
        "created",
        "created_by",
        "comment",
        "empty_layer",
    }


def test_representative_metadata_members_are_accepted_verbatim():
    f = filter_module()
    config = rep_bytes("config.json")
    manifest = rep_bytes("manifest.json")
    assert f.parse_config(config) == 7
    (config_digest, config_size), layers = f.parse_manifest(manifest)
    assert (config_digest, config_size) == (digest(config), len(config))
    assert len(layers) == 7
    assert f.parse_index(rep_bytes("index.json")) == (REP_ID, len(manifest))
    f._bind_docker_manifest(
        rep_bytes("docker-manifest.json"), ((config_digest, config_size), layers)
    )


def test_representative_shaped_archive_is_forwarded_hash_equal_and_loads(filt):
    image = rep_image()
    assert image.config() == rep_bytes("config.json")
    # The same manifest as the representative build's, but for the layers' digests and sizes.
    real = json.loads(rep_bytes("manifest.json"))
    ours = json.loads(image.manifest())
    for doc in (real, ours):
        for layer in doc["layers"]:
            del layer["digest"], layer["size"]
    assert list(ours) == list(real)
    assert ours == real
    passes(filt, image)


@pytest.mark.parametrize(
    ("inner", "history"),
    [
        ({"Cmd": ["/bin/bash"]}, None),
        ({"Env": ["LANG=C.UTF-8"]}, None),
        ({"User": "pwuser"}, None),
        ({"WorkingDir": "/tmp"}, None),
        ({}, {"created": "2026-11-27T10:12:53Z", "created_by": "/bin/sh -c #(nop) WORKDIR /tmp"}),
        ({}, {"created": "2026-11-27T10:12:53Z", "empty_layer": True}),
        ({}, {"empty_layer": False}),
    ],
    ids=["Cmd", "Env", "User", "WorkingDir", "created_by", "empty_layer", "empty_layer-false"],
)
def test_each_newly_allowed_field_is_accepted_alone(filt, inner, history):
    # On the DV1 shape, which passed before: one new field at a time.
    config = Image().config_obj()
    config["config"].update(inner)
    if history is not None:
        config["history"] = [history]
    passes(filt, Image(config_extra=config))


@pytest.mark.parametrize(
    "media_types",
    [[DOCKER_LAYER_MT], [DOCKER_LAYER_MT, DOCKER_LAYER_MT], [LAYER_MT, DOCKER_LAYER_MT]],
    ids=["docker-only", "docker-twice", "mixed"],
)
def test_each_approved_layer_media_type_is_accepted(filt, media_types):
    layers = [gz_layer(b"mt%d" % i) for i in range(len(media_types))]
    passes(filt, Image(layers=layers, media_types=media_types))


def test_all_oci_and_all_docker_representative_layers_are_accepted(filt):
    passes(filt, rep_image(media_types=[LAYER_MT] * 7))
    passes(filt, rep_image(media_types=[DOCKER_LAYER_MT] * 7))


# Wrong types, one field at a time on the representative config.

WRONG_INNER = [
    ("Cmd", "/bin/bash"),
    ("Cmd", None),
    ("Cmd", [1]),
    ("Cmd", [["/bin/bash"]]),
    ("Cmd", ["/bin/bash", None]),
    ("Cmd", {"0": "/bin/bash"}),
    ("Cmd", True),
    ("Env", "LANG=C.UTF-8"),
    ("Env", None),
    ("Env", [1]),
    ("Env", [{"LANG": "C.UTF-8"}]),
    ("Env", ["LANG=C.UTF-8", 2]),
    ("Env", {"LANG": "C.UTF-8"}),
    ("User", 1000),
    ("User", None),
    ("User", ["pwuser"]),
    ("User", {"name": "pwuser"}),
    ("User", True),
    ("WorkingDir", None),
    ("WorkingDir", ["/tmp"]),
    ("WorkingDir", 1),
    ("WorkingDir", {}),
    ("Labels", ["x"]),
    ("Labels", {"k": 1}),
]


@pytest.mark.parametrize(("key", "value"), WRONG_INNER, ids=[f"{k}-{v!r}" for k, v in WRONG_INNER])
def test_wrong_type_in_config_config_is_refused(filt, key, value):
    config = rep_config()
    config["config"][key] = value
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", f"config {key}")


WRONG_HISTORY = [
    (16, "created_by", None),
    (16, "created_by", 1),
    (16, "created_by", ["RUN x"]),
    (16, "created_by", {}),
    (16, "created_by", True),
    (0, "empty_layer", "true"),
    (0, "empty_layer", "false"),
    (0, "empty_layer", 1),
    (0, "empty_layer", 0),
    (0, "empty_layer", 1.0),
    (0, "empty_layer", None),
    (0, "empty_layer", []),
    (0, "empty_layer", {}),
    (5, "comment", 1),
    (5, "created", 1),
]


@pytest.mark.parametrize(
    ("entry", "key", "value"), WRONG_HISTORY, ids=[f"{k}-{v!r}" for _, k, v in WRONG_HISTORY]
)
def test_wrong_type_in_a_history_entry_is_refused(filt, entry, key, value):
    config = rep_config()
    config["history"][entry][key] = value
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", f"config history {key}")


@pytest.mark.parametrize("where", ["Env", "Cmd", "User", "WorkingDir", "created_by"])
def test_lone_surrogate_in_a_new_field_is_refused(filt, where):
    config = rep_config()
    marker = "SURROGATE-MARKER"
    if where in ("Env", "Cmd"):
        config["config"][where] = [marker]
    elif where == "created_by":
        config["history"][16]["created_by"] = marker
    else:
        config["config"][where] = marker
    raw = dumps(config).replace(marker.encode(), b"\\ud800")
    image = rep_image(raw_config=raw)
    refused_for(filt(image.archive(), image.id), "schema", "lone surrogate")


# Sizes: the 1 MiB cap on any JSON blob bounds every new field.


def _config_of_size(total: int) -> bytes:
    config = rep_config()
    config["config"]["WorkingDir"] = ""
    base = len(dumps(config))
    config["config"]["WorkingDir"] = "/" + "x" * (total - base - 1)
    raw = dumps(config)
    assert len(raw) == total
    return raw


def test_config_at_the_json_blob_cap_is_accepted(filt):
    image = rep_image(raw_config=_config_of_size(1024 * 1024))
    run = filt(image.archive(), image.id, dry_run=True)
    assert run.rc == EXIT_PASS, run.report


def test_config_one_byte_over_the_json_blob_cap_is_refused(filt):
    image = rep_image(raw_config=_config_of_size(1024 * 1024 + 1))
    refused_for(filt(image.archive(), image.id), "size", "JSON blob")


@pytest.mark.parametrize("where", ["Env", "Cmd", "created_by"])
def test_oversized_new_field_is_refused_by_the_blob_cap(filt, where):
    config = rep_config()
    big = "x" * (2 * 1024 * 1024)
    if where == "created_by":
        config["history"][16]["created_by"] = big
    else:
        config["config"][where] = [big]
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "size", "JSON blob")


# Unknown keys, exact case, one at a time.

UNKNOWN_INNER = [
    "Entrypoint",
    "ExposedPorts",
    "Volumes",
    "OnBuild",
    "Healthcheck",
    "StopSignal",
    "ArgsEscaped",
    "Shell",
    "Hostname",
    "Image",
    "env",
    "ENV",
    "cmd",
    "user",
    "workingdir",
    "Workingdir",
    "labels",
    "Env ",
]


@pytest.mark.parametrize("key", UNKNOWN_INNER)
def test_unknown_config_config_key_is_refused(filt, key):
    config = rep_config()
    config["config"][key] = ["x"]
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", f"unknown keys [{key!r}]")


@pytest.mark.parametrize(
    "key", ["author", "Created_By", "createdBy", "emptyLayer", "EMPTY_LAYER", "created_by "]
)
def test_unknown_history_key_is_refused(filt, key):
    config = rep_config()
    config["history"][16][key] = "x"
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", f"unknown keys [{key!r}]")


@pytest.mark.parametrize(
    "key", ["container_config", "author", "docker_version", "Config", "variant"]
)
def test_unknown_top_level_config_key_is_still_refused(filt, key):
    config = rep_config()
    config[key] = {}
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", f"unknown keys [{key!r}]")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b'"User":"pwuser"', b'"User":"pwuser","User":"root"'),
        (b'"WorkingDir":"/tmp"', b'"WorkingDir":"/tmp","WorkingDir":"/"'),
        (b'"Cmd":["/bin/bash"]', b'"Cmd":["/bin/bash"],"Cmd":["/bin/sh"]'),
        (b'"empty_layer":true', b'"empty_layer":true,"empty_layer":false'),
        (b'"Env":[', b'"Env":["A=1"],"Env":['),
    ],
    ids=["User", "WorkingDir", "Cmd", "empty_layer", "Env"],
)
def test_duplicate_new_key_is_refused(filt, old, new):
    raw = rep_bytes("config.json")
    assert old in raw
    image = rep_image(raw_config=raw.replace(old, new, 1))
    refused_for(filt(image.archive(), image.id), "schema", "duplicate JSON key")


# Layer media types: exactly the two observed literals.

BAD_LAYER_MT = [
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
    "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
    "application/vnd.docker.image.rootfs.diff.tar",
    "application/vnd.docker.image.rootfs.diff.tar.GZIP",
    "Application/vnd.oci.image.layer.v1.tar+gzip",
    DOCKER_LAYER_MT + " ",
    " " + LAYER_MT,
    LAYER_MT + "\n",
    LAYER_MT + "\u0000",
    LAYER_MT + ";charset=utf-8",
    LAYER_MT + "+gzip",
    DOCKER_LAYER_MT + ".gzip",
    CONFIG_MT,
    MANIFEST_MT,
    INDEX_MT,
    "application/vnd.docker.distribution.manifest.v2+json",
    "",
    None,
    1,
    True,
    [LAYER_MT],
    {"mediaType": LAYER_MT},
]


@pytest.mark.parametrize("value", BAD_LAYER_MT, ids=[repr(v) for v in BAD_LAYER_MT])
def test_unapproved_layer_media_type_is_refused(filt, value):
    media_types = list(REP_MEDIA_TYPES)
    media_types[5] = value
    image = rep_image(media_types=media_types)
    refused_for(filt(image.archive(), image.id), "schema", "manifest layer mediaType")


@pytest.mark.parametrize("position", [0, 6])
def test_one_unapproved_layer_among_approved_ones_is_refused(filt, position):
    media_types = list(REP_MEDIA_TYPES)
    media_types[position] = "application/vnd.oci.image.layer.v1.tar+zstd"
    image = rep_image(media_types=media_types)
    refused_for(filt(image.archive(), image.id), "schema", "manifest layer mediaType")


@pytest.mark.parametrize(
    "value", [DOCKER_LAYER_MT, LAYER_MT, "application/vnd.docker.container.image.v1+json"]
)
def test_config_descriptor_media_type_is_unchanged(filt, value):
    image = rep_image()
    manifest = image.manifest_obj()
    manifest["config"]["mediaType"] = value
    image.manifest_extra = {"config": manifest["config"]}
    refused_for(filt(image.archive(), image.id), "schema", "manifest config mediaType")


def test_docker_manifest_media_type_in_index_is_refused(filt):
    image = rep_image(
        index_entry_extra={"mediaType": "application/vnd.docker.distribution.manifest.v2+json"}
    )
    refused_for(filt(image.archive(), image.id), "schema", "index.json manifest mediaType")


# Name-like text in the newly allowed fields. DV8 found that only index.json descriptor
# annotations name an image, so the filter accepts these as ordinary text. Whether a real
# daemon ignores them is the configuration-naming probe of U13's real-daemon gate.

NAME_LIKE = [
    ("Env", ["IMAGE=" + NAME, "io.containerd.image.name=" + NAME]),
    ("Env", ["org.opencontainers.image.ref.name=local"]),
    ("Cmd", [NAME]),
    ("User", NAME),
    ("WorkingDir", "/io.containerd.image.name=" + NAME),
    (
        "created_by",
        "LABEL io.containerd.image.name=" + NAME + " org.opencontainers.image.ref.name=local",
    ),
    ("comment", "org.opencontainers.image.ref.name=local"),
    ("Labels", {"org.opencontainers.image.title": NAME}),
]


@pytest.mark.parametrize(("key", "value"), NAME_LIKE, ids=[k for k, _ in NAME_LIKE])
def test_name_like_text_in_an_allowed_field_is_plain_text(filt, key, value):
    config = rep_config()
    if key in ("created_by", "comment"):
        config["history"][16][key] = value
    else:
        config["config"][key] = value
    passes(filt, rep_image(config))


# Identity binding on the representative shape.


def test_representative_config_digest_mismatch_is_refused(filt):
    image = rep_image()
    manifest = image.manifest_obj()
    manifest["config"]["digest"] = digest(b"another config")
    image.manifest_extra = {"config": manifest["config"]}
    refused_for(filt(image.archive(), image.id), "identity", "blobs present")


def test_representative_config_size_mismatch_is_refused(filt):
    image = rep_image()
    manifest = image.manifest_obj()
    manifest["config"]["size"] += 1
    image.manifest_extra = {"config": manifest["config"]}
    refused_for(filt(image.archive(), image.id), "identity", "blobs present")


def test_representative_config_bytes_changed_under_its_name_are_refused(filt):
    image = rep_image()
    config = image.config()
    tampered = config.replace(b'"User":"pwuser"', b'"User":"root\\u0000"', 1)
    assert tampered != config
    members = body(image)
    name = ("blobs/sha256/" + digest(config)[7:]).encode()
    i = next(i for i, m in enumerate(members) if m[: len(name)] == name)
    members[i] = member(name.decode(), tampered)
    refused_for(filt(b"".join(members) + EOA, image.id), "digest", "does not match its digest")


def test_representative_config_digest_as_expected_id_is_refused(filt):
    # As for the DV1 shape: the blob named as the ID is read as a manifest, the real
    # manifest as a config, and neither fits its schema.
    image = rep_image()
    refused(filt(image.archive(), digest(image.config())), "schema")


def test_representative_docker_manifest_must_mirror_the_manifest(filt):
    image = rep_image()
    entry = json.loads(image.docker_manifest())[0]
    entry["Layers"] = entry["Layers"][::-1]
    members = body(image)
    members[-2] = member("manifest.json", dumps([entry]), mode=0o644)
    refused_for(filt(b"".join(members) + EOA, image.id), "schema", "Layers differ")


# Existing name refusals still hold on the representative shape.


@pytest.mark.parametrize(
    "change",
    [
        {"index_entry_extra": {"annotations": {"io.containerd.image.name": NAME}}},
        {"index_entry_extra": {"annotations": {"org.opencontainers.image.ref.name": "local"}}},
        {"index_extra": {"annotations": {"org.opencontainers.image.ref.name": "local"}}},
        {"manifest_extra": {"annotations": {"io.containerd.image.name": NAME}}},
        {"repo_tags": ["brandsentinel-sandbox:local"]},
    ],
    ids=["index-containerd-name", "index-ref-name", "index-top", "manifest", "repotags"],
)
def test_name_routes_are_still_refused_on_the_representative_shape(filt, change):
    image = rep_image(**change)
    refused(filt(image.archive(), image.id), "schema")


@pytest.mark.parametrize("key", ["io.containerd.image.name", "org.opencontainers.image.ref.name"])
def test_name_key_label_is_still_refused_on_the_representative_shape(filt, key):
    config = rep_config()
    config["config"]["Labels"][key] = NAME
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", "is a name key")


def test_representative_refusal_at_the_media_type_kills_the_load(filt):
    media_types = list(REP_MEDIA_TYPES)
    media_types[5] = "application/vnd.oci.image.layer.v1.tar+zstd"
    image = rep_image(media_types=media_types)
    run = filt(image.archive(), image.id)
    refused_for(run, "schema", "manifest layer mediaType")
    assert run.report["load_exit"] == -signal.SIGKILL


# Review additions (2026-11-27): parser differentials and the typed tables.


def test_every_allowed_key_of_a_typed_object_has_exactly_one_type():
    # A key added to SCHEMA without a type would fail as an internal error, not a refusal.
    f = filter_module()
    for kind, types in f.TYPES.items():
        required, optional = f.SCHEMA[kind]
        assert set(types) == required | optional, kind


@pytest.mark.parametrize(
    "key",
    ["Wor\u212aingDir", "U\u017fer", "Label\u017f", "created_by\u212a"],
    ids=["kelvin-k", "long-s-User", "long-s-Labels", "kelvin-created_by"],
)
def test_unicode_case_fold_spelling_of_an_allowed_key_is_refused(filt, key):
    # Go's encoding/json folds these onto the allowed keys; the filter matches exact keys only.
    config = rep_config()
    target = config["history"][16] if key.startswith("created_by") else config["config"]
    target[key] = "/"
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", "unknown keys")


def test_case_variant_pair_of_an_allowed_key_is_refused(filt):
    # Go would match "user" onto User too, last one winning.
    config = rep_config()
    config["config"]["user"] = "root"
    image = rep_image(config)
    refused_for(filt(image.archive(), image.id), "schema", "unknown keys ['user']")


def test_escaped_duplicate_of_an_allowed_key_is_refused(filt):
    raw = rep_bytes("config.json")
    old = b'"User":"pwuser"'
    assert old in raw
    image = rep_image(raw_config=raw.replace(old, old + b',"\\u0055ser":"root"', 1))
    refused_for(filt(image.archive(), image.id), "schema", "duplicate JSON key")


@pytest.mark.parametrize(
    "where", [b'"User":"pwuser"', b'"WorkingDir":"/tmp"', b'"Cmd":["/bin/bash"]']
)
def test_invalid_utf8_in_a_new_field_is_refused(filt, where):
    raw = rep_bytes("config.json")
    assert where in raw
    bad = where[:-2] + b"\xff" + where[-2:]
    image = rep_image(raw_config=raw.replace(where, bad, 1))
    refused_for(filt(image.archive(), image.id), "schema", "not valid JSON")


def test_duplicate_media_type_key_with_two_approved_values_is_refused(filt):
    image = rep_image()
    old = f'"mediaType": "{DOCKER_LAYER_MT}"'.encode()
    manifest = image.manifest()
    assert manifest.count(old) == 1
    image.raw_manifest = manifest.replace(old, f'"mediaType": "{LAYER_MT}", '.encode() + old)
    refused_for(filt(image.archive(), image.id), "schema", "duplicate JSON key")


def test_docker_typed_layer_that_is_not_gzip_is_refused(filt):
    image = Image(layers=[b"\x00not gzip"], media_types=[DOCKER_LAYER_MT])
    refused_for(filt(image.archive(), image.id), "content", "neither JSON nor a gzip layer")


def test_docker_typed_layer_whose_sha256_differs_from_its_name_is_refused(filt):
    layer = gz_layer(b"docker-typed")
    image = Image(layers=[gz_layer(b"one"), layer], media_types=[LAYER_MT, DOCKER_LAYER_MT])
    members = body(image)
    name = ("blobs/sha256/" + digest(layer)[7:]).encode()
    i = next(i for i, m in enumerate(members) if m[: len(name)] == name)
    tampered = bytearray(layer)
    tampered[-1] ^= 0xFF
    members[i] = member(name.decode(), bytes(tampered))
    refused_for(filt(b"".join(members) + EOA, image.id), "digest", "does not match its digest")
