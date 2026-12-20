"""G1 stream filter: forward a `docker save <ID>` archive to `docker load` only if it can
name nothing (B7 plan, "The G1 stream filter"; KTD12, invariant I-IMG).

    docker --host <developer daemon> save <ID> | \\
      <M8 prefix>/venv/bin/python -I -B stream_filter.py --expect-id <ID> \\
        --docker /usr/bin/docker --host unix://$XDG_RUNTIME_DIR/docker.sock
    ... | python -I -B stream_filter.py --expect-id <ID> --dry-run    # U3: no Docker at all

Standard library only. It reads the archive from stdin and owns the load: it starts
`<docker> --host <host> load` as its child and is the only writer of the child's stdin.

The accepted archive is exactly the layout U15 recorded for `docker save <ID>` on the
containerd image store (DV1, DV8): ustar headers as Go's archive/tar writes them, the
directories `blobs/` and `blobs/sha256/`, the blobs, then `index.json`, `manifest.json`
and `oci-layout`, then two zero blocks and the end of input. Anything else is refused:
other member types (links, devices, PAX, GNU), other paths, duplicate members, other
header encodings, unknown JSON keys (exact case), any `annotations`, non-empty
`RepoTags`, and a manifest whose digest is not the expected ID (under the containerd
store the image ID is the manifest digest, U15 constraint 1). The metadata shapes are
U15's plus those of the representative sandbox-image build (Phase C, 2026-11-27): the
configuration keys Cmd, Env, User and WorkingDir, history entries' created_by and
empty_layer, and the Docker gzip layer media type beside the OCI one.

How a refusal stays safe (U15 constraint 3, DV3):
- `index.json`, the only member DV8 found the daemon reads names from, and everything
  after it, are withheld until the whole archive has been read and validated. A refusal
  at any point, including at the last member, leaves the daemon a stream with no
  `index.json`.
- Each layer's last chunk is withheld until its sha256 matches its name.
- On any refusal, failure, signal (TERM, INT, HUP) or the --timeout deadline (the
  whole run, streaming included), the child is killed with SIGKILL before its stdin is
  closed, so a handled exit never ends the stream cleanly. The first signal ignores all
  later ones. If this process is itself killed outright, the kernel closes the pipe
  before the child's parent-death SIGKILL arrives, so the child may see an end of input:
  the withholding above is what keeps a name out in that case.

Pass: the filter accepted the archive, forwarded it byte-for-byte, the child exited 0,
and its stdout is exactly one line, `Loaded image ID: <expected ID>`.

Prints one JSON report line on stdout; untrusted bytes are escaped. Exit codes:
0 pass (or dry-run pass); 2 usage; 3 archive refused; 4 load failed or timed out;
5 interrupted; 6 any other error (named by its exception type only). Every non-zero
exit kills the load. `index_sent` in the report is false only if no byte of index.json
was ever written to the child; once it is true, any failure (exit 4, 5 or 6) may still
leave the validated image loaded by ID, without a name.

This is a proposed control. Offline tests show its own behaviour; acceptance needs U13's
real-daemon filter acceptance test and U3's dry run on the release stream.
"""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading

EXIT_PASS, EXIT_USAGE, EXIT_REFUSED, EXIT_LOAD_FAILED, EXIT_INTERRUPTED, EXIT_ERROR = (
    0,
    2,
    3,
    4,
    5,
    6,
)

BLOCK = 512
CHUNK = 64 * 1024
MAX_MEMBERS = 4096
MAX_TOTAL = 16 * 1024**3  # input bytes; the M8 image's archive is about 1.2 GB
MAX_JSON_BLOB = 1024 * 1024  # any blob whose content starts with "{"
MAX_INDEX = MAX_DOCKER_MANIFEST = 64 * 1024
MAX_LAYOUT = 1024
MAX_CHILD_OUTPUT = 64 * 1024
REPORT_TEXT = 512
DEFAULT_TIMEOUT = 3600  # seconds for the whole run, streaming and load
MAX_TIMEOUT = 7 * 24 * 3600

HEX64 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
INDEX_MT = "application/vnd.oci.image.index.v1+json"
MANIFEST_MT = "application/vnd.oci.image.manifest.v1+json"
CONFIG_MT = "application/vnd.oci.image.config.v1+json"
# Exactly the two layer media types of the representative build: the legacy builder
# wrote its `COPY dir:` layer with the Docker type and the others with the OCI type.
LAYER_MTS = frozenset(
    {
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
    }
)
# DV8: the two keys the daemon honoured as names. Refused anywhere they could appear.
NAME_KEYS = frozenset({"io.containerd.image.name", "org.opencontainers.image.ref.name"})

# Every accepted JSON object, as {kind: (required keys, optional keys)}, exactly as U15
# recorded `docker save <ID>` (DV1, DV8) and as the representative build showed (Phase C,
# owner decision of 2026-11-27: config Cmd, Env, User, WorkingDir; history created_by,
# empty_layer). Keys are exact-case; any other key is refused, and each value has one
# exact type (TYPES). Widening an entry needs a recorded shape and the owner's decision,
# never the implementer's.
SCHEMA: dict[str, tuple[frozenset, frozenset]] = {
    "oci-layout": (frozenset({"imageLayoutVersion"}), frozenset()),
    "index.json": (frozenset({"schemaVersion", "mediaType", "manifests"}), frozenset()),
    "descriptor": (frozenset({"mediaType", "digest", "size"}), frozenset()),
    "manifest": (frozenset({"schemaVersion", "mediaType", "config", "layers"}), frozenset()),
    "config": (
        frozenset({"architecture", "os", "rootfs"}),
        frozenset({"created", "history", "config"}),
    ),
    "config rootfs": (frozenset({"type", "diff_ids"}), frozenset()),
    "config history entry": (
        frozenset(),
        frozenset({"created", "comment", "created_by", "empty_layer"}),
    ),
    "config config": (frozenset(), frozenset({"Labels", "Cmd", "Env", "User", "WorkingDir"})),
    "manifest.json entry": (frozenset({"Config", "Layers"}), frozenset({"RepoTags"})),
}
# The fixed values those objects must carry (and descriptors' mediaType, per role above).
LAYOUT_VERSION, SCHEMA_VERSION = "1.0.0", 2
ARCHITECTURE, OS, ROOTFS_TYPE = "amd64", "linux", "layers"
TRAILER = ("index.json", "manifest.json", "oci-layout")
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


class Usage(Exception):
    pass


class Refused(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


class LoadFailed(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


class Interrupted(Exception):
    pass


def safe(value: object, limit: int = REPORT_TEXT) -> str:
    """Untrusted bytes or text as printable ASCII, bounded."""
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    elif not isinstance(value, str):
        value = repr(value)  # never iterate a container: escape its text, character by character
    text = "".join(c if " " <= c <= "~" and c != "\\" else f"\\x{ord(c):02x}" for c in value)
    return text if len(text) <= limit else text[:limit] + "..."


# --- tar headers -----------------------------------------------------------------------


def _octal(field: bytes, what: str) -> int:
    # Go's archive/tar writes ustar numbers as zero-padded octal digits and one NUL.
    digits = field[:-1]
    if field[-1:] != b"\0" or not digits or any(c not in b"01234567" for c in digits):
        raise Refused("header", f"{what} field is not plain octal: {safe(field)}")
    return int(digits, 8)


def _zero(field: bytes, what: str) -> None:
    if any(field):
        raise Refused("header", f"{what} field is not empty")


def parse_header(block: bytes) -> tuple[str, bytes, int]:
    """(name, typeflag, size) of a ustar header, in exactly DV1's encoding."""
    stored = block[148:156]
    if len(stored) != 8 or stored[6:] != b"\0 " or any(c not in b"01234567" for c in stored[:6]):
        raise Refused("header", f"checksum field format: {safe(stored)}")
    if int(stored[:6], 8) != sum(block[:148]) + 8 * 32 + sum(block[156:]):
        raise Refused("header", "checksum mismatch")
    if block[257:265] != b"ustar\x0000":
        raise Refused("header", f"not a ustar header: {safe(block[257:265])}")
    typeflag = block[156:157]
    if typeflag not in (b"0", b"5"):
        raise Refused("type", f"member type {safe(typeflag)} is not a file or directory")
    raw_name, _, rest = block[0:100].partition(b"\0")
    if any(rest):
        raise Refused("header", f"bytes after the end of the name: {safe(block[0:100])}")
    for start, end, what in (
        (157, 257, "linkname"),
        (265, 329, "uname/gname"),
        (345, 512, "prefix"),
    ):
        _zero(block[start:end], what)
    for start, end, what in ((100, 108, "mode"), (108, 116, "uid"), (116, 124, "gid")):
        _octal(block[start:end], what)
    _octal(block[136:148], "mtime")
    if _octal(block[329:337], "devmajor") or _octal(block[337:345], "devminor"):
        raise Refused("header", "device numbers are set")
    size = _octal(block[124:136], "size")
    try:
        name = raw_name.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("path", f"path is not ASCII: {safe(raw_name)}") from None
    return name, typeflag, size


def classify(name: str, typeflag: bytes) -> str:
    """The DV1 member kind of a path, or a refusal."""
    if typeflag == b"5" and name in ("blobs/", "blobs/sha256/"):
        return name
    if typeflag == b"0":
        if name in TRAILER:
            return name
        if name.startswith("blobs/sha256/") and HEX64.fullmatch(name[13:]):
            return "blob"
    raise Refused("path", f"path outside the recorded layout: {safe(name)}")


# --- JSON with exact schemas -------------------------------------------------------------


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise Refused("schema", f"duplicate JSON key {safe(key)}")
        out[key] = value
    return out


def _no_constant(name: str) -> None:
    raise Refused("schema", f"non-standard JSON constant {name}")


def _check_strings(value: object) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any("\ud800" <= c <= "\udfff" for c in item):
                raise Refused("schema", "JSON string with a lone surrogate")
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def load_json(data: bytes, what: str) -> object:
    try:
        text = data.decode("utf-8")
        if text.startswith("﻿"):
            raise Refused("schema", f"{what}: byte order mark")
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except Refused:
        raise
    except (ValueError, RecursionError) as exc:
        raise Refused("schema", f"{what}: not valid JSON ({type(exc).__name__})") from None
    _check_strings(value)
    return value


def _obj(value: object, kind: str, what: str | None = None) -> dict:
    """`value` as an object of the SCHEMA kind `kind`, or a refusal."""
    what = what or kind
    required, optional = SCHEMA[kind]
    if not isinstance(value, dict):
        raise Refused("schema", f"{what}: not an object")
    keys = set(value)
    if not required <= keys or not keys <= required | optional:
        unknown = sorted(keys - required - optional)
        missing = sorted(required - keys)
        raise Refused("schema", f"{what}: unknown keys {safe(unknown)}, missing {missing}")
    return value


def _eq(value: object, expected: object, what: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise Refused("schema", f"{what}: {safe(repr(value))} is not {expected!r}")


def _int(value: object, what: str) -> int:
    if type(value) is not int or value < 0:
        raise Refused("schema", f"{what}: not a non-negative integer")
    return value


def _digest(value: object, what: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise Refused("schema", f"{what}: not a sha256 digest: {safe(repr(value))}")
    return value


def _str(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise Refused("schema", f"{what}: not a string")
    return value


def _list(value: object, what: str, *, nonempty: bool = False) -> list:
    if not isinstance(value, list) or (nonempty and not value):
        raise Refused("schema", f"{what}: not a{' non-empty' if nonempty else ''} list")
    return value


def _bool(value: object, what: str) -> bool:
    if type(value) is not bool:
        raise Refused("schema", f"{what}: not a boolean")
    return value


def _strings(value: object, what: str) -> list:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise Refused("schema", f"{what}: not a list of strings")
    return value


def _labels(value: object, what: str) -> dict:
    if not isinstance(value, dict):
        raise Refused("schema", f"{what}: not an object")
    for key, item in value.items():
        if key in NAME_KEYS:
            raise Refused("schema", f"config label {safe(key)} is a name key")
        _str(item, f"{what} value")
    return value


# The one type of each value in the two objects whose keys vary (SCHEMA above).
TYPES = {
    "config history entry": {
        "created": _str,
        "comment": _str,
        "created_by": _str,
        "empty_layer": _bool,
    },
    "config config": {
        "Labels": _labels,
        "Cmd": _strings,
        "Env": _strings,
        "User": _str,
        "WorkingDir": _str,
    },
}


def _typed(value: object, kind: str, what: str) -> dict:
    """`value` as an object of `kind`, each value of its one type in TYPES."""
    obj = _obj(value, kind, what)
    for key, item in obj.items():
        TYPES[kind][key](item, f"{what} {key}")
    return obj


def descriptor(value: object, what: str, media_types: frozenset[str]) -> tuple[str, int]:
    obj = _obj(value, "descriptor", what)
    media_type = obj["mediaType"]
    if not isinstance(media_type, str) or media_type not in media_types:
        allowed = " or ".join(sorted(media_types))
        raise Refused("schema", f"{what} mediaType: {safe(repr(media_type))} is not {allowed}")
    return _digest(obj["digest"], f"{what} digest"), _int(obj["size"], f"{what} size")


def parse_manifest(data: bytes) -> tuple[tuple[str, int], list[tuple[str, int]]]:
    obj = _obj(load_json(data, "manifest"), "manifest")
    _eq(obj["schemaVersion"], SCHEMA_VERSION, "manifest schemaVersion")
    _eq(obj["mediaType"], MANIFEST_MT, "manifest mediaType")
    config = descriptor(obj["config"], "manifest config", frozenset({CONFIG_MT}))
    layers = [
        descriptor(d, "manifest layer", LAYER_MTS)
        for d in _list(obj["layers"], "layers", nonempty=True)
    ]
    return config, layers


def parse_config(data: bytes) -> int:
    """Validate an image configuration blob; return its number of diff_ids."""
    obj = _obj(load_json(data, "config"), "config")
    _eq(obj["architecture"], ARCHITECTURE, "config architecture")
    _eq(obj["os"], OS, "config os")
    if "created" in obj:
        _str(obj["created"], "config created")
    rootfs = _obj(obj["rootfs"], "config rootfs")
    _eq(rootfs["type"], ROOTFS_TYPE, "config rootfs type")
    diff_ids = _list(rootfs["diff_ids"], "config diff_ids")
    for item in diff_ids:
        _digest(item, "config diff_id")
    for entry in _list(obj.get("history", []), "config history"):
        _typed(entry, "config history entry", "config history")
    if "config" in obj:
        _typed(obj["config"], "config config", "config config")
    return len(diff_ids)


def parse_index(data: bytes) -> tuple[str, int]:
    obj = _obj(load_json(data, "index.json"), "index.json")
    _eq(obj["schemaVersion"], SCHEMA_VERSION, "index.json schemaVersion")
    _eq(obj["mediaType"], INDEX_MT, "index.json mediaType")
    manifests = _list(obj["manifests"], "index.json manifests")
    if len(manifests) != 1:
        raise Refused("schema", f"index.json names {len(manifests)} manifests, not one")
    return descriptor(manifests[0], "index.json manifest", frozenset({MANIFEST_MT}))


def parse_docker_manifest(data: bytes) -> tuple[str, list[str]]:
    doc = _list(load_json(data, "manifest.json"), "manifest.json")
    if len(doc) != 1:
        raise Refused("schema", f"manifest.json has {len(doc)} entries, not one")
    entry = _obj(doc[0], "manifest.json entry")
    tags = entry.get("RepoTags")
    if tags is not None and tags != []:
        raise Refused("schema", f"manifest.json RepoTags is not empty: {safe(repr(tags))}")
    layers = [
        _str(x, "manifest.json layer") for x in _list(entry["Layers"], "manifest.json Layers")
    ]
    return _str(entry["Config"], "manifest.json Config"), layers


def check_layout(data: bytes) -> None:
    obj = _obj(load_json(data, "oci-layout"), "oci-layout")
    _eq(obj["imageLayoutVersion"], LAYOUT_VERSION, "oci-layout imageLayoutVersion")


# --- input and output --------------------------------------------------------------------


class Source:
    """stdin, read with no buffering beyond what is asked for, and hashed."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.count = 0
        self.sha = hashlib.sha256()

    def read(self, n: int, what: str) -> bytes:
        parts, have = [], 0
        while have < n:
            chunk = os.read(self.fd, min(n - have, CHUNK))
            if not chunk:
                raise Refused("truncated", f"input ended inside {what}")
            parts.append(chunk)
            have += len(chunk)
        data = b"".join(parts)
        self.count += n
        if self.count > MAX_TOTAL:
            raise Refused("size", "input exceeds the total size limit")
        self.sha.update(data)
        return data

    def at_eof(self) -> bool:
        return os.read(self.fd, 1) == b""


class Sink:
    """The child's stdin (or nothing, in a dry run); counts and hashes what it sends."""

    def __init__(self, fd: int | None) -> None:
        self.fd = fd
        self.count = 0
        self.sha = hashlib.sha256()
        self.index_sent = False  # True from the first byte of index.json on

    def send(self, data: bytes) -> None:
        self.count += len(data)
        self.sha.update(data)
        view = memoryview(data)
        while self.fd is not None and view:
            try:
                written = os.write(self.fd, view)
            except BrokenPipeError:
                raise LoadFailed("broken_pipe", "docker load stopped reading") from None
            view = view[written:]


class Drain(threading.Thread):
    """Reads a child's output to its end, keeping a bounded prefix."""

    def __init__(self, fd: int) -> None:
        super().__init__(daemon=True)
        self.fd = fd
        self.data = bytearray()
        self.overflow = False
        self.failed = False

    def run(self) -> None:
        while True:
            try:
                chunk = os.read(self.fd, CHUNK)
            except OSError:
                self.failed = True
                return
            if not chunk:
                return
            room = MAX_CHILD_OUTPUT - len(self.data)
            self.data += chunk[:room]
            self.overflow |= len(chunk) > room


# --- the filter --------------------------------------------------------------------------


def _padding(src: Source, size: int, what: str) -> bytes:
    pad = src.read((-size) % BLOCK, what)
    if any(pad):
        raise Refused("header", f"non-zero padding after {safe(what)}")
    return pad


def filter_stream(src: Source, sink: Sink, expected: str) -> None:
    """Validate the archive and forward it; return only if every byte was accepted."""
    expected_hex = expected[7:]
    blobs: dict[str, int] = {}  # hex -> size
    configs: dict[str, int] = {}  # hex -> diff_id count
    manifest = None  # (config descriptor, layer descriptors)
    held: list[bytes] = []  # index.json onward, withheld until the end
    stage = 0  # 0, 1: the directories; 2: blobs; 2 + i: after TRAILER[i - 1]
    members = 0

    while True:
        block = src.read(BLOCK, "a header")
        if not any(block):
            if stage != 2 + len(TRAILER):
                raise Refused("truncated", "end of archive before the recorded members")
            second = src.read(BLOCK, "the end-of-archive marker")
            if any(second):
                raise Refused("trailing", "data after the first end-of-archive block")
            if not src.at_eof():
                raise Refused("trailing", "data after the end-of-archive marker")
            held.append(block + second)
            break
        name, typeflag, size = parse_header(block)
        kind = classify(name, typeflag)
        members += 1
        if members > MAX_MEMBERS:
            raise Refused("size", "too many members")
        what = safe(name)

        if kind in ("blobs/", "blobs/sha256/"):
            if stage != ("blobs/", "blobs/sha256/").index(kind):
                raise Refused("order", f"directory {what} out of the recorded order")
            if size:
                raise Refused("header", f"directory {what} has data")
            sink.send(block)
            stage += 1
            continue

        if kind == "blob":
            if stage != 2:
                raise Refused("order", f"blob {what} outside the blob section")
            hex_name = name[13:]
            if hex_name in blobs:
                raise Refused("duplicate", f"duplicate member {what}")
            if size == 0:
                raise Refused("content", f"empty blob {what}")
            blobs[hex_name] = size
            first = src.read(min(size, BLOCK), what)
            sha = hashlib.sha256(first)
            if first[:1] == b"{":
                if size > MAX_JSON_BLOB:
                    raise Refused("size", f"JSON blob {what} is over {MAX_JSON_BLOB} bytes")
                data = first + src.read(size - len(first), what)
                pad = _padding(src, size, what)
                if hashlib.sha256(data).hexdigest() != hex_name:
                    raise Refused("digest", f"blob {what} does not match its digest")
                if hex_name == expected_hex:
                    manifest = parse_manifest(data)
                else:
                    configs[hex_name] = parse_config(data)
                sink.send(block + data + pad)
                continue
            if first[:2] != b"\x1f\x8b":
                raise Refused("content", f"blob {what} is neither JSON nor a gzip layer")
            if hex_name == expected_hex:
                raise Refused("identity", "the expected manifest is not a JSON manifest")
            # Stream the layer, withholding its last block until the digest matches.
            sink.send(block)
            pending = first
            remaining = size - len(first)
            while remaining:
                chunk = src.read(min(remaining, CHUNK), what)
                remaining -= len(chunk)
                sha.update(chunk)
                sink.send(pending)
                pending = chunk
            if sha.hexdigest() != hex_name:
                raise Refused("digest", f"blob {what} does not match its digest")
            sink.send(pending + _padding(src, size, what))
            continue

        # The trailer: index.json, manifest.json, oci-layout, in that order, withheld.
        position = stage - 2
        if not 0 <= position < len(TRAILER) or TRAILER[position] != kind:
            raise Refused("order", f"{what} out of the recorded order")
        cap = {"index.json": MAX_INDEX, "manifest.json": MAX_DOCKER_MANIFEST}.get(kind, MAX_LAYOUT)
        if size > cap:
            raise Refused("size", f"{what} is over {cap} bytes")
        data = src.read(size, what)
        held.append(block + data + _padding(src, size, what))
        if kind == "index.json":
            _bind_index(data, expected, blobs, configs, manifest)
        elif kind == "manifest.json":
            _bind_docker_manifest(data, manifest)
        else:
            check_layout(data)
        stage += 1

    sink.index_sent = True  # set before the first write: false means index.json never left
    for part in held:
        sink.send(part)


def _bind_index(data: bytes, expected: str, blobs: dict, configs: dict, manifest) -> None:
    """index.json names the expected manifest, which names exactly the blobs present."""
    digest, size = parse_index(data)
    if digest != expected:
        raise Refused("identity", f"index.json names {safe(digest)}, not the expected ID")
    if manifest is None:
        raise Refused("identity", "the archive holds no manifest blob with the expected ID")
    if blobs[expected[7:]] != size:
        raise Refused("identity", "index.json manifest size differs from the blob")
    (config_digest, config_size), layers = manifest
    wanted = {expected[7:]: size, config_digest[7:]: config_size}
    for layer_digest, layer_size in layers:
        if wanted.setdefault(layer_digest[7:], layer_size) != layer_size:
            raise Refused("identity", "one layer digest with two sizes")
    if wanted != blobs:
        raise Refused("identity", "the blobs present are not exactly those the manifest names")
    if set(configs) != {config_digest[7:]}:
        raise Refused("identity", "JSON blobs other than the manifest and its config")
    if configs[config_digest[7:]] != len(layers):
        raise Refused("identity", "config diff_ids do not match the manifest layers")


def _bind_docker_manifest(data: bytes, manifest) -> None:
    config, layers = parse_docker_manifest(data)
    (config_digest, _), descriptors = manifest
    if config != "blobs/sha256/" + config_digest[7:]:
        raise Refused("schema", "manifest.json Config differs from the manifest")
    if layers != ["blobs/sha256/" + d[7:] for d, _ in descriptors]:
        raise Refused("schema", "manifest.json Layers differ from the manifest")


# --- the load child, signals and the report ----------------------------------------------

SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM)
_fired: list[str] = []  # the one signal that ended this run, if any


def quiet() -> None:
    """Stop the deadline and hold off every further signal: cleanup must run to the end.

    Signals are blocked, not re-registered as ignored: CPython raises OSError ("ignored
    due to race condition") when a handler is replaced while its signal is pending. A
    signal already pending reaches _on_signal, which returns once the run is over."""
    _fired.append("")  # unconditionally first: a handler run from here on returns at once
    signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    signal.setitimer(signal.ITIMER_REAL, 0)


def _on_signal(signum: int, _frame: object) -> None:
    # One-shot: the first signal ends the run; every later one, or one arriving after
    # cleanup has begun, returns without raising.
    if _fired:
        return
    name = signal.Signals(signum).name
    _fired.append(name)
    quiet()
    if signum == signal.SIGALRM:
        raise LoadFailed("timeout", "the run did not finish within --timeout")
    raise Interrupted(name)


def start_child(docker: str, host: str, ctx: dict) -> subprocess.Popen:
    import ctypes  # standard library; only needed when a child is started

    libc = ctypes.CDLL(None, use_errno=True)
    parent = os.getpid()

    def in_child() -> None:
        # PR_SET_PDEATHSIG = 1: the child gets SIGKILL when this process dies.
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(127)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)

    ctx["child"] = subprocess.Popen(  # noqa: S603 - fixed argv, absolute executable
        [docker, "--host", host, "load"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(CHILD_ENV),
        close_fds=True,
        bufsize=0,
        preexec_fn=in_child,  # runs before any thread of this process starts
    )
    return ctx["child"]


def kill(child: subprocess.Popen | None) -> None:
    quiet()
    if child is not None and child.poll() is None:
        child.kill()
    if child is not None:
        child.wait()


def finish(child: subprocess.Popen, drains: list[Drain], expected: str) -> str:
    child.stdin.close()  # the clean end of a fully accepted stream
    rc = child.wait()  # bounded by the --timeout deadline
    for drain in drains:
        drain.join(timeout=10)
    out = drains[0]
    if rc != 0:
        raise LoadFailed("load_exit", f"docker load exited {rc}")
    if out.overflow or out.failed or bytes(out.data) != f"Loaded image ID: {expected}\n".encode():
        raise LoadFailed("load_output", "docker load did not report exactly the expected ID")
    return expected


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise Usage(message)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = _Parser(prog="stream_filter.py", add_help=False)
    parser.add_argument("--expect-id", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--docker")
    parser.add_argument("--host")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)
    if not DIGEST.fullmatch(args.expect_id):
        raise Usage("--expect-id must be sha256:<64 lowercase hex digits>")
    if not 0 < args.timeout <= MAX_TIMEOUT:  # also refuses nan and inf
        raise Usage(f"--timeout must be more than 0 and at most {MAX_TIMEOUT} seconds")
    if args.dry_run:
        if args.docker is not None or args.host is not None:
            raise Usage("--dry-run takes no --docker or --host")
        return args
    if args.docker is None or not os.path.isabs(args.docker):
        raise Usage("--docker must be an absolute path (no PATH lookup)")
    if args.host is None or not args.host.startswith("unix:///"):
        raise Usage("--host must be unix:///<absolute socket path>")
    return args


def _printable(text: str) -> str:
    """The report boundary: text every raise site escaped stays as it is; anything else
    is escaped here, so no raise site can put raw untrusted bytes in the report."""
    return text if all(" " <= c <= "~" for c in text) else safe(text)


def emit(report: dict) -> None:
    try:
        print(json.dumps(report, sort_keys=True), flush=True)
        print(
            f"stream-filter: {report['verdict']} {report.get('reason') or ''}".rstrip(),
            file=sys.stderr,
            flush=True,
        )
    except OSError:
        pass  # a closed stdout or stderr changes nothing: the exit code still carries it


def run(argv: list[str], ctx: dict) -> int:
    report = ctx["report"]
    drains: list[Drain] = []
    src = sink = None
    try:
        args = parse_args(argv)
        report["expected_id"] = args.expect_id
        signal.setitimer(signal.ITIMER_REAL, args.timeout)
        src = Source(sys.stdin.fileno())
        if args.dry_run:
            sink = ctx["sink"] = Sink(None)
        else:
            # Signals wait until the child is recorded, so none can leave it unkilled.
            # The drain threads inherit the blocked mask, so every signal reaches the
            # main thread, the one that can stop a blocking read.
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
            try:
                child = start_child(args.docker, args.host, ctx)
                drains = [Drain(child.stdout.fileno()), Drain(child.stderr.fileno())]
                for drain in drains:
                    drain.start()
            finally:
                signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)
            sink = ctx["sink"] = Sink(child.stdin.fileno())
        filter_stream(src, sink, args.expect_id)
        if sink.sha.digest() != src.sha.digest() or sink.count != src.count:
            raise Refused("internal", "forwarded bytes differ from the input")
        if args.dry_run:
            quiet()
            report.update(verdict="dry_run_pass", reason=None)
            code = EXIT_PASS
        else:
            report["loaded_id"] = finish(ctx["child"], drains, args.expect_id)
            quiet()
            report.update(verdict="pass", reason=None)
            code = EXIT_PASS
    except Usage as exc:
        quiet()
        report.update(verdict="usage", reason="usage", detail=_printable(str(exc)))
        code = EXIT_USAGE
    except Refused as exc:
        kill(ctx["child"])
        report.update(verdict="refused", reason=exc.reason, detail=_printable(str(exc)))
        code = EXIT_REFUSED
    except LoadFailed as exc:
        kill(ctx["child"])
        report.update(verdict="load_failed", reason=exc.reason, detail=_printable(str(exc)))
        code = EXIT_LOAD_FAILED
    except Interrupted as exc:
        kill(ctx["child"])
        report.update(verdict="interrupted", reason="signal", detail=_printable(str(exc)))
        code = EXIT_INTERRUPTED
    except Exception as exc:  # fail closed, with a named outcome and a report
        kill(ctx["child"])
        report.update(verdict="error", reason=type(exc).__name__, detail=None)
        code = EXIT_ERROR
    finally:
        kill(ctx["child"])
    child = ctx["child"]
    if child is not None:
        report["load_exit"] = child.returncode
        report["load_stdout"] = safe(bytes(drains[0].data), 4096) if drains else ""
        report["load_stderr"] = safe(bytes(drains[1].data), 4096) if drains else ""
    if src is not None:
        report.update(bytes_in=src.count, sha256_in=src.sha.hexdigest())
    if sink is not None:
        report.update(bytes_forwarded=sink.count, sha256_forwarded=sink.sha.hexdigest())
    report["index_sent"] = sink is not None and sink.index_sent
    return code


def main(argv: list[str]) -> int:
    ctx: dict = {"child": None, "sink": None, "report": {"verdict": None}}
    for signum in SIGNALS:
        signal.signal(signum, _on_signal)
    try:
        code = run(argv, ctx)
    except BaseException as exc:  # a last guard: still kill the load and still report
        kill(ctx["child"])
        if isinstance(exc, LoadFailed):
            verdict, reason, code = "load_failed", exc.reason, EXIT_LOAD_FAILED
        elif isinstance(exc, Interrupted | KeyboardInterrupt):
            verdict, reason, code = "interrupted", "signal", EXIT_INTERRUPTED
        else:
            verdict, reason, code = "error", type(exc).__name__, EXIT_ERROR
        sink = ctx["sink"]
        ctx["report"].update(
            verdict=verdict,
            reason=reason,
            detail=None,
            index_sent=sink is not None and sink.index_sent,
        )
    emit(ctx["report"])
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
