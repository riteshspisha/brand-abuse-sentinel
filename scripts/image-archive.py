#!/usr/bin/env python3
"""A saved registry image archive is the pinned image (B7 U13, offline build inputs).

    python3 -I scripts/image-archive.py verify <archive> <name:tag@sha256:...>   offline
    python3 -I scripts/image-archive.py load   <archive> <name:tag@sha256:...>   verify, then load

The archive is `docker save <name:tag>` of an image pulled by digest on the bound engine (Docker
29, containerd image store). A save by `name@digest` writes no name, so a `FROM name:tag@digest`
would not resolve after loading it. Identity is content addressing from the pin, never the
archive's own hash (recorded only as integrity at rest):

- members: only oci-layout, index.json, manifest.json, blobs/, blobs/sha256/ and
  blobs/sha256/<64 hex> files; regular files and directories, each once; bounded count, sizes;
- every blob hashes to its name, and every descriptor's size is its blob's length;
- index.json names exactly one descriptor: the pinned digest, an image index or manifest, named
  (io.containerd.image.name) as the reference's tag, fully qualified;
- the pinned index holds exactly one linux/amd64 image manifest (no variant, not an
  attestation); it, its config and every layer are present, with accepted media types, and the
  config says linux/amd64 with one diff ID per layer;
- any other manifest present (an attestation the engine saved with it) is complete, and no
  blob is present that the pinned index does not reach;
- manifest.json, if present, names exactly that config and those layers, in order, and no
  other image.

This is a separate schema from the service account's stream filter (production image loads,
B7 U13a); the two share nothing, so neither constrains the other.

load opens the archive once (no link, no write permission), verifies that open file, and
streams the same file to `docker load`; the file's identity (device, inode, size, change and
modification times) must not change before or during the load. This refuses a substituted path
and a detected in-place change; it does not make the file immutable against its owner (see the
runbook). The caller then checks that the reference resolves to the pinned ID.
Exit: 0 ok; 1 refused; 2 usage.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
INDEXES, MANIFESTS = {OCI_INDEX, DOCKER_LIST}, {OCI_MANIFEST, DOCKER_MANIFEST}
CONFIGS = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
}
LAYERS = {
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
}
EMPTY = "application/vnd.oci.empty.v1+json"
IN_TOTO = "application/vnd.in-toto+json"
ATTESTATION = "attestation-manifest"
DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
BLOB = re.compile(r"blobs/sha256/([0-9a-f]{64})")
REFERENCE = re.compile(
    r"(?P<name>(?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)"
    r":(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})@(?P<digest>sha256:[0-9a-f]{64})"
)
MAX_MEMBERS = 4096
MAX_ENTRIES = 64
MAX_LAYERS = 256
JSON_CAP = 4 * 1024 * 1024
KEEP_CAP = 64 * 1024 * 1024
ARCHIVE_CAP = 32 * 1024 * 1024 * 1024
LOAD_TIMEOUT = 1800
EXT_HEADER_CAP = 64 * 1024  # a PAX or GNU long-name header's body, read whole by tarfile
TRAILER_MIN = 2 * tarfile.BLOCKSIZE  # the end-of-archive marker: two zero blocks
TRAILER_MAX = TRAILER_MIN + tarfile.RECORDSIZE  # plus at most one record of zero padding


class Refused(Exception):
    pass


def reference(ref):
    """(registry, path, tag, digest) of `name:tag@sha256:...`, normalized as the engine names it."""
    m = REFERENCE.fullmatch(ref)
    if not m:
        raise Refused(f"not a name:tag@sha256 reference: {ref[:120]}")
    first, _, rest = m["name"].partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = "docker.io", m["name"]
    if registry == "docker.io" and "/" not in path:
        path = f"library/{path}"
    return registry, path, m["tag"], m["digest"]


def names(ref):
    """(full name the engine records, the familiar name `docker save` writes to RepoTags)."""
    registry, path, tag, _ = reference(ref)
    full = f"{registry}/{path}:{tag}"
    if registry != "docker.io":
        return full, full
    return full, f"{path.removeprefix('library/')}:{tag}"


def strict_json(data, what):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise Refused(f"{what}: duplicate JSON key")
        return dict(items)

    def constant(c):
        raise Refused(f"{what}: {c} is not JSON")

    try:
        return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise Refused(f"{what}: not JSON ({type(exc).__name__})") from None


class _Hashing:
    """A read-only file wrapper that hashes every byte read, for the archive's own sha256."""

    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0
        self.end = 0  # one past the last non-zero byte read

    def read(self, size=-1):
        data = self.f.read(size)
        self.h.update(data)
        nonzero = len(data.rstrip(b"\0"))
        if nonzero:
            self.end = self.n + nonzero
        self.n += len(data)
        if self.n > ARCHIVE_CAP:
            raise Refused("the archive is larger than the cap")
        return data


EXTENDED = (
    tarfile.XHDTYPE,
    tarfile.XGLTYPE,
    tarfile.SOLARIS_XHDTYPE,
    tarfile.GNUTYPE_LONGNAME,
    tarfile.GNUTYPE_LONGLINK,
)


class _Bounded(tarfile.TarInfo):
    """tarfile reads a PAX or GNU long-name header's whole body into memory before any check
    of ours: refuse one larger than EXT_HEADER_CAP first. (The Go writer behind docker save
    emits none for names and sizes like these; this bounds a hostile archive.)"""

    def _proc_member(self, tarfile_):
        if self.type == tarfile.GNUTYPE_SPARSE:  # its extension blocks are read before any check
            raise Refused("a sparse tar member is not accepted")
        if self.type in EXTENDED and self.size > EXT_HEADER_CAP:
            raise Refused("an extended tar header is larger than the cap")
        return super()._proc_member(tarfile_)


def _read_members(f):
    """One pass: {blob hex: (sha256, size)}, {name: bytes} kept for small members."""
    blobs, kept, seen, total = {}, {}, set(), 0
    if not callable(getattr(tarfile.TarInfo, "_proc_member", None)):
        # The header caps hook a tarfile internal; without it they would silently not apply.
        raise Refused("this Python's tarfile lacks the hook the header caps need")
    stream = _Hashing(f)
    try:
        with tarfile.open(fileobj=stream, mode="r|", tarinfo=_Bounded) as t:
            for m in t:
                if len(seen) >= MAX_MEMBERS:
                    raise Refused("too many archive members")
                name = m.name.rstrip("/") if m.isdir() else m.name
                if name in seen:
                    raise Refused(f"repeated member {name[:80]}")
                seen.add(name)
                if m.isdir():
                    if name not in ("blobs", "blobs/sha256"):
                        raise Refused(f"unexpected directory {name[:80]}")
                    continue
                if not m.isreg() or m.issparse():
                    raise Refused(f"member {name[:80]} is not a regular file")
                b = BLOB.fullmatch(name)
                if not b and name not in ("oci-layout", "index.json", "manifest.json"):
                    raise Refused(f"unexpected member {name[:80]}")
                if not b and m.size > JSON_CAP:
                    raise Refused(f"{name} is larger than the cap")
                keep = m.size <= JSON_CAP and total + m.size <= KEEP_CAP
                if not b and not keep:
                    raise Refused(f"{name}: the retained metadata is larger than the cap")
                h, data, src = hashlib.sha256(), [], t.extractfile(m)
                while block := src.read(1 << 20):
                    h.update(block)
                    if keep:
                        data.append(block)
                if keep:
                    total += m.size
                    kept[name] = b"".join(data)
                if b:
                    blobs[b.group(1)] = (h.hexdigest(), m.size)
            members_end = t.offset  # the first block after the last member's padded data
            while stream.read(1 << 20):
                pass
    except (tarfile.TarError, RecursionError) as exc:  # a long chain of extended headers recurses
        raise Refused(f"not a readable tar archive ({type(exc).__name__})") from None
    # After the members: only the end-of-archive marker and bounded zero padding. Appended
    # bytes, a second (concatenated) archive or a missing marker are not the archive docker
    # save writes, whatever an engine's tar reader would make of them.
    trailer = stream.n - members_end
    if stream.end > members_end:
        raise Refused("data follows the end of the archive")
    if not TRAILER_MIN <= trailer <= TRAILER_MAX or stream.n % tarfile.BLOCKSIZE:
        raise Refused(f"the archive does not end with its end-of-archive marker ({trailer} bytes)")
    return blobs, kept, stream.h.hexdigest(), stream.n


def _digest(desc, what):
    m = DIGEST.fullmatch(str(desc.get("digest", "")))
    if not m or not isinstance(desc.get("size"), int) or desc["size"] < 0:
        raise Refused(f"{what}: not a sha256 descriptor with a size")
    return m.group(1)


def _keys(obj, allowed, what, required=()):
    if not isinstance(obj, dict):
        raise Refused(f"{what}: not an object")
    if set(obj) - set(allowed) or set(required) - set(obj):
        raise Refused(f"{what}: unexpected or missing fields")


class _Archive:
    def __init__(self, blobs, kept):
        self.blobs, self.kept = blobs, kept

    def present(self, hexd):
        return hexd in self.blobs

    def need(self, desc, what):
        hexd = _digest(desc, what)
        if hexd not in self.blobs:
            raise Refused(f"{what} {hexd[:12]} is not in the archive")
        if self.blobs[hexd][1] != desc["size"]:
            raise Refused(f"{what} {hexd[:12]}: its size differs from the descriptor")
        return hexd

    def json(self, hexd, what):
        data = self.kept.get(f"blobs/sha256/{hexd}")
        if data is None:
            raise Refused(f"{what} {hexd[:12]} is larger than the cap")
        return strict_json(data, what)


def _image_manifest(a, desc, media):
    """Check an image manifest and its config; return (config hex, [layer hex])."""
    hexd = a.need(desc, "the linux/amd64 manifest")
    man = a.json(hexd, "the linux/amd64 manifest")
    _keys(
        man,
        ("schemaVersion", "mediaType", "config", "layers", "annotations"),
        "the manifest",
        ("schemaVersion", "config", "layers"),
    )
    if man["schemaVersion"] != 2 or man.get("mediaType", media) != media:
        raise Refused("the manifest's schema or media type differs from its descriptor")
    cfg = man["config"]
    _keys(
        cfg, ("mediaType", "digest", "size", "annotations"), "the config descriptor", ("mediaType",)
    )
    if cfg["mediaType"] not in CONFIGS:
        raise Refused(f"config media type {str(cfg['mediaType'])[:80]} is not accepted")
    layers = man["layers"]
    if not isinstance(layers, list) or not 1 <= len(layers) <= MAX_LAYERS:
        raise Refused("the manifest's layer list is empty or too long")
    for i, layer in enumerate(layers):
        _keys(layer, ("mediaType", "digest", "size", "annotations"), f"layer {i}", ("mediaType",))
        if layer["mediaType"] not in LAYERS:
            raise Refused(f"layer {i} media type {str(layer['mediaType'])[:80]} is not accepted")
    config_hex = a.need(cfg, "the config")
    layer_hex = [a.need(x, f"layer {i}") for i, x in enumerate(layers)]
    config = a.json(config_hex, "the config")
    if (
        not isinstance(config, dict)
        or (config.get("os"), config.get("architecture")) != ("linux", "amd64")
        or config.get("variant")
    ):
        raise Refused("the config is not linux/amd64")
    rootfs = config.get("rootfs")
    rootfs = rootfs if isinstance(rootfs, dict) else {}
    diff_ids = rootfs.get("diff_ids")
    if (
        rootfs.get("type") != "layers"
        or not isinstance(diff_ids, list)
        or len(diff_ids) != len(layers)
    ):
        raise Refused("the config's diff IDs do not match the layers")
    return hexd, config_hex, layer_hex


def _attestation(a, desc, subjects):
    hexd = a.need(desc, "an attestation manifest")
    man = a.json(hexd, "an attestation manifest")
    fields = (
        "schemaVersion",
        "mediaType",
        "artifactType",
        "config",
        "layers",
        "subject",
        "annotations",
    )
    _keys(man, fields, "an attestation manifest", ("schemaVersion", "config", "layers"))
    ref = (desc.get("annotations") or {}).get("vnd.docker.reference.digest")
    if ref not in subjects:
        raise Refused("an attestation refers to no manifest of the pinned index")
    cfg = man["config"]
    _keys(cfg, ("mediaType", "digest", "size", "data"), "an attestation config", ("mediaType",))
    if cfg["mediaType"] != EMPTY:
        raise Refused("an attestation's config is not the empty descriptor")
    reached = [a.need(cfg, "an attestation config")]
    for x in man["layers"] if isinstance(man["layers"], list) else [None]:
        _keys(
            x,
            ("mediaType", "digest", "size", "annotations"),
            "an attestation layer",
            ("mediaType",),
        )
        if x["mediaType"] != IN_TOTO:
            raise Refused("an attestation layer is not an in-toto statement")
        reached.append(a.need(x, "an attestation layer"))
    return [hexd, *reached]


def verify_file(f, ref):
    """Verify the archive read from file object `f` against `ref`; return the report."""
    full, familiar = names(ref)
    registry, path, tag, pinned = reference(ref)
    blobs, kept, archive_sha, size = _read_members(f)
    for hexd, (h, _) in blobs.items():
        if h != hexd:
            raise Refused(f"blob {hexd[:12]} does not hash to its name")
    for required in ("oci-layout", "index.json"):
        if required not in kept:
            raise Refused(f"{required} is missing (or the archive is truncated)")
    if strict_json(kept["oci-layout"], "oci-layout") != {"imageLayoutVersion": "1.0.0"}:
        raise Refused("oci-layout is not version 1.0.0")
    index = strict_json(kept["index.json"], "index.json")
    _keys(
        index,
        ("schemaVersion", "mediaType", "manifests"),
        "index.json",
        ("schemaVersion", "manifests"),
    )
    if index["schemaVersion"] != 2 or index.get("mediaType", OCI_INDEX) != OCI_INDEX:
        raise Refused("index.json is not an OCI image index")
    if not isinstance(index["manifests"], list) or len(index["manifests"]) != 1:
        raise Refused("index.json does not name exactly one image")
    top = index["manifests"][0]
    _keys(
        top,
        ("mediaType", "digest", "size", "annotations"),
        "the index.json descriptor",
        ("mediaType", "annotations"),
    )
    if f"sha256:{_digest(top, 'the index.json descriptor')}" != pinned:
        raise Refused(f"index.json names {str(top['digest'])[:80]}, not the pinned {pinned}")
    ann = top["annotations"]
    allowed = {
        "io.containerd.image.name",
        "org.opencontainers.image.ref.name",
        f"containerd.io/distribution.source.{registry}",
    }
    if (
        not isinstance(ann, dict)
        or set(ann) - allowed
        or not all(isinstance(v, str) for v in ann.values())
    ):
        raise Refused("the index.json descriptor has unexpected annotations")
    if ann.get("io.containerd.image.name") != full:
        raise Refused(
            f"the archive names {str(ann.get('io.containerd.image.name'))[:120]!r}, not {full!r}"
        )
    if (
        ann.get("org.opencontainers.image.ref.name", tag) != tag
        or ann.get(f"containerd.io/distribution.source.{registry}", path) != path
    ):
        raise Refused("the index.json descriptor's tag or source differs from the reference")
    a = _Archive(blobs, kept)
    pinned_hex = a.need(top, "the pinned image")
    media = top["mediaType"]
    reached = {pinned_hex}
    if media in INDEXES:
        idx = a.json(pinned_hex, "the pinned index")
        _keys(
            idx,
            ("schemaVersion", "mediaType", "manifests", "annotations"),
            "the pinned index",
            ("schemaVersion", "manifests"),
        )
        if idx["schemaVersion"] != 2 or idx.get("mediaType", media) != media:
            raise Refused("the pinned index's media type differs from its descriptor")
        entries = idx["manifests"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
            raise Refused("the pinned index's manifest list is empty or too long")
        images, attestations = [], []
        for i, e in enumerate(entries):
            fields = ("mediaType", "digest", "size", "platform", "annotations", "artifactType")
            _keys(e, fields, f"index entry {i}", ("mediaType", "platform"))
            _digest(e, f"index entry {i}")
            if e["mediaType"] not in MANIFESTS:
                raise Refused(f"index entry {i} is not an image manifest")
            note = e.get("annotations") or {}
            kind = note.get("vnd.docker.reference.type") if isinstance(note, dict) else None
            p = e["platform"] if isinstance(e["platform"], dict) else {}
            if kind == ATTESTATION:
                attestations.append(e)
            elif kind is None and (p.get("os"), p.get("architecture"), p.get("variant", "")) == (
                "linux",
                "amd64",
                "",
            ):
                images.append(e)
            elif kind is not None:
                raise Refused(f"index entry {i} has an unknown reference type")
        if len(images) != 1:
            raise Refused(
                f"the pinned index has {len(images)} linux/amd64 image manifests, not exactly one"
            )
        amd64 = images[0]
        man_hex, config_hex, layer_hex = _image_manifest(a, amd64, amd64["mediaType"])
        reached |= {man_hex, config_hex, *layer_hex}
        subjects = {x["digest"] for x in entries if x not in attestations}
        for e in attestations:
            if a.present(_digest(e, "an attestation entry")):
                reached |= set(_attestation(a, e, subjects))
        for e in entries:  # another platform's manifest, if saved, must be complete too
            hexd = _digest(e, "an index entry")
            if a.present(hexd) and hexd not in reached:
                raise Refused(f"manifest {hexd[:12]} of another platform is in the archive")
    elif media in MANIFESTS:
        man_hex, config_hex, layer_hex = _image_manifest(a, top, media)
        reached |= {config_hex, *layer_hex}
    else:
        raise Refused(f"the pinned image's media type {str(media)[:80]} is not accepted")
    extra = set(blobs) - reached
    if extra:
        raise Refused(
            f"{len(extra)} blob(s) not reached from the pinned image, e.g. {sorted(extra)[0][:12]}"
        )
    if "manifest.json" in kept:
        dm = strict_json(kept["manifest.json"], "manifest.json")
        if not isinstance(dm, list) or len(dm) != 1:
            raise Refused("manifest.json does not name exactly one image")
        _keys(dm[0], ("Config", "RepoTags", "Layers"), "manifest.json", ("Config", "Layers"))
        if dm[0]["Config"] != f"blobs/sha256/{config_hex}" or dm[0]["Layers"] != [
            f"blobs/sha256/{x}" for x in layer_hex
        ]:
            raise Refused("manifest.json names another config or other layers")
        if dm[0].get("RepoTags") not in (None, [familiar], [full]):
            raise Refused(
                f"manifest.json names {str(dm[0].get('RepoTags'))[:120]}, not {familiar!r}"
            )
    return {
        "reference": ref,
        "name": full,
        "pinned": pinned,
        "platform_manifest": f"sha256:{man_hex}",
        "config": f"sha256:{config_hex}",
        "layers": len(layer_hex),
        "blobs": len(blobs),
        "archive_sha256": archive_sha,
        "archive_bytes": size,
        "verdict": "PASS",
    }


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def open_archive(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if st.st_mode & 0o170000 != 0o100000:
        os.close(fd)
        raise Refused(f"{path} is not a regular file")
    if st.st_mode & 0o222:
        os.close(fd)
        raise Refused(f"{path} is writable: publish it read-only before use")
    return fd, _identity(st)


def verify_path(path, ref):
    fd, _ = open_archive(path)
    with os.fdopen(fd, "rb") as f:
        return verify_file(f, ref)


def load(path, ref, docker="docker"):
    fd, before = open_archive(path)
    try:
        with open(fd, "rb", closefd=False) as f:
            report = verify_file(f, ref)
        if _identity(os.fstat(fd)) != before:
            raise Refused("the archive changed while it was verified")
        os.lseek(fd, 0, os.SEEK_SET)
        load_cmd = [docker, "load"]
        try:
            done = subprocess.run(  # noqa: S603
                load_cmd,
                stdin=fd,
                capture_output=True,
                text=True,
                check=False,
                timeout=LOAD_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            raise Refused("docker load timed out: the engine's state is unknown") from None
        if _identity(os.fstat(fd)) != before:
            loaded = " ".join(done.stdout.split())[-300:]
            raise Refused(
                "the archive changed during the load: the engine may hold unverified content"
                f" (remove what it reported: {loaded or 'nothing reported'})"
            )
        if done.returncode != 0:
            raise Refused(f"docker load failed: {' '.join(done.stderr.split())[-300:]}")
        report["loaded"] = done.stdout.strip()[-200:]
        return report
    finally:
        os.close(fd)


def main(argv):
    if len(argv) != 3 or argv[0] not in ("verify", "load"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        report = (verify_path if argv[0] == "verify" else load)(argv[1], argv[2])
    except (Refused, OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
        # A malformed shape the schema did not name is a refusal, never a crash.
        print(f"refusing: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
