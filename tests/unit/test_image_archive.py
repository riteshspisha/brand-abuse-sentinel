"""scripts/image-archive.py: a saved registry image archive is the pinned image (B7 U13).

The synthetic archives follow the shape the bound engine (Docker 29.10.1, containerd image
store) writes for `docker save <name:tag>` of an image pulled by digest: a one-descriptor
index.json carrying the name, the registry's multi-platform index with attestation entries,
only the linux/amd64 manifest (and its attestation) present, and a Docker-compatible
manifest.json. Identity is content addressing from the pin; every refusal names its reason.
"""

import copy
import hashlib
import importlib.util
import io
import json
import os
import tarfile
import tempfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts" / "image-archive.py"
SPEC = importlib.util.spec_from_file_location("image_archive", SCRIPT)
ia = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ia)

NAME = "nginxinc/nginx-unprivileged"
TAG = "1.30.5-alpine"


def _j(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def _d(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _desc(media, blob, **extra):
    return {"mediaType": media, "digest": _d(blob), "size": len(blob), **extra}


class Image:
    """A mutable description of one saved image; build() writes the archive."""

    def __init__(self, docker_types=False, single=False, registry=None):
        self.docker_types, self.single = docker_types, single
        self.name = f"{registry}/{NAME}" if registry else NAME
        lm = (
            "application/vnd.docker.image.rootfs.diff.tar.gzip"
            if docker_types
            else "application/vnd.oci.image.layer.v1.tar+gzip"
        )
        self.layers = [(lm, b"layer one"), (lm, b"layer two")]
        self.config = {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [_d(b"a"), _d(b"b")]},
        }
        self.config_media = (
            "application/vnd.docker.container.image.v1+json"
            if docker_types
            else "application/vnd.oci.image.config.v1+json"
        )
        self.manifest_media = ia.DOCKER_MANIFEST if docker_types else ia.OCI_MANIFEST
        self.index_media = ia.DOCKER_LIST if docker_types else ia.OCI_INDEX
        self.extra_members: list[tuple[str, bytes]] = []
        self.extra_entries: list[dict] = []
        self.edit = {}  # hooks: name -> callable(obj) -> obj

    def _hook(self, key, obj):
        return self.edit[key](obj) if key in self.edit else obj

    def parts(self):
        config = _j(self._hook("config", copy.deepcopy(self.config)))
        layers = [(m, b) for m, b in self.layers]
        manifest_obj = {
            "schemaVersion": 2,
            "mediaType": self.manifest_media,
            "config": _desc(self.config_media, config),
            "layers": [_desc(m, b) for m, b in layers],
        }
        manifest = _j(self._hook("manifest", manifest_obj))
        blobs = {config: None, manifest: None, **{b: None for _, b in layers}}
        if self.single:
            top_media, top = self.manifest_media, manifest
        else:
            empty = b"{}"
            statement = _j({"_type": "https://in-toto.io/Statement/v0.1"})
            att = _j(
                {
                    "schemaVersion": 2,
                    "mediaType": ia.OCI_MANIFEST,
                    "artifactType": "application/vnd.docker.attestation.manifest.v1+json",
                    "config": _desc(ia.EMPTY, empty, data="e30="),
                    "layers": [_desc(ia.IN_TOTO, statement)],
                    "subject": _desc(self.manifest_media, manifest),
                }
            )
            entries = [
                _desc(
                    self.manifest_media, manifest, platform={"architecture": "amd64", "os": "linux"}
                ),
                {
                    "mediaType": self.manifest_media,
                    "digest": "sha256:" + "1" * 64,
                    "size": 900,
                    "platform": {"architecture": "arm64", "os": "linux"},
                },
                _desc(
                    ia.OCI_MANIFEST,
                    att,
                    platform={"architecture": "unknown", "os": "unknown"},
                    annotations={
                        "vnd.docker.reference.digest": _d(manifest),
                        "vnd.docker.reference.type": "attestation-manifest",
                    },
                ),
                {
                    "mediaType": ia.OCI_MANIFEST,
                    "digest": "sha256:" + "2" * 64,
                    "size": 838,
                    "platform": {"architecture": "unknown", "os": "unknown"},
                    "annotations": {
                        "vnd.docker.reference.digest": "sha256:" + "1" * 64,
                        "vnd.docker.reference.type": "attestation-manifest",
                    },
                },
                *self.extra_entries,
            ]
            index_obj = {"schemaVersion": 2, "mediaType": self.index_media, "manifests": entries}
            top_media, top = self.index_media, _j(self._hook("index", index_obj))
            blobs.update({top: None, att: None, empty: None, statement: None})
        registry = self.name.split("/")[0] if "." in self.name.split("/")[0] else "docker.io"
        path = self.name.split("/", 1)[1] if registry != "docker.io" else self.name
        full = f"{registry}/{path}:{TAG}"
        desc = _desc(
            top_media,
            top,
            annotations={
                f"containerd.io/distribution.source.{registry}": path,
                "io.containerd.image.name": full,
                "org.opencontainers.image.ref.name": TAG,
            },
        )
        index_json = _j(
            self._hook(
                "index.json", {"schemaVersion": 2, "mediaType": ia.OCI_INDEX, "manifests": [desc]}
            )
        )
        repo_tag = f"{self.name}:{TAG}"
        dm = _j(
            self._hook(
                "manifest.json",
                [
                    {
                        "Config": f"blobs/sha256/{_d(config)[7:]}",
                        "RepoTags": [repo_tag],
                        "Layers": [f"blobs/sha256/{_d(b)[7:]}" for _, b in layers],
                    }
                ],
            )
        )
        members = [("blobs/", None), ("blobs/sha256/", None)]
        members += [(f"blobs/sha256/{_d(b)[7:]}", b) for b in blobs]
        members += [
            ("index.json", index_json),
            ("manifest.json", dm),
            ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
        ]
        members += self.extra_members
        return members, f"{self.name}:{TAG}@{_d(top)}"

    def build(self, path: Path, members=None):
        members, ref = self.parts() if members is None else (members, self.parts()[1])
        with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as t:
            for name, data in members:
                if isinstance(data, tarfile.TarInfo):
                    t.addfile(data)
                elif data is None:
                    info = tarfile.TarInfo(name)
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    t.addfile(info)
                else:
                    info = tarfile.TarInfo(name)
                    info.size, info.mode = len(data), 0o644
                    t.addfile(info, io.BytesIO(data))
        path.chmod(0o444)
        return ref


def _verify(tmp_path, image, members=None, ref=None):
    path = tmp_path / "image.tar"
    if path.exists():
        path.chmod(0o644)
        path.unlink()
    built = image.build(path, members)
    return ia.verify_path(str(path), ref or built)


# -- accepted ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "image",
    [Image(), Image(docker_types=True), Image(single=True), Image(registry="mcr.microsoft.com")],
    ids=["oci", "docker-v2", "single-manifest", "other-registry"],
)
def test_a_saved_pinned_image_is_accepted(tmp_path, image):
    report = _verify(tmp_path, image)
    assert report["verdict"] == "PASS" and report["layers"] == 2
    assert (
        report["archive_sha256"]
        == hashlib.sha256((tmp_path / "image.tar").read_bytes()).hexdigest()
    )


def test_other_platforms_listed_but_not_saved_are_accepted(tmp_path):
    # arm64 and its attestation are in the index but not in the archive (only amd64 is required).
    assert _verify(tmp_path, Image())["blobs"] == 8


@pytest.mark.parametrize(
    ("ref", "full", "familiar"),
    [
        ("nginx:1@sha256:" + "a" * 64, "docker.io/library/nginx:1", "nginx:1"),
        (f"{NAME}:{TAG}@sha256:" + "a" * 64, f"docker.io/{NAME}:{TAG}", f"{NAME}:{TAG}"),
        ("docker.io/library/nginx:1@sha256:" + "a" * 64, "docker.io/library/nginx:1", "nginx:1"),
        (
            "mcr.microsoft.com/playwright/python:v1.63.0-noble@sha256:" + "a" * 64,
            "mcr.microsoft.com/playwright/python:v1.63.0-noble",
            "mcr.microsoft.com/playwright/python:v1.63.0-noble",
        ),
        ("localhost:5000/x:1@sha256:" + "a" * 64, "localhost:5000/x:1", "localhost:5000/x:1"),
    ],
)
def test_references_are_named_as_the_engine_names_them(ref, full, familiar):
    assert ia.names(ref) == (full, familiar)


@pytest.mark.parametrize(
    "ref",
    ["nginx@sha256:" + "a" * 64, "nginx:1", "nginx:1@sha256:abc", "Nginx:1@sha256:" + "a" * 64],
)
def test_a_reference_without_tag_and_full_digest_is_refused(ref):
    with pytest.raises(ia.Refused):
        ia.reference(ref)


# -- refused ----------------------------------------------------------------------------------


def _refused(tmp_path, image, match, members=None, ref=None):
    with pytest.raises(ia.Refused, match=match):
        _verify(tmp_path, image, members, ref)


def test_another_pin_is_refused(tmp_path):
    image = Image()
    ref = image.parts()[1][:-64] + "f" * 64
    _refused(tmp_path, image, "not the pinned", ref=ref)


def test_another_tag_is_refused(tmp_path):
    image = Image()
    ref = image.parts()[1].replace(TAG, "1.30.6-alpine")
    _refused(tmp_path, image, "not 'docker.io/.*1.30.6-alpine", ref=ref)


def _edit(image, key, fn):
    image.edit[key] = fn
    return image


@pytest.mark.parametrize(
    ("key", "fn", "match"),
    [
        ("index.json", lambda o: {**o, "manifests": o["manifests"] * 2}, "exactly one image"),
        ("index.json", lambda o: (o["manifests"][0].pop("annotations"), o)[1], "missing fields"),
        (
            "index.json",
            lambda o: (o["manifests"][0]["annotations"].pop("io.containerd.image.name"), o)[1],
            "names 'None'",
        ),
        (
            "index.json",
            lambda o: (
                o["manifests"][0]["annotations"].update(
                    {"io.containerd.image.name": "docker.io/evil/x:1"}
                ),
                o,
            )[1],
            "evil",
        ),
        (
            "index.json",
            lambda o: (o["manifests"][0]["annotations"].update({"x": "y"}), o)[1],
            "unexpected annotations",
        ),
        (
            "index.json",
            lambda o: (
                o["manifests"][0]["annotations"].update(
                    {"org.opencontainers.image.ref.name": "latest"}
                ),
                o,
            )[1],
            "tag or source",
        ),
        (
            "index.json",
            lambda o: (o["manifests"][0].update({"size": o["manifests"][0]["size"] + 1}), o)[1],
            "size differs",
        ),
        (
            "index",
            lambda o: (o["manifests"].append(copy.deepcopy(o["manifests"][0])), o)[1],
            "2 linux/amd64",
        ),
        (
            "index",
            lambda o: (o["manifests"][0]["platform"].update({"variant": "v2"}), o)[1],
            "0 linux/amd64",
        ),
        (
            "index",
            lambda o: (
                o["manifests"][0]["annotations"].update({"vnd.docker.reference.type": "other"})
                if "annotations" in o["manifests"][0]
                else o["manifests"][0].update(
                    {"annotations": {"vnd.docker.reference.type": "other"}}
                ),
                o,
            )[1],
            "unknown reference type",
        ),
        (
            "index",
            lambda o: (
                o["manifests"][2]["annotations"].update(
                    {"vnd.docker.reference.digest": "sha256:" + "3" * 64}
                ),
                o,
            )[1],
            "refers to no manifest",
        ),
        (
            "index",
            lambda o: (
                o["manifests"][1].update({"mediaType": "application/vnd.oci.image.index.v1+json"}),
                o,
            )[1],
            "not an image manifest",
        ),
        ("index", lambda o: {**o, "manifests": []}, "empty or too long"),
        (
            "manifest",
            lambda o: (
                o["layers"][0].update(
                    {"mediaType": "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"}
                ),
                o,
            )[1],
            "not accepted",
        ),
        (
            "manifest",
            lambda o: (o["layers"][0].update({"urls": ["https://example.org/x"]}), o)[1],
            "unexpected or missing",
        ),
        (
            "manifest",
            lambda o: (o["config"].update({"mediaType": "application/octet-stream"}), o)[1],
            "config media type",
        ),
        ("manifest", lambda o: (o["layers"][0].update({"size": 1}), o)[1], "size differs"),
        ("manifest", lambda o: {**o, "layers": []}, "empty or too long"),
        ("config", lambda o: {**o, "architecture": "arm64"}, "not linux/amd64"),
        ("config", lambda o: {**o, "variant": "v8"}, "not linux/amd64"),
        ("config", lambda o: (o["rootfs"]["diff_ids"].pop(), o)[1], "diff IDs"),
        ("manifest.json", lambda o: (o[0]["Layers"].reverse(), o)[1], "other layers"),
        (
            "manifest.json",
            lambda o: (o[0].update({"RepoTags": ["evil:latest"]}), o)[1],
            "evil:latest",
        ),
        ("manifest.json", lambda o: o * 2, "exactly one image"),
        (
            "manifest.json",
            lambda o: (o[0].update({"LayerSources": {}}), o)[1],
            "unexpected or missing",
        ),
    ],
)
def test_an_archive_that_is_not_exactly_the_pinned_amd64_image_is_refused(tmp_path, key, fn, match):
    _refused(tmp_path, _edit(Image(), key, fn), match)


def _members(image):
    members, _ = image.parts()
    return members


def test_a_blob_whose_bytes_do_not_match_its_name_is_refused(tmp_path):
    image = Image()
    members = [(n, (d + b"x" if d == b"layer two" else d)) for n, d in _members(image)]
    _refused(tmp_path, image, "does not hash to its name", members)


def test_a_missing_layer_is_refused(tmp_path):
    image = Image()
    members = [(n, d) for n, d in _members(image) if d != b"layer two"]
    _refused(tmp_path, image, "is not in the archive", members)


def test_a_missing_amd64_manifest_is_refused(tmp_path):
    image = Image()
    manifest = image.parts()[0]
    man = next(
        d
        for _, d in manifest
        if d
        and d.startswith(b"{")
        and json.loads(d).get("mediaType") == ia.OCI_MANIFEST
        and "artifactType" not in json.loads(d)
    )
    _refused(
        tmp_path,
        image,
        "manifest .* is not in the archive",
        [(n, d) for n, d in manifest if d != man],
    )


def test_another_platforms_manifest_in_the_archive_is_refused(tmp_path):
    image = Image()
    other = _j({"schemaVersion": 2, "mediaType": ia.OCI_MANIFEST, "config": {}, "layers": []})
    image.extra_entries.append(
        _desc(
            ia.OCI_MANIFEST,
            other,
            platform={"architecture": "arm64", "os": "linux", "variant": "v8"},
        )
    )
    image.extra_members.append((f"blobs/sha256/{_d(other)[7:]}", other))
    _refused(tmp_path, image, "another platform")


def test_an_unreferenced_blob_is_refused(tmp_path):
    image = Image()
    image.extra_members.append((f"blobs/sha256/{_d(b'stray')[7:]}", b"stray"))
    _refused(tmp_path, image, "not reached from the pinned image")


@pytest.mark.parametrize(
    ("name", "match"),
    [
        ("repositories", "unexpected member"),
        ("blobs/sha256/x", "unexpected member"),
        ("/etc/passwd", "unexpected member"),
        ("../index.json", "unexpected member"),
        ("blobs/other/" + "a" * 64, "unexpected member"),
        ("index.json", "repeated member"),
    ],
)
def test_unexpected_or_repeated_members_are_refused(tmp_path, name, match):
    image = Image()
    image.extra_members.append((name, b"{}"))
    _refused(tmp_path, image, match)


@pytest.mark.parametrize(
    "kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE]
)
def test_links_and_special_members_are_refused(tmp_path, kind):
    image = Image()
    info = tarfile.TarInfo("blobs/sha256/" + "b" * 64)
    info.type, info.linkname = kind, "index.json"
    image.extra_members.append((info.name, info))
    _refused(tmp_path, image, "not a regular file")


def test_an_unexpected_directory_is_refused(tmp_path):
    image = Image()
    image.extra_members.append(("blobs/sha512/", None))
    _refused(tmp_path, image, "unexpected directory")


def test_duplicate_json_keys_are_refused(tmp_path):
    image = Image()
    members = [
        (n, (d[:-1] + b',"schemaVersion":2}' if n == "index.json" else d))
        for n, d in _members(image)
    ]
    _refused(tmp_path, image, "duplicate JSON key", members)


@pytest.mark.parametrize(
    "value", [b'{"imageLayoutVersion":"2.0.0"}', b"not json", b'{"imageLayoutVersion":NaN}']
)
def test_a_wrong_layout_file_is_refused(tmp_path, value):
    image = Image()
    members = [(n, (value if n == "oci-layout" else d)) for n, d in _members(image)]
    _refused(tmp_path, image, "oci-layout", members)


def test_a_truncated_archive_is_refused(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    data = path.read_bytes()
    cut = tmp_path / "cut.tar"
    cut.write_bytes(data[: len(data) // 2 + 100])
    cut.chmod(0o444)
    # tarfile reports a cut inside a member; a cut at a member boundary leaves members missing.
    with pytest.raises(
        ia.Refused,
        match=r"not a readable tar archive|is missing|not in the archive|end of the archive",
    ):
        ia.verify_path(str(cut), ref)


@pytest.mark.parametrize("data", [b"", b"\x1f\x8b\x08\x00" + b"x" * 600, b"not a tar" * 200])
def test_garbage_is_refused(tmp_path, data):
    path = tmp_path / "x.tar"
    path.write_bytes(data)
    path.chmod(0o444)
    with pytest.raises(ia.Refused):
        ia.verify_path(str(path), Image().parts()[1])


def test_a_directory_or_device_is_refused(tmp_path):
    with pytest.raises(ia.Refused, match="not a regular file"):
        ia.verify_path("/dev/null", Image().parts()[1])


def test_malformed_shapes_exit_1_not_a_traceback(tmp_path, capsys):
    image = _edit(Image(), "index", lambda o: (o["manifests"][2].update({"annotations": []}), o)[1])
    path = tmp_path / "image.tar"
    ref = image.build(path)
    assert ia.main(["verify", str(path), ref]) == 1
    assert "refusing:" in capsys.readouterr().err


def test_resource_caps_are_enforced(tmp_path, monkeypatch):
    monkeypatch.setattr(ia, "MAX_MEMBERS", 5)
    _refused(tmp_path, Image(), "too many archive members")
    monkeypatch.setattr(ia, "MAX_MEMBERS", 4096)
    monkeypatch.setattr(ia, "JSON_CAP", 64)
    _refused(tmp_path, Image(), "larger than the cap")


@pytest.mark.parametrize(
    ("cap", "value", "match"),
    [
        ("ARCHIVE_CAP", 2048, "archive is larger than the cap"),
        ("KEEP_CAP", 64, "larger than the cap"),
        ("MAX_ENTRIES", 3, "empty or too long"),
        ("MAX_LAYERS", 1, "empty or too long"),
    ],
)
def test_each_resource_cap_is_enforced(tmp_path, monkeypatch, cap, value, match):
    monkeypatch.setattr(ia, cap, value)
    _refused(tmp_path, Image(), match)


def test_a_refused_top_level_media_type_is_refused(tmp_path):
    image = _edit(
        Image(single=True),
        "index.json",
        lambda o: (
            o["manifests"][0].update(
                {"mediaType": "application/vnd.oci.artifact.manifest.v1+json"}
            ),
            o,
        )[1],
    )
    _refused(tmp_path, image, "not accepted")


# -- load: one open, read-only file, verified then streamed -----------------------------------


def _docker(tmp_path, body: str) -> str:
    stub = tmp_path / "docker"
    stub.write_text(f"#!/bin/sh\n{body}\n")
    stub.chmod(0o755)
    return str(stub)


def test_load_streams_exactly_the_verified_bytes(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    docker = _docker(
        tmp_path, f'[ "$1" = load ] || exit 3\ncat > "{tmp_path}/received"\necho "Loaded image: x"'
    )
    report = ia.load(str(path), ref, docker)
    assert (tmp_path / "received").read_bytes() == path.read_bytes()
    assert report["loaded"] == "Loaded image: x"


def test_load_refuses_a_writable_archive_before_docker_runs(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    path.chmod(0o644)
    docker = _docker(tmp_path, f'touch "{tmp_path}/ran"')
    with pytest.raises(ia.Refused, match="writable"):
        ia.load(str(path), ref, docker)
    assert not (tmp_path / "ran").exists()


def test_load_refuses_a_link(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    (tmp_path / "link.tar").symlink_to(path)
    with pytest.raises(OSError):
        ia.load(str(tmp_path / "link.tar"), ref, _docker(tmp_path, "exit 0"))


def test_load_never_runs_docker_for_an_archive_that_fails_verification(tmp_path):
    image = Image()
    image.extra_members.append(("repositories", b"{}"))
    path = tmp_path / "image.tar"
    ref = image.build(path)
    docker = _docker(tmp_path, f'touch "{tmp_path}/ran"')
    with pytest.raises(ia.Refused):
        ia.load(str(path), ref, docker)
    assert not (tmp_path / "ran").exists()


def test_load_detects_an_in_place_change_during_the_load(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    docker = _docker(
        tmp_path, f'cat > /dev/null\nchmod u+w "{path}"\nprintf x >> "{path}"\nchmod a-w "{path}"'
    )
    with pytest.raises(ia.Refused, match="changed during the load"):
        ia.load(str(path), ref, docker)


def test_load_reports_a_failed_docker_load(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    with pytest.raises(ia.Refused, match="docker load failed"):
        ia.load(str(path), ref, _docker(tmp_path, "cat > /dev/null\necho broken >&2\nexit 1"))


def test_the_cli_prints_a_report_or_refuses(tmp_path, capsys):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    assert ia.main(["verify", str(path), ref]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"
    assert ia.main(["verify", str(path), ref[:-1] + "0"]) == 1
    assert "refusing:" in capsys.readouterr().err
    assert ia.main(["verify", str(path)]) == 2
    assert os.access(path, os.R_OK)


# -- the end of the archive: marker and bounded zero padding only (F7) ------------------------


def _members_end(path):
    with tarfile.open(path, "r:") as t:
        for _ in t:
            pass
        return t.offset


def _verify_bytes(tmp_path, data, ref):
    path = tmp_path / "edited.tar"
    path.write_bytes(data)
    path.chmod(0o444)
    return ia.verify_path(str(path), ref)


@pytest.fixture
def built(tmp_path):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    return path.read_bytes(), _members_end(path), ref


def test_the_go_writer_shape_exactly_two_zero_blocks_verifies(tmp_path, built):
    data, end, ref = built
    _verify_bytes(tmp_path, data[: end + 1024], ref)  # what docker save writes


def test_record_padding_after_the_marker_verifies(tmp_path, built):
    data, end, ref = built
    assert len(data) - end > 1024  # Python's writer pads to a 10240-byte record
    _verify_bytes(tmp_path, data, ref)


@pytest.mark.parametrize(
    ("edit", "match"),
    [
        (lambda d, e: d + b"\x01" * 512, "data follows the end of the archive"),
        (lambda d, e: d + b"trailing garbage", "data follows the end of the archive"),
        (lambda d, e: d[: e + 1024] + b"\0" * 600 + b"x" + b"\0" * 423, "data follows the end"),
        (lambda d, e: d[:e], "end-of-archive marker"),
        (lambda d, e: d[: e + 512], "end-of-archive marker"),
        (lambda d, e: d + b"\0" * (10240 + 1024), "end-of-archive marker"),
        (lambda d, e: d[: e + 1024] + b"\0" * 100, "end-of-archive marker"),
    ],
    ids=[
        "nonzero-block",
        "text",
        "byte-in-padding",
        "no-marker",
        "half-marker",
        "excess-padding",
        "not-block-aligned",
    ],
)
def test_anything_but_the_marker_and_bounded_padding_after_the_members_is_refused(
    tmp_path, built, edit, match
):
    data, end, ref = built
    with pytest.raises(ia.Refused, match=match):
        _verify_bytes(tmp_path, edit(data, end), ref)


def test_a_concatenated_second_archive_is_refused(tmp_path, built):
    data, end, ref = built
    second = tmp_path / "second.tar"
    Image().build(second)
    with pytest.raises(ia.Refused, match="data follows the end of the archive"):
        _verify_bytes(tmp_path, data[: end + 1024] + second.read_bytes(), ref)


def test_an_oversized_extended_header_is_refused_before_it_is_buffered(tmp_path):
    path = tmp_path / "pax.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as t:
        info = tarfile.TarInfo("oci-layout")
        info.pax_headers = {"comment": "x" * (ia.EXT_HEADER_CAP + 1)}
        body = b'{"imageLayoutVersion":"1.0.0"}'
        info.size = len(body)
        t.addfile(info, io.BytesIO(body))
    path.chmod(0o444)
    with pytest.raises(ia.Refused, match="extended tar header is larger than the cap"):
        ia.verify_path(str(path), Image().parts()[1])


def test_a_small_extended_header_is_not_refused_by_the_cap(tmp_path):
    path = tmp_path / "pax.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as t:
        info = tarfile.TarInfo("oci-layout")
        info.pax_headers = {"comment": "x" * 100}
        info.size = 1
        t.addfile(info, io.BytesIO(b"{"))
    path.chmod(0o444)
    with pytest.raises(ia.Refused) as exc:
        ia.verify_path(str(path), Image().parts()[1])
    assert "extended tar header" not in str(exc.value)


def _extended(tmp_path, fmt, info, body=b"{"):
    path = Path(tempfile.mkdtemp(dir=tmp_path)) / "ext.tar"
    with tarfile.open(path, "w", format=fmt) as t:
        info.size = len(body)
        t.addfile(info, io.BytesIO(body))
    path.chmod(0o444)
    return path


def _ext_refused(path):
    with pytest.raises(ia.Refused) as exc:
        ia.verify_path(str(path), Image().parts()[1])
    return "extended tar header is larger than the cap" in str(exc.value)


def test_the_extended_header_cap_is_64_kib_whatever_the_constant_says(tmp_path):
    # Fixed sizes, not the constant: a raised cap must fail here. A PAX record adds its own
    # framing ("NNNNN comment=...\n"), so a body that encodes to just over 64 KiB is refused.
    assert ia.EXT_HEADER_CAP == 64 * 1024
    small = tarfile.TarInfo("oci-layout")
    small.pax_headers = {"comment": "x" * (64 * 1024 - 64)}
    assert not _ext_refused(_extended(tmp_path, tarfile.PAX_FORMAT, small))
    big = tarfile.TarInfo("oci-layout")
    big.pax_headers = {"comment": "x" * (64 * 1024)}
    assert _ext_refused(_extended(tmp_path, tarfile.PAX_FORMAT, big))
    huge = tarfile.TarInfo("oci-layout")
    huge.pax_headers = {"comment": "x" * (200 * 1024)}
    assert _ext_refused(_extended(tmp_path, tarfile.PAX_FORMAT, huge))


def test_an_oversized_gnu_long_name_is_refused(tmp_path):
    info = tarfile.TarInfo("blobs/sha256/" + "a" * (70 * 1024))
    assert _ext_refused(_extended(tmp_path, tarfile.GNU_FORMAT, info))


def test_an_oversized_pax_global_header_is_refused(tmp_path):
    path = tmp_path / "global.tar"
    with tarfile.open(
        path, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "x" * (70 * 1024)}
    ) as t:
        info = tarfile.TarInfo("oci-layout")
        info.size = 1
        t.addfile(info, io.BytesIO(b"{"))
    path.chmod(0o444)
    assert _ext_refused(path)


@pytest.mark.parametrize(("extra", "ok"), [(10240, True), (10240 + 512, False)])
def test_the_padding_bound_is_exactly_one_record(tmp_path, built, extra, ok):
    data, end, ref = built
    edited = data[:end] + b"\0" * (1024 + extra)
    if ok:
        _verify_bytes(tmp_path, edited, ref)
    else:
        with pytest.raises(ia.Refused, match="end-of-archive marker"):
            _verify_bytes(tmp_path, edited, ref)


def test_a_gnu_sparse_member_is_refused_before_its_map_is_read(tmp_path):
    path = tmp_path / "sparse.tar"
    info = tarfile.TarInfo("oci-layout")
    info.type = tarfile.GNUTYPE_SPARSE
    with open(path, "wb") as f:
        f.write(info.tobuf(format=tarfile.GNU_FORMAT) + b"\0" * 1024)
    path.chmod(0o444)
    with pytest.raises(ia.Refused, match="sparse tar member"):
        ia.verify_path(str(path), Image().parts()[1])


def test_a_corrupt_header_after_the_last_member_is_refused(tmp_path, built):
    # Python's streaming reader ends silently at a bad-checksum header after the first member.
    data, end, ref = built
    bad = bytearray(tarfile.TarInfo("index.json").tobuf(format=tarfile.USTAR_FORMAT))
    bad[148:156] = b"0000000\0"  # wrong checksum
    with pytest.raises(ia.Refused, match="data follows the end of the archive"):
        _verify_bytes(tmp_path, data[:end] + bytes(bad) + b"\0" * 1024, ref)


def test_a_long_chain_of_extended_headers_is_a_refusal_not_a_crash(tmp_path):
    block = tarfile.TarInfo("././@LongLink")
    block.type = tarfile.GNUTYPE_LONGNAME
    name = b"oci-layout\0"
    block.size = len(name)
    one = block.tobuf(format=tarfile.GNU_FORMAT) + name.ljust(512, b"\0")
    path = tmp_path / "chain.tar"
    path.write_bytes(one * 5000 + b"\0" * 1024)
    path.chmod(0o444)
    with pytest.raises(ia.Refused):
        ia.verify_path(str(path), Image().parts()[1])


def test_without_the_tarfile_hook_the_verifier_refuses(tmp_path, monkeypatch):
    path = tmp_path / "image.tar"
    ref = Image().build(path)
    monkeypatch.delattr(tarfile.TarInfo, "_proc_member")
    with pytest.raises(ia.Refused, match="lacks the hook"):
        ia.verify_path(str(path), ref)
