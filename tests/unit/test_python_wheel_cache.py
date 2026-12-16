"""scripts/python-wheel-cache.py: the verified local Python wheels of the image build (B7 U13).

The staged set must be complete for the image (CPython 3.12, x86_64 manylinux, glibc 2.39), as
uv decides offline from exactly the selected files; a hash-valid but unusable wheel never
counts; nothing ambient (index, find-links, cache, configuration) can complete a set. Fetching
keeps only pinned bytes, never re-fetches or overwrites, and follows no redirect.

The real-uv tests are offline: tiny wheels made here, `--offline --no-index --no-cache`.
"""

import base64
import hashlib
import importlib.util
import json
import os
import re
import stat
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
SCRIPT = REPO / "scripts" / "python-wheel-cache.py"
SPEC = importlib.util.spec_from_file_location("python_wheel_cache", SCRIPT)
pwc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pwc)

LINUX = "cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64"


def _rh(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def _expand(tag: str) -> list[str]:
    py, abi, plat = tag.split("-")
    return [f"{a}-{b}-{c}" for a in py.split(".") for b in abi.split(".") for c in plat.split(".")]


def _wheel(
    directory: Path,
    name: str,
    version: str,
    tag: str = "py3-none-any",
    body: str = "",
    meta_tag: str | None = None,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    info = f"{name}-{version}.dist-info"
    pure = "true" if tag.endswith("-none-any") else "false"
    members = {
        f"{name}.py": f"V = {body!r}\n".encode(),
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode(),
        f"{info}/WHEEL": (
            f"Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: {pure}\n"
            + "".join(f"Tag: {t}\n" for t in _expand(meta_tag or tag))
        ).encode(),
    }
    record = "".join(f"{n},{_rh(d)},{len(d)}\n" for n, d in members.items()) + f"{info}/RECORD,,\n"
    path = directory / f"{name}-{version}-{tag}.whl"
    with zipfile.ZipFile(path, "w") as whl:
        for n, d in members.items():
            whl.writestr(n, d)
        whl.writestr(f"{info}/RECORD", record)
    return path


def _h(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pin(name, version, *wheels, marker=""):
    hashes = " ".join(f"--hash=sha256:{_h(w)}" for w in wheels)
    return f"{name}=={version}{f' ; {marker}' if marker else ''} \\\n    {hashes}\n    # via test\n"


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A source of wheels (`src`), pins naming them, and an empty cache directory."""
    src = tmp_path / "src"
    w = {
        "alpha": _wheel(src, "alpha", "1.0", LINUX),
        "alpha_any": _wheel(src, "alpha", "1.0", "py3-none-any", "pure"),
        "beta": _wheel(src, "beta", "2.0"),
        "win": _wheel(src, "winonly", "1.0", "py3-none-win_amd64"),
        "backend": _wheel(src, "tinybackend", "1.0"),
        "helper": _wheel(src, "helperlib", "3.0"),
    }
    req = (
        _pin("alpha", "1.0", w["alpha"], w["alpha_any"])
        + _pin("beta", "2.0", w["beta"])
        + _pin("winonly", "1.0", w["win"], marker="sys_platform == 'win32'")
    )
    (tmp_path / "requirements.txt").write_text(req)
    backend = tmp_path / "build-constraints.txt"
    backend.write_text(
        _pin("tinybackend", "1.0", w["backend"]) + _pin("helperlib", "3.0", w["helper"])
    )
    monkeypatch.setattr(pwc, "BACKEND_PIN", backend)
    # uv.lock records the runtime files under their published names (tinybackend is not in it).
    lock = _lock(
        {"tmp": tmp_path},
        [
            (
                "alpha",
                "1.0",
                [(w["alpha"], _url(w["alpha"])), (w["alpha_any"], _url(w["alpha_any"]))],
            ),
            ("beta", "2.0", [(w["beta"], _url(w["beta"]))]),
            ("winonly", "1.0", [(w["win"], _url(w["win"]))]),
            ("helperlib", "3.0", [(w["helper"], _url(w["helper"]))]),
        ],
    )
    monkeypatch.setattr(pwc, "LOCK", lock)
    cache = tmp_path / "cache"
    cache.mkdir()
    return {
        "src": src,
        "w": w,
        "req": tmp_path / "requirements.txt",
        "cache": cache,
        "tmp": tmp_path,
    }


def _fill(world, *keys):
    for k in keys or ("alpha", "alpha_any", "beta", "backend", "helper"):
        p = world["w"][k]
        (world["cache"] / p.name).write_bytes(p.read_bytes())


def _verify(world):
    return pwc.verify(world["cache"], world["req"].read_text())


def _stage(world, out="staged"):
    return pwc.stage(world["cache"], world["tmp"] / out, world["req"])


# -- verify and stage -------------------------------------------------------------------------


def test_a_complete_cache_verifies_and_stages_exactly_the_pinned_files(world):
    _fill(world)
    (world["cache"] / world["w"]["win"].name).write_bytes(world["w"]["win"].read_bytes())
    assert _verify(world) == (5, 2)  # alpha (2 files), beta, backend (2); winonly is win32-only
    digest, n, resolved = _stage(world)
    staged = world["tmp"] / "staged"
    names = sorted(p.name for p in staged.iterdir())
    assert names == sorted(
        world["w"][k].name for k in ("alpha", "alpha_any", "beta", "backend", "helper")
    )
    assert n == 5 and resolved == 2
    for p in staged.iterdir():
        assert (
            p.read_bytes()
            == world["w"][next(k for k, v in world["w"].items() if v.name == p.name)].read_bytes()
        )
        assert stat.S_IMODE(p.stat().st_mode) == 0o644
    listing = "".join(sorted(f"{_h(p)}  {p.name}\n" for p in staged.iterdir()))
    assert digest == hashlib.sha256(listing.encode()).hexdigest()


def test_files_of_other_versions_are_kept_but_never_staged(world):
    _fill(world)
    old = _wheel(world["tmp"] / "old", "beta", "1.9")
    (world["cache"] / old.name).write_bytes(old.read_bytes())
    _stage(world)
    assert old.name not in {p.name for p in (world["tmp"] / "staged").iterdir()}


def test_a_requirement_whose_marker_excludes_the_image_is_not_required(world):
    _fill(world)  # no winonly wheel at all
    assert _verify(world)[1] == 2


@pytest.mark.parametrize(
    "tag",
    [
        "cp312-cp312-musllinux_1_2_x86_64",
        "cp313-cp313-manylinux_2_17_x86_64",
        "cp312-cp312-manylinux_2_17_aarch64",
        "cp312-cp312-win_amd64",
        "cp312-cp312-manylinux_2_40_x86_64",
    ],
    ids=["musl", "cp313", "aarch64", "windows", "newer-glibc"],
)
def test_a_pinned_but_unusable_wheel_never_makes_the_set_complete(world, tag):
    _fill(world, "beta", "backend", "helper")
    bad = _wheel(world["tmp"] / "bad", "alpha", "1.0", tag)
    (world["cache"] / bad.name).write_bytes(bad.read_bytes())
    req = (
        world["req"]
        .read_text()
        .replace(f"--hash=sha256:{_h(world['w']['alpha'])}", f"--hash=sha256:{_h(bad)}")
    )
    world["req"].write_text(req.replace(f" --hash=sha256:{_h(world['w']['alpha_any'])}", ""))
    with pytest.raises(pwc.Refused, match=r"not complete for the image.*alpha"):
        _verify(world)


def test_a_missing_package_is_refused_naming_it(world):
    _fill(world, "alpha", "backend", "helper")
    with pytest.raises(pwc.Refused, match="beta"):
        _verify(world)


def test_an_incomplete_backend_set_is_refused(world):
    _fill(world, "alpha", "alpha_any", "beta", "backend")
    with pytest.raises(pwc.Refused, match=r"backend pins are not complete.*helperlib"):
        _verify(world)


def test_ambient_sources_never_complete_a_set(world, monkeypatch):
    # The missing wheel is offered through every ambient channel uv or pip might read.
    _fill(world, "alpha", "backend", "helper")
    elsewhere = world["tmp"] / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / world["w"]["beta"].name).write_bytes(world["w"]["beta"].read_bytes())
    for var in (
        "UV_FIND_LINKS",
        "PIP_FIND_LINKS",
        "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL",
        "PIP_INDEX_URL",
        "UV_NO_INDEX",
    ):
        monkeypatch.setenv(var, str(elsewhere) if "FIND" in var else elsewhere.as_uri())
    monkeypatch.setenv("UV_OFFLINE", "0")
    (world["tmp"] / "uv.toml").write_text(f'find-links = ["{elsewhere}"]\n')
    monkeypatch.chdir(world["tmp"])
    with pytest.raises(pwc.Refused, match="beta"):
        _verify(world)


def test_a_file_whose_bytes_are_not_pinned_is_refused(world):
    _fill(world)
    p = world["cache"] / world["w"]["beta"].name
    p.write_bytes(p.read_bytes() + b"x")
    with pytest.raises(pwc.Refused, match=r"sha256 is not pinned for beta==2\.0"):
        _verify(world)


def test_a_pinned_wheel_renamed_to_a_compatible_name_is_refused(world):
    # The pinned bytes of an aarch64 wheel under an x86_64 name: uv and pip trust the name.
    _fill(world, "beta", "backend", "helper")
    arm_tag = "cp312-cp312-manylinux_2_17_aarch64"
    arm = _wheel(world["tmp"] / "arm", "alpha", "1.0", LINUX, meta_tag=arm_tag)
    (world["cache"] / arm.name).write_bytes(arm.read_bytes())
    old, new = _h(world["w"]["alpha"]), _h(arm)
    world["req"].write_text(world["req"].read_text().replace(old, new))
    with pytest.raises(pwc.Refused, match="claims tags its WHEEL metadata does not"):
        _verify(world)


def test_pinned_bytes_under_another_name_than_uv_lock_records_are_refused(world):
    # The aarch64 wheel is pinned and locked under its own name; under an x86_64 name it refuses
    # by its bytes, before its tags are read.
    _fill(world, "beta", "backend", "helper")
    arm_tag = "cp312-cp312-manylinux_2_17_aarch64"
    arm = _wheel(world["tmp"] / "arm", "alpha", "1.0", arm_tag)
    renamed = world["cache"] / world["w"]["alpha"].name
    renamed.write_bytes(arm.read_bytes())
    world["req"].write_text(world["req"].read_text().replace(_h(world["w"]["alpha"]), _h(arm)))
    _add_to_lock(arm, "alpha", "1.0")
    with pytest.raises(pwc.Refused, match=f"uv.lock records these bytes as {re.escape(arm.name)}"):
        _verify(world)


# -- a package published as one generic wheel renamed per platform (Playwright) ---------------

PW_LINUX = "py3-none-manylinux1_x86_64"
PW_MAC = "py3-none-macosx_11_0_arm64"


def _add_to_lock(w, name, version):
    with open(pwc.LOCK, "a") as f:
        f.write(
            f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nwheels = [\n'
            f'  {{ url = "{_url(w)}", hash = "sha256:{_h(w)}", size = {w.stat().st_size} }},\n]\n'
        )


@pytest.fixture
def retagged(world):
    """Playwright-like: each platform's file is a py3-none-any build (its WHEEL says so) renamed
    to a platform name, with different bytes per platform; all pinned and locked."""
    src = world["tmp"] / "pw"
    linux = _wheel(src, "playwright", "1.0", PW_LINUX, "linux driver", meta_tag="py3-none-any")
    mac = _wheel(src, "playwright", "1.0", PW_MAC, "mac driver", meta_tag="py3-none-any")
    with open(world["req"], "a") as f:
        f.write(_pin("playwright", "1.0", linux, mac))
    lock = pwc.LOCK.read_text()
    pwc.LOCK.write_text(
        lock
        + '\n[[package]]\nname = "playwright"\nversion = "1.0"\nwheels = [\n'
        + "".join(
            f'  {{ url = "{_url(w)}", hash = "sha256:{_h(w)}", size = {w.stat().st_size} }},\n'
            for w in (linux, mac)
        )
        + "]\n"
    )
    _fill(world)
    return {"linux": linux, "mac": mac}


def _hold(world, src, name=None):
    (world["cache"] / (name or src.name)).write_bytes(src.read_bytes())


def test_the_genuine_lock_bound_retagged_wheel_is_accepted_and_staged(world, retagged):
    _hold(world, retagged["linux"])
    assert _verify(world) == (6, 3)
    _stage(world)
    staged = world["tmp"] / "staged" / retagged["linux"].name
    assert staged.read_bytes() == retagged["linux"].read_bytes()


def test_another_platforms_pinned_bytes_swapped_in_during_stage_are_refused(
    world, retagged, monkeypatch
):
    # After select() checked the Linux file, the (also pinned) macOS bytes replace it.
    _hold(world, retagged["linux"])
    real = pwc.select

    def swapping(*a, **k):
        out = real(*a, **k)
        target = world["cache"] / retagged["linux"].name
        target.unlink()
        target.write_bytes(retagged["mac"].read_bytes())
        return out

    monkeypatch.setattr(pwc, "select", swapping)
    with pytest.raises(pwc.Refused, match="is not the file that was checked"):
        _stage(world)
    assert not (world["tmp"] / "staged").exists()


def test_the_genuine_bytes_under_a_variant_of_the_locked_name_are_refused(world, retagged):
    _hold(world, retagged["linux"], "Playwright-1.0-py3-none-manylinux1_x86_64.whl")
    with pytest.raises(pwc.Refused, match=r"uv\.lock records these bytes as"):
        _verify(world)


def test_a_percent_encoded_lock_url_names_the_decoded_file(world):
    # uv.lock writes URLs: a file name is compared after percent-decoding.
    _fill(world)
    any_name = world["w"]["alpha_any"].name
    lock = pwc.LOCK.read_text()
    pwc.LOCK.write_text(lock.replace(f"/{any_name}", "/" + any_name.replace("-", "%2D")))
    assert _verify(world) == (5, 2)


@pytest.mark.parametrize("damage", ["missing", "not-toml", "wheel-not-a-table"])
def test_an_unreadable_lock_is_refused_in_the_runtime_scope(world, damage):
    _fill(world)
    if damage == "missing":
        pwc.LOCK.unlink()
    elif damage == "not-toml":
        pwc.LOCK.write_text("[[package]\n")
    else:
        pwc.LOCK.write_text('[[package]]\nname = "alpha"\nversion = "1.0"\nwheels = ["x"]\n')
    with pytest.raises(pwc.Refused, match="not readable as a lock"):
        _verify(world)
    with pytest.raises(pwc.Refused, match="not readable as a lock"):
        _stage(world)


def test_the_retagged_wheel_with_bytes_that_are_not_pinned_is_refused(world, retagged):
    p = world["cache"] / retagged["linux"].name
    p.write_bytes(retagged["linux"].read_bytes() + b"x")
    with pytest.raises(pwc.Refused, match=r"sha256 is not pinned for playwright==1\.0"):
        _verify(world)


def test_another_platforms_retagged_wheel_renamed_to_the_image_platform_is_refused(world, retagged):
    # Same metadata (py3-none-any), pinned bytes: only uv.lock's name for those bytes tells.
    _hold(world, retagged["mac"], retagged["linux"].name)
    with pytest.raises(
        pwc.Refused, match=f"records these bytes as {re.escape(retagged['mac'].name)}"
    ):
        _verify(world)
    with pytest.raises(pwc.Refused):
        _stage(world)
    assert not (world["tmp"] / "staged").exists()


@pytest.mark.parametrize(
    "variant",
    [
        "not-locked",
        "other-package",
        "metadata-not-generic",
        "metadata-generic-plus-another",
        "name-narrows-interpreter",
        "name-narrows-abi",
    ],
)
def test_a_tag_mismatch_outside_the_exception_is_refused(world, variant):
    _fill(world)
    pkg = "gamma" if variant == "other-package" else "playwright"
    tag = {
        "name-narrows-interpreter": "cp312-none-manylinux1_x86_64",
        "name-narrows-abi": "py3-abi3-manylinux1_x86_64",
    }.get(variant, PW_LINUX)
    meta = {
        "metadata-not-generic": "py3-none-manylinux1_i686",
        "metadata-generic-plus-another": "py3-none-any.manylinux1_i686",
    }.get(variant, "py3-none-any")
    w = _wheel(world["tmp"] / "x", pkg, "1.0", tag, meta_tag=meta)
    with open(world["req"], "a") as f:
        f.write(_pin(pkg, "1.0", w))
    if variant != "not-locked":
        _add_to_lock(w, pkg, "1.0")
    _hold(world, w)
    with pytest.raises(pwc.Refused, match="claims tags its WHEEL metadata does not"):
        _verify(world)


def _rezip(path, members, compression=zipfile.ZIP_STORED):
    path.unlink()
    with zipfile.ZipFile(path, "w", compression) as z:
        for n, d in members.items():
            z.writestr(n, d)


@pytest.mark.parametrize(
    "damage",
    [
        "no-WHEEL",
        "two-WHEEL",
        "not-utf8",
        "truncated",
        "bad-deflate",
        "bad-lzma",
        "encrypted",
        "not-a-zip",
    ],
)
def test_a_malformed_retagged_wheel_is_refused_even_when_lock_bound(world, damage):
    _fill(world)
    w = _wheel(world["tmp"] / "m", "playwright", "1.0", PW_LINUX, meta_tag="py3-none-any")
    with zipfile.ZipFile(w) as z:
        members = {n: z.read(n) for n in z.namelist()}
    info = "playwright-1.0.dist-info"
    if damage == "no-WHEEL":
        del members[f"{info}/WHEEL"]
        _rezip(w, members)
    elif damage == "two-WHEEL":
        members["other-1.0.dist-info/WHEEL"] = members[f"{info}/WHEEL"]
        _rezip(w, members)
    elif damage == "not-utf8":
        members[f"{info}/WHEEL"] = b"Tag: py3-none-any\n\xff\xfe"
        _rezip(w, members)
    elif damage == "truncated":
        w.write_bytes(w.read_bytes()[:-40])
    elif damage in ("bad-deflate", "bad-lzma"):
        method = zipfile.ZIP_DEFLATED if damage == "bad-deflate" else zipfile.ZIP_LZMA
        _rezip(w, members, method)
        data = bytearray(w.read_bytes())
        with zipfile.ZipFile(w) as z:
            i = z.getinfo(f"{info}/WHEEL")
        start = i.header_offset + 30 + len(i.filename.encode()) + len(i.extra)
        data[start : start + i.compress_size] = b"\xff" * i.compress_size
        w.write_bytes(bytes(data))
    elif damage == "encrypted":
        _rezip(w, members)
        data = bytearray(w.read_bytes())
        with zipfile.ZipFile(w) as z:
            i = z.getinfo(f"{info}/WHEEL")
        name = i.filename.encode()
        cd = data.find(b"PK\x01\x02")  # the central directory entry of the WHEEL member
        while data[cd + 46 : cd + 46 + len(name)] != name:
            cd = data.find(b"PK\x01\x02", cd + 4)
        data[cd + 8] |= 0x01  # general purpose flag: encrypted
        w.write_bytes(bytes(data))
    else:
        w.write_bytes(b"PK\x03\x04 not a zip")
    with open(world["req"], "a") as f:
        f.write(_pin("playwright", "1.0", w))
    _add_to_lock(w, "playwright", "1.0")
    _hold(world, w)
    with pytest.raises(pwc.Refused, match=r"unreadable wheel|not exactly one WHEEL"):
        _verify(world)


def test_a_cache_without_the_retagged_wheel_is_refused_naming_it(world, retagged):
    _hold(world, retagged["mac"])  # pinned, locked, but never usable on the image
    with pytest.raises(pwc.Refused, match=r"not complete for the image.*playwright"):
        _verify(world)


def test_the_backend_scope_reads_no_lock_and_makes_no_exception(world):
    # verify-backend is unchanged: uv.lock is never read, and a backend pin gets no exception.
    w = _wheel(world["tmp"] / "b", "playwright", "1.0", PW_LINUX, meta_tag="py3-none-any")
    world_backend = pwc.BACKEND_PIN
    world_backend.write_text(world_backend.read_text() + _pin("playwright", "1.0", w))
    _add_to_lock(w, "playwright", "1.0")
    _fill(world, "backend", "helper")
    _hold(world, w)
    with pytest.raises(pwc.Refused, match="claims tags its WHEEL metadata does not"):
        pwc.verify(world["cache"], None)
    (world["cache"] / w.name).unlink()
    world_backend.write_text(world_backend.read_text().rsplit("playwright==", 1)[0])
    pwc.LOCK.unlink()  # never read in the backend scope
    assert pwc.verify(world["cache"], None) == (2, 0)


def test_uv_output_that_is_not_understood_is_refused(world, monkeypatch):
    _fill(world)
    monkeypatch.setattr(pwc, "complete", lambda links, req, what: [])
    with pytest.raises(pwc.Refused, match="output was not understood"):
        _verify(world)


@pytest.mark.parametrize("kind", ["symlink", "part", "directory", "not-a-wheel"])
def test_a_foreign_entry_is_refused(world, kind):
    _fill(world)
    c = world["cache"]
    if kind == "symlink":
        os.symlink(world["w"]["beta"], c / "gamma-1.0-py3-none-any.whl")
    elif kind == "part":
        (c / ".beta-2.0-py3-none-any.whl.abc.part").write_bytes(b"")
    elif kind == "directory":
        (c / "delta-1.0-py3-none-any.whl").mkdir()
    else:
        (c / "notes.txt").write_text("x")
    with pytest.raises(pwc.Refused):
        _verify(world)


def test_stage_refuses_an_existing_directory(world):
    _fill(world)
    (world["tmp"] / "staged").mkdir()
    with pytest.raises(FileExistsError):
        _stage(world)


def test_stage_removes_its_directory_when_it_refuses(world):
    _fill(world, "alpha", "backend", "helper")
    with pytest.raises(pwc.Refused):
        _stage(world)
    assert not (world["tmp"] / "staged").exists()


def test_stage_refuses_a_copy_that_differs(world, monkeypatch):
    _fill(world)
    real = os.fdopen

    def tampering(fd, mode="r", *a, **k):
        f = real(fd, mode, *a, **k)
        data = f.read() + b"x"
        f.close()
        import io

        return io.BytesIO(data)

    monkeypatch.setattr(pwc.os, "fdopen", tampering)
    with pytest.raises(pwc.Refused, match="is not the file that was checked"):
        _stage(world)
    assert not (world["tmp"] / "staged").exists()


# -- the pins ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "alpha @ https://example.org/alpha-1.0-py3-none-any.whl --hash=sha256:" + "a" * 64,
        "-e ./alpha",
        "--index-url https://example.org/simple",
        "alpha>=1.0 --hash=sha256:" + "a" * 64,
        "alpha==1.0",
    ],
    ids=["direct-url", "editable", "option", "inexact", "no-hash"],
)
def test_only_exact_hash_pinned_requirements_are_read(line):
    with pytest.raises(pwc.Refused):
        pwc.read_pins(line + "\n", "requirements")


def test_a_package_pinned_twice_is_refused():
    text = f"alpha==1.0 --hash=sha256:{'a' * 64}\nAlpha==1.1 --hash=sha256:{'b' * 64}\n"
    with pytest.raises(pwc.Refused, match="pinned twice"):
        pwc.read_pins(text, "requirements")


@pytest.mark.parametrize(
    ("name", "kept"),
    [
        ("a-1-py3-none-any.whl", True),
        ("a-1-py2.py3-none-any.whl", True),
        ("a-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", True),
        ("a-1-cp39-abi3-manylinux_2_28_x86_64.whl", True),
        ("a-1-py3-none-manylinux1_x86_64.whl", True),
        ("a-1-cp313-cp313-manylinux_2_17_x86_64.whl", False),
        ("a-1-cp311-cp311-manylinux_2_17_x86_64.whl", False),
        ("a-1-cp313-abi3-manylinux_2_17_x86_64.whl", False),
        ("a-1-cp312-cp312-musllinux_1_2_x86_64.whl", False),
        ("a-1-cp312-cp312-manylinux_2_17_aarch64.whl", False),
        ("a-1-cp312-cp312-win_amd64.whl", False),
        ("a-1-cp312-cp312-macosx_11_0_arm64.whl", False),
        ("a-1-pp310-pypy310_pp73-manylinux_2_17_x86_64.whl", False),
    ],
)
def test_fetch_skips_only_wheels_that_can_never_install_on_the_image(name, kept):
    assert pwc.plausible(name) is kept


@pytest.mark.parametrize("name", ["../x.whl", "a/b-1-py3-none-any.whl", "x.tar.gz", "a-1.whl"])
def test_malformed_wheel_names_are_refused(name):
    with pytest.raises(pwc.Refused):
        pwc.parse_wheel(name)


def test_the_tool_exports_exactly_as_the_build_does():
    text = (REPO / "scripts" / "build-sandbox-image.sh").read_text()
    m = re.search(
        r"sh scripts/uv-export-locked\.sh \. (.*?) --output-file", text.replace("\\\n", " ")
    )
    assert m and " ".join(m.group(1).split()) == " ".join(pwc.EXPORT)


# -- fetch (transport replaced) ---------------------------------------------------------------


def _lock(world, entries):
    lines = []
    for name, version, wheels in entries:
        lines.append(f'[[package]]\nname = "{name}"\nversion = "{version}"\nwheels = [')
        for w, url in wheels:
            lines.append(
                f'  {{ url = "{url}", hash = "sha256:{_h(w)}", size = {w.stat().st_size} }},'
            )
        lines.append("]\n")
    path = world["tmp"] / "uv.lock"
    path.write_text("\n".join(lines))
    return path


def _url(w):
    return f"https://files.pythonhosted.org/packages/ab/cd/{w.name}"


@pytest.fixture
def net(world, monkeypatch):
    """A fake transport serving `world` files by URL; records every request."""
    served = {_url(w): w.read_bytes() for w in world["w"].values()}
    calls = []

    def curl(url, part, timeout, cap, accept=None):
        calls.append(url)
        body = served.get(url)
        if body is None:
            return "404", 22
        if callable(body):
            return body(part)
        Path(part).write_bytes(body)
        return "200", 0

    monkeypatch.setattr(pwc, "_curl", curl)
    w = world["w"]
    lock = _lock(
        world,
        [
            (
                "alpha",
                "1.0",
                [(w["alpha"], _url(w["alpha"])), (w["alpha_any"], _url(w["alpha_any"]))],
            ),
            ("beta", "2.0", [(w["beta"], _url(w["beta"]))]),
            ("winonly", "1.0", [(w["win"], _url(w["win"]))]),
            ("helperlib", "3.0", [(w["helper"], _url(w["helper"]))]),
        ],
    )
    monkeypatch.setattr(pwc, "LOCK", lock)
    index = {
        "meta": {"api-version": "1.1"},
        "name": "tinybackend",
        "files": [
            {
                "filename": w["backend"].name,
                "url": _url(w["backend"]),
                "hashes": {"sha256": _h(w["backend"])},
                "size": w["backend"].stat().st_size,
            }
        ],
    }
    served[pwc.SIMPLE.format("tinybackend")] = json.dumps(index).encode()
    return {"served": served, "calls": calls}


def _fetch(world):
    return pwc.fetch(world["cache"], world["req"].read_text(), log=lambda _: None)


def test_fetch_acquires_every_plausible_pinned_file_and_the_cache_verifies(world, net):
    assert _fetch(world) == []
    held = {p.name for p in world["cache"].iterdir()}
    assert world["w"]["win"].name not in held  # a Windows wheel is never fetched
    assert world["w"]["backend"].name in held  # found through the index lookup
    assert _verify(world) == (5, 2)
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o444 for p in world["cache"].iterdir())


def test_a_second_fetch_skips_held_files(world, net):
    _fetch(world)
    net["calls"].clear()
    assert _fetch(world) == []
    assert net["calls"] == [pwc.SIMPLE.format("tinybackend")]


def test_bytes_with_another_hash_are_never_kept(world, net):
    net["served"][_url(world["w"]["beta"])] = b"not the pinned bytes"
    assert _fetch(world) == [world["w"]["beta"].name]
    assert not (world["cache"] / world["w"]["beta"].name).exists()
    assert not list(world["cache"].glob("*.part")) and not list(world["cache"].glob(".*.part"))


def test_a_body_larger_than_the_locked_size_is_never_kept(world, net, monkeypatch):
    # The pinned bytes themselves, but one byte over the size the lock records: the size check,
    # not the hash check, refuses them. The transport is given the locked size as its cap.
    w = world["w"]["beta"]
    size = w.stat().st_size
    pwc.LOCK.write_text(pwc.LOCK.read_text().replace(f"size = {size} ", f"size = {size - 1} "))
    caps = {}
    real = pwc._curl

    def spy(url, part, timeout, cap, accept=None):
        caps[url] = cap
        return real(url, part, timeout, cap, accept)

    monkeypatch.setattr(pwc, "_curl", spy)
    assert w.name in _fetch(world)
    assert caps[_url(w)] == size - 1
    assert not (world["cache"] / w.name).exists()


def test_a_timed_out_transfer_leaves_nothing_behind(world, net):
    def timeout(part):
        Path(part).write_bytes(b"partial")
        return "200", 28

    net["served"][_url(world["w"]["beta"])] = timeout
    assert world["w"]["beta"].name in _fetch(world)
    assert not [p for p in world["cache"].iterdir() if p.name.endswith(".part")]


def test_a_held_file_that_differs_is_never_overwritten(world, net):
    (world["cache"] / world["w"]["beta"].name).write_bytes(b"something else")
    with pytest.raises(pwc.Refused, match="never overwritten"):
        _fetch(world)


def test_an_index_file_with_an_unpinned_hash_is_ignored(world, net):
    index = json.loads(net["served"][pwc.SIMPLE.format("tinybackend")])
    index["files"][0]["hashes"]["sha256"] = "0" * 64
    net["served"][pwc.SIMPLE.format("tinybackend")] = json.dumps(index).encode()
    missing = _fetch(world)
    assert not (world["cache"] / world["w"]["backend"].name).exists()
    assert missing == ["tinybackend==1.0 (no pinned file found in the index)"]


@pytest.mark.parametrize("failure", ["404", "curl", "too-large"])
def test_an_unreadable_backend_index_is_reported_missing_never_success(
    world, net, monkeypatch, failure
):
    url = pwc.SIMPLE.format("tinybackend")
    if failure == "404":
        del net["served"][url]
    elif failure == "curl":
        net["served"][url] = lambda part: ("200", 28)
    else:
        net["served"][url] = lambda part: (Path(part).write_bytes(b" " * 65), ("200", 0))[1]
        monkeypatch.setattr(pwc, "JSON_CAP", 64)
    assert "tinybackend==1.0 (no pinned file found in the index)" in _fetch(world)


def test_the_transport_cap_is_enforced_by_the_kernel_without_a_content_length(tmp_path):
    # curl's --max-filesize needs a Content-Length; the file-size limit stops a chunked body too.
    import resource
    import subprocess

    out = tmp_path / "out"
    done = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", f"head -c 4096 /dev/zero > {out}"],
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (1001, 1001)),
        capture_output=True,
        check=False,
    )
    assert done.returncode != 0 and out.stat().st_size <= 1001


def test_the_transport_sets_the_file_size_limit(tmp_path, monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen.update(kw)

        class Done:
            stdout, returncode = "200", 0

        return Done()

    monkeypatch.setattr(pwc.subprocess, "run", run)
    pwc._curl("https://files.pythonhosted.org/p/a.whl", tmp_path / "p", 900, 1234)
    assert callable(seen.get("preexec_fn"))


@pytest.mark.parametrize(
    "url",
    [
        "http://files.pythonhosted.org/packages/x/{n}",
        "https://evil.example/packages/{n}",
        "https://files.pythonhosted.org/packages/x/other.whl",
        "https://files.pythonhosted.org:8443/p/{n}",
        "https://u@files.pythonhosted.org/p/{n}",
        "https://files.pythonhosted.org/p/{n}?x=1",
    ],
    ids=["http", "other-host", "other-file", "port", "userinfo", "query"],
)
def test_only_plain_file_host_urls_naming_the_file_are_used(url):
    n = "a-1-py3-none-any.whl"
    with pytest.raises(pwc.Refused):
        pwc.files_url(url.format(n=n), n)


def test_an_index_response_with_duplicate_keys_is_refused(world, net):
    net["served"][pwc.SIMPLE.format("tinybackend")] = b'{"files": [], "files": []}'
    with pytest.raises(pwc.Refused, match="duplicate"):
        _fetch(world)


def test_the_transport_is_https_only_without_redirects_or_ambient_settings(tmp_path, monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"], seen["env"] = cmd, kw.get("env")

        class Done:
            stdout, returncode = "200", 0

        return Done()

    monkeypatch.setattr(pwc.subprocess, "run", run)
    pwc._curl("https://files.pythonhosted.org/p/a.whl", tmp_path / "p", 900, 1234)
    cmd = seen["cmd"]
    assert cmd[cmd.index("--proto") + 1] == "=https" and cmd[cmd.index("--max-redirs") + 1] == "0"
    assert cmd[cmd.index("--max-filesize") + 1] == "1234" and "-q" in cmd
    assert seen["env"] == {"PATH": "/usr/bin:/bin"}


# -- the command line -------------------------------------------------------------------------


def test_the_cli_refuses_with_exit_1_and_a_message(world, capsys):
    _fill(world, "alpha")
    assert pwc.main(["stage", str(world["cache"]), str(world["tmp"] / "s"), str(world["req"])]) == 1
    assert "refusing:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv", [[], ["verify"], ["stage", "c"], ["other", "c"], ["verify", "c", "x"]]
)
def test_the_cli_usage_is_exit_2(argv):
    assert pwc.main(argv) == 2


# -- backend scope: build-constraints.txt only (a scoped acquisition authorization) ----------


def test_fetch_backend_requests_only_the_backend_pins_and_never_a_runtime_wheel(
    world, net, monkeypatch
):
    def no_export():
        raise AssertionError("the backend scope must not export the runtime requirements")

    monkeypatch.setattr(pwc, "export_requirements", no_export)
    record = []
    assert pwc.fetch(world["cache"], None, log=lambda _: None, record=record) == []
    runtime = {_url(world["w"][k]) for k in ("alpha", "alpha_any", "beta", "win")}
    assert not runtime & set(net["calls"])  # no runtime wheel was ever requested
    assert {p.name for p in world["cache"].iterdir()} == {
        world["w"]["backend"].name,
        world["w"]["helper"].name,
    }
    assert sorted(e["name"] for e in record) == ["helperlib", "tinybackend"]
    assert all(e["outcome"] == "verified" and e["sha256"] and e["url"] for e in record)
    assert pwc.verify(world["cache"], None) == (2, 0)


def test_the_backend_cli_never_exports_or_requests_runtime_pins(world, net, monkeypatch, capsys):
    monkeypatch.setattr(pwc, "export_requirements", lambda: pytest.fail("export ran"))
    assert pwc.main(["fetch-backend", str(world["cache"])]) == 0
    out = capsys.readouterr().out
    records = [json.loads(ln[8:]) for ln in out.splitlines() if ln.startswith("record: ")]
    assert {r["name"] for r in records} == {"tinybackend", "helperlib"}
    assert out.rstrip().endswith("missing: 0")
    assert pwc.main(["verify-backend", str(world["cache"])]) == 0
    assert pwc.main(["stage-backend", str(world["cache"]), str(world["tmp"] / "bs")]) == 0
    assert sorted(p.name for p in (world["tmp"] / "bs").iterdir()) == sorted(
        [world["w"]["backend"].name, world["w"]["helper"].name]
    )


def test_a_backend_scope_with_a_runtime_file_present_is_refused(world):
    # verify-backend accepts only pinned backend files: a runtime wheel in the cache is foreign.
    _fill(world, "backend", "helper", "beta")
    with pytest.raises(pwc.Refused):
        pwc.verify(world["cache"], None)


def test_an_incomplete_backend_cache_is_refused(world):
    _fill(world, "backend")
    with pytest.raises(pwc.Refused):
        pwc.verify(world["cache"], None)


@pytest.mark.parametrize(
    "argv",
    [
        ["stage-backend", "c"],
        ["stage-backend", "c", "a", "b"],
        ["fetch-backend", "c", "x"],
        ["verify-backend", "c", "x"],
    ],
)
def test_backend_usage_errors_exit_2(argv, monkeypatch):
    monkeypatch.setattr(pwc, "export_requirements", lambda: pytest.fail("export ran"))
    assert pwc.main(argv) == 2


def test_a_refused_fetch_still_records_the_outcome_of_the_file_it_stopped_on(world, net):
    held = world["cache"] / world["w"]["helper"].name
    held.write_bytes(b"not the pinned bytes")
    record = []
    with pytest.raises(pwc.Refused):
        pwc.fetch(world["cache"], None, log=lambda _: None, record=record)
    assert [e["outcome"] for e in record if e["name"] == "helperlib"] == [
        "refused: a differing file is held"
    ]
