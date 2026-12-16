#!/usr/bin/env python3
"""The verified local Python wheels the image build installs (B7 U13, offline build inputs).

    python3 -I scripts/python-wheel-cache.py fetch  <cache dir>                    acquire
    python3 -I scripts/python-wheel-cache.py verify <cache dir>                    offline
    python3 -I scripts/python-wheel-cache.py stage  <cache dir> <new dir> <requirements.txt>
    python3 -I scripts/python-wheel-cache.py fetch-backend  <cache dir>            acquire
    python3 -I scripts/python-wheel-cache.py verify-backend <cache dir>            offline
    python3 -I scripts/python-wheel-cache.py stage-backend  <cache dir> <new dir>

The -backend forms use only build-constraints.txt: no export, no runtime pin, and fetch
requests nothing else (an acquisition scoped to the build backend). fetch and fetch-backend
print one JSON record per requested file (name, version, URL, sha256, size cap, outcome).

The pins are the repository's own: the image's dependency set as exported from uv.lock (the
same export scripts/build-sandbox-image.sh makes, EXPORT below) and build-constraints.txt (the
build backend, B7 U11). No version is chosen here and no resolver selects anything.

A cache is a flat directory of wheel files. verify and stage (offline) require:
- every entry a regular file (no link, directory, partial or other file) with a wheel name;
- every file of a pinned name and version to have one of that pin's sha256 values, and (runtime
  scope) bytes uv.lock records under exactly this file name: pinned bytes under another name
  refuse;
- a selected wheel's own WHEEL metadata to carry every tag its file name claims, except a
  RETAGGED package's file that uv.lock records under exactly this name and these bytes;
- completeness for the image: uv, offline and with no index, cache or configuration
  (scripts/uv-clean.sh), resolves the exported requirements for CPython 3.12 on
  x86_64-manylinux_2_39 (the image: Ubuntu noble, glibc 2.39), and the backend pin, from
  exactly the selected files, with hashes required and binaries only. Environment markers and
  platform and ABI tags are uv's decision, not this tool's: a pinned file that does not fit
  the image never counts, and a package with no fitting file refuses.
stage copies the selected files into a new directory, hashing each copy, and checks
completeness again on the copy, which is what the build installs from.

fetch is bounded: one attempt per file per run, HTTPS only, no redirects, no proxy or curl
settings, a size cap and a time limit. It takes, for every pin, each pinned wheel not
provably unusable on the image (another OS, architecture, C library, interpreter or newer
CPython): the URLs uv.lock records, and, for a backend package uv.lock does not hold, the
files PyPI's simple index (PEP 691 JSON) lists for exactly that name and version. A file is
kept only when its bytes have a pinned sha256; a held file is never fetched again and a
differing one is never overwritten. Exit: 0 ok; 1 refused or incomplete; 2 usage.
"""

import hashlib
import json
import lzma
import os
import re
import resource
import secrets
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
import zlib
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO = Path(__file__).resolve().parents[1]
BACKEND_PIN = REPO / "build-constraints.txt"
LOCK = REPO / "uv.lock"
EXPORT = (
    "--no-dev",
    "--extra",
    "sandbox",
    "--no-emit-project",
    "--no-header",
    "--format",
    "requirements-txt",
)
TARGET = ("--python-version", "3.12", "--python-platform", "x86_64-manylinux_2_39")
CURL = "/usr/bin/curl"
FILES_HOST = "files.pythonhosted.org"
SIMPLE = "https://pypi.org/simple/{}/"
WHEEL = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._]*[A-Za-z0-9])?)-(?P<version>[A-Za-z0-9.!+_]+)"
    r"(?:-\d[A-Za-z0-9_.]*)?-(?P<py>[A-Za-z0-9_.]+)-(?P<abi>[A-Za-z0-9_.]+)"
    r"-(?P<plat>[A-Za-z0-9_.]+)\.whl"
)
REQUIREMENT = re.compile(
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[^\s;\\]+)\s*(?:;\s*[^-][^\\]*?)?"
    r"\s*(?P<hashes>(?:--hash=sha256:[0-9a-f]{64}\s*)+)"
)
JSON_CAP = 32 * 1024 * 1024
FILE_CAP = 256 * 1024 * 1024
# Upstream packages that publish one generic wheel per platform renamed by file name only:
# Playwright bundles each platform's driver into its py3-none-any build and renames the file
# (e.g. py3-none-manylinux1_x86_64), so the WHEEL metadata keeps `Tag: py3-none-any` and can
# never tell its platforms apart. Their binding is uv.lock's record of the exact file name and
# bytes instead (select, check_tags). Any other package's tag mismatch still refuses.
RETAGGED = frozenset({"playwright"})
GENERIC = frozenset({"py3-none-any"})


class Refused(Exception):
    pass


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def logical_lines(text):
    out, cur = [], ""
    for raw in text.splitlines():
        line = "" if raw.lstrip().startswith("#") else raw
        if line.rstrip().endswith("\\"):
            cur += line.rstrip()[:-1] + " "
            continue
        cur += line
        if cur.strip():
            out.append(cur.strip())
        cur = ""
    return out


def read_pins(text, what):
    """{(canonical name, version): {sha256}} from hash-pinned requirements, or Refused: only
    exact `name==version` lines with hashes; no option, direct URL, editable or duplicate."""
    pins = {}
    for line in logical_lines(text):
        m = REQUIREMENT.fullmatch(line)
        if not m:
            raise Refused(f"{what}: not an exact hash-pinned requirement: {line[:80]}")
        key = (canonical(m["name"]), m["version"])
        if any(k[0] == key[0] for k in pins):
            raise Refused(f"{what}: {m['name']} is pinned twice")
        pins[key] = set(re.findall(r"[0-9a-f]{64}", m["hashes"]))
    if not pins:
        raise Refused(f"{what}: no requirement")
    return pins


def parse_wheel(filename):
    m = WHEEL.fullmatch(filename)
    if not m or "/" in filename:
        raise Refused(f"not a wheel file name: {filename[:80]}")
    return (
        canonical(m["name"]),
        m["version"],
        m["py"].split("."),
        m["abi"].split("."),
        m["plat"].split("."),
    )


def plausible(filename):
    """False when the wheel can never install on the image (Linux x86_64 glibc, CPython 3.12);
    True leaves the decision to uv's completeness check."""
    _, _, pys, abis, plats = parse_wheel(filename)

    def py_ok(t):
        m = re.fullmatch(r"(?:py|cp)3(\d*)", t)
        return bool(m) and ((m[1] == "" and t == "py3") or (m[1] != "" and int(m[1]) <= 12))

    plat_ok = any(
        p in ("any", "linux_x86_64") or re.fullmatch(r"manylinux(?:1|2010|2014|_\d+_\d+)_x86_64", p)
        for p in plats
    )
    return plat_ok and any(map(py_ok, pys)) and any(a in ("none", "abi3", "cp312") for a in abis)


def export_requirements():
    """The image's requirements, exported exactly as the build exports them."""
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["/bin/sh", str(REPO / "scripts" / "uv-export-locked.sh"), str(REPO), *EXPORT],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    if done.returncode != 0:
        raise Refused(f"the lock export failed: {done.stderr.strip()[-300:]}")
    return done.stdout


def pin_sets(requirements_text):
    """(runtime pins, backend pins); requirements_text None means the backend scope only."""
    runtime = {} if requirements_text is None else read_pins(requirements_text, "requirements")
    return runtime, read_pins(BACKEND_PIN.read_text(), BACKEND_PIN.name)


def merged(a, b):
    """Both pin sets; a name and version pinned in both keeps the hashes of both."""
    return {k: a.get(k, set()) | b.get(k, set()) for k in a.keys() | b.keys()}


def lock_files():
    """{sha256: {file name}} of every wheel uv.lock records (the published file name of those
    exact bytes, from its URL)."""
    out = {}
    try:
        for p in tomllib.loads(LOCK.read_text()).get("package", []):
            for w in p.get("wheels", []):
                h, url = w.get("hash", ""), w.get("url", "")
                if h.startswith("sha256:") and url:
                    name = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
                    out.setdefault(h.removeprefix("sha256:"), set()).add(name)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError, TypeError) as exc:
        raise Refused(f"{LOCK.name} is not readable as a lock ({type(exc).__name__})") from None
    return out


def select(cache, pins, exclusive=False, locked=None):
    """{file name: (path, sha256)} of the cache files the pins name (pinned name, version and
    sha256, plausible for the image), after checking every entry; Refused on any link, partial
    or foreign entry, or any file of a pinned name and version whose bytes are not pinned. With
    `locked` (lock_files(); the runtime scope), bytes uv.lock records must carry exactly a file
    name it records for them."""
    root = Path(cache)
    if root.is_symlink() or not root.is_dir():
        raise Refused(f"{cache} is not a directory")
    wanted = {}
    for entry in sorted(root.iterdir()):
        if entry.name.endswith(".part"):
            raise Refused(f"{entry.name}: a partial download is present")
        if entry.is_symlink() or not entry.is_file():
            raise Refused(f"{entry.name}: not a regular file")
        name, version, *_ = parse_wheel(entry.name)
        if (name, version) not in pins:
            if exclusive:  # a backend-scope cache holds the backend pins and nothing else
                raise Refused(f"{entry.name}: not a file of the backend pins")
            continue  # another lock's file: kept, never staged
        digest = sha256(entry)
        if digest not in pins[(name, version)]:
            raise Refused(f"{entry.name}: its sha256 is not pinned for {name}=={version}")
        bound = False
        if locked is not None and digest in locked:
            if entry.name not in locked[digest]:
                raise Refused(
                    f"{entry.name}: uv.lock records these bytes as {sorted(locked[digest])[0]}"
                )
            bound = True
        if plausible(entry.name):
            check_tags(entry, bound)
            wanted[entry.name] = (entry, digest)
    return wanted


def check_tags(path, bound=False):
    """Refuse a wheel whose file name claims a tag its own WHEEL metadata does not: uv and pip
    choose by file name, so a pinned wheel of another platform renamed to an x86_64 name would
    otherwise be staged and installed.

    The one exception is a RETAGGED package's wheel whose metadata says exactly py3-none-any
    while its name narrows only the platform (py3-none-<platform>), and only when `bound`: uv.lock
    records exactly this file name for exactly these bytes, so a renamed file of another platform
    has already been refused by its bytes. The metadata is read and checked in every case."""
    name, _, pys, abis, plats = parse_wheel(path.name)
    claimed = {f"{p}-{a}-{pl}" for p in pys for a in abis for pl in plats}
    try:
        with zipfile.ZipFile(path) as whl:
            meta = [n for n in whl.namelist() if re.fullmatch(r"[^/]+\.dist-info/WHEEL", n)]
            if len(meta) != 1 or whl.getinfo(meta[0]).file_size > 1 << 20:
                raise Refused(f"{path.name}: not exactly one WHEEL metadata file")
            text = whl.read(meta[0]).decode("utf-8")
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        lzma.LZMAError,
        EOFError,
        RuntimeError,  # an encrypted member; NotImplementedError (an unknown compression)
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise Refused(f"{path.name}: unreadable wheel ({type(exc).__name__})") from None
    tags = {ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("Tag:")}
    if claimed <= tags:
        return
    if bound and name in RETAGGED and tags == GENERIC and pys == ["py3"] and abis == ["none"]:
        return
    raise Refused(f"{path.name}: its file name claims tags its WHEEL metadata does not")


def complete(links, requirements_file, what):
    """uv's offline answer: does `links` satisfy the pinned requirements on the image?"""
    with tempfile.TemporaryDirectory() as tmp:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "UV_OFFLINE": "1"}
        args = [
            "pip",
            "install",
            "--no-config",
            "--dry-run",
            "--offline",
            "--no-cache",
            "--no-index",
            "--find-links",
            str(links),
            "--only-binary",
            ":all:",
            "--require-hashes",
            *TARGET,
            "--target",
            str(Path(tmp) / "target"),
            "--requirement",
            str(requirements_file),
        ]
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["/bin/sh", str(REPO / "scripts" / "uv-clean.sh"), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
    if done.returncode != 0:
        detail = " ".join(done.stderr.split())[-400:]
        raise Refused(f"{what} are not complete for the image: {detail}")
    return sorted(re.findall(r"^ \+ (\S+)==(\S+)$", done.stderr, re.M))


def check_resolution(resolved, pins, what, exact):
    if not resolved:
        raise Refused(f"uv reported no packages for {what}: its output was not understood")
    got = {(canonical(n), v) for n, v in resolved}
    if not got <= set(pins) or (exact and got != set(pins)):
        raise Refused(f"{what}: uv resolved {sorted(got)}, not the pinned set")


def verify_dir(links, requirements_text):
    """Completeness of `links` for both pin sets; returns the resolved runtime count."""
    runtime, backend = pin_sets(requirements_text)
    got = []
    with tempfile.TemporaryDirectory() as tmp:
        if requirements_text is not None:
            req = Path(tmp) / "requirements.txt"
            req.write_text(requirements_text)
            got = complete(links, req, "the requirements")
            check_resolution(got, runtime, "the requirements", exact=False)
        check_resolution(
            complete(links, BACKEND_PIN, "the backend pins"),
            backend,
            "the backend pins",
            exact=True,
        )
    return len(got)


def verify(cache, requirements_text):
    runtime, backend = pin_sets(requirements_text)
    backend_only = requirements_text is None
    locked = None if backend_only else lock_files()
    files = select(cache, merged(runtime, backend), exclusive=backend_only, locked=locked)
    with tempfile.TemporaryDirectory() as tmp:
        view = Path(tmp) / "links"
        view.mkdir()
        for name, (path, _) in files.items():
            (view / name).symlink_to(path.resolve())
        n = verify_dir(view, requirements_text)
    return len(files), n


def stage(cache, out, requirements_file):
    """requirements_file None: the backend scope only."""
    requirements_text = None if requirements_file is None else Path(requirements_file).read_text()
    runtime, backend = pin_sets(requirements_text)
    backend_only = requirements_text is None
    locked = None if backend_only else lock_files()
    files = select(cache, merged(runtime, backend), exclusive=backend_only, locked=locked)
    dest = Path(out)
    dest.mkdir(mode=0o700)  # refuses an existing directory
    try:
        lines = []
        for name, (src, approved) in files.items():
            h = hashlib.sha256()
            fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f, open(dest / name, "xb") as g:
                for block in iter(lambda: f.read(1 << 20), b""):
                    h.update(block)
                    g.write(block)
            # exactly the bytes select() checked (pin, uv.lock name, tags), not any pinned bytes
            if h.hexdigest() != approved:
                raise Refused(f"the copy of {name} is not the file that was checked")
            lines.append(f"{h.hexdigest()}  {name}\n")
        n = verify_dir(dest, requirements_text)
        # Readable in the image whatever the umask (pip runs there as root; COPY keeps modes).
        for p in [dest, *dest.iterdir()]:
            p.chmod(0o755 if p.is_dir() else 0o644)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    listing = "".join(sorted(lines))
    return hashlib.sha256(listing.encode()).hexdigest(), len(lines), n


# -- fetch ------------------------------------------------------------------------------------


def _curl(url, part, timeout, cap, accept=None):
    cmd = [
        CURL,
        "-q",
        "-sS",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "10",
        "--max-time",
        str(timeout),
        "--speed-limit",
        "1024",
        "--speed-time",
        "60",
        "--max-filesize",
        str(cap),
        "-A",
        "brandsentinel-build-input",
        "-o",
        str(part),
        "-w",
        "%{http_code}",
    ]
    if accept:
        cmd += ["-H", f"Accept: {accept}"]
    env = {"PATH": "/usr/bin:/bin"}

    def limit():  # the kernel stops curl at the cap even without a Content-Length
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap + 1, cap + 1))

    p = subprocess.run(  # noqa: S603
        [*cmd, "--", url], capture_output=True, text=True, env=env, check=False, preexec_fn=limit
    )
    return p.stdout.strip() or "000", p.returncode


def files_url(url, filename):
    """Only a plain HTTPS URL on PyPI's file host whose last segment is the file name."""
    u = urlsplit(url)
    if (u.scheme, u.hostname, u.port, u.username, u.query, u.fragment) != (
        "https",
        FILES_HOST,
        None,
        None,
        "",
        "",
    ):
        raise Refused(f"{filename}: not a {FILES_HOST} HTTPS URL")
    if u.netloc != FILES_HOST or u.path.rsplit("/", 1)[-1] != filename:
        raise Refused(f"{filename}: the URL does not name this file")
    return url


def _strict_json(data):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise Refused("duplicate JSON key")
        return dict(items)

    return json.loads(data, object_pairs_hook=pairs)


def _new_part(root, stem):
    part = root / f".{stem}.{secrets.token_hex(6)}.part"
    os.close(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    return part


def lookup(root, name, version, hashes, log):
    """[(file name, URL, sha256, size cap)] for a pinned backend package uv.lock does not hold;
    None when the index could not be read."""
    part = _new_part(root, "lookup")
    try:
        status, code = _curl(
            SIMPLE.format(name), part, 120, JSON_CAP, "application/vnd.pypi.simple.v1+json"
        )
        if status != "200" or code != 0:
            log(f"not yet: the index entry of {name} (HTTP {status}, curl {code})")
            return None
        if part.stat().st_size > JSON_CAP:
            log(f"not yet: the index entry of {name} is larger than the cap")
            return None
        index = _strict_json(part.read_bytes())
    finally:
        part.unlink(missing_ok=True)
    found = []
    for f in index.get("files", []) if isinstance(index, dict) else []:
        if not isinstance(f, dict) or not isinstance(f.get("filename"), str):
            continue
        h = (f.get("hashes") or {}).get("sha256") if isinstance(f.get("hashes"), dict) else None
        if h not in hashes or not f["filename"].endswith(".whl"):
            continue
        n, v, *_ = parse_wheel(f["filename"])
        if (n, v) != (name, version):
            raise Refused(
                f"{f['filename']} has a pinned hash of {name}=={version} but another name"
            )
        size = (
            f.get("size")
            if isinstance(f.get("size"), int) and 0 < f.get("size") <= FILE_CAP
            else FILE_CAP
        )
        found.append((f["filename"], files_url(f.get("url", ""), f["filename"]), h, size))
    return found


def targets(root, requirements_text, log):
    """([(file name, URL, sha256, size cap)], [pins no file could be found for yet])."""
    runtime, backend = pin_sets(requirements_text)
    unavailable = []
    locked = {}
    for p in tomllib.loads(LOCK.read_text()).get("package", []):
        locked.setdefault((canonical(p["name"]), p["version"]), []).extend(p.get("wheels", []))
    out = []
    for key, hashes in sorted(merged(runtime, backend).items()):
        if key in locked:
            for w in locked[key]:
                h = w.get("hash", "").removeprefix("sha256:")
                name = w.get("url", "").rsplit("/", 1)[-1]
                if h in hashes:
                    size = w.get("size") if isinstance(w.get("size"), int) else FILE_CAP
                    out.append((name, files_url(w["url"], name), h, size))
        elif key in backend:
            found = lookup(root, key[0], key[1], hashes, log)
            if not found:  # unknown is not "nothing to fetch"
                unavailable.append(f"{key[0]}=={key[1]} (no pinned file found in the index)")
            out += found or []
    for name, *_ in out:
        n, v, *_ = parse_wheel(name)
        if (n, v) not in merged(runtime, backend):
            raise Refused(f"{name} is not a file of a pinned name and version")
    return [t for t in out if plausible(t[0])], unavailable


def fetch(cache, requirements_text, log=print, record=None):
    """Acquire every plausible pinned wheel not yet held; return the names still missing.
    requirements_text None: only the backend pins (build-constraints.txt) are requested.
    Each requested file is appended to `record` with its outcome."""
    record = [] if record is None else record
    root = Path(cache)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    wanted, missing = targets(root, requirements_text, log)
    for name, url, h, size in wanted:
        n, v, *_ = parse_wheel(name)
        entry = {"name": n, "version": v, "file": name, "url": url, "sha256": h, "size_cap": size}
        record.append(entry)
        dest = root / name
        if dest.is_file() and not dest.is_symlink() and sha256(dest) == h:
            entry["outcome"] = "held"
            continue
        if dest.exists() or dest.is_symlink():
            entry["outcome"] = "refused: a differing file is held"
            raise Refused(f"{name} exists and differs from its pin: inspect it, never overwritten")
        entry["outcome"] = "interrupted"  # replaced below unless an exception ends the run
        part = _new_part(root, name)
        try:
            status, code = _curl(url, part, 900, size)
            got = part.stat().st_size
            entry.update(http=status, curl=code, bytes=got)
            if status == "200" and code == 0 and got <= size and sha256(part) == h:
                part.chmod(0o444)
                os.link(part, dest)  # never replaces a file that appeared meanwhile
                entry["outcome"] = "verified"
                log(f"verified {name}")
                continue
            entry["outcome"] = "not kept"
            log(f"not yet: {name} (HTTP {status}, curl {code})")
            missing.append(name)
        finally:
            part.unlink(missing_ok=True)
    return missing


def main(argv):
    commands = ("fetch", "verify", "stage", "fetch-backend", "verify-backend", "stage-backend")
    if len(argv) < 2 or argv[0] not in commands:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, cache, rest = argv[0], argv[1], argv[2:]
    try:
        if cmd == "stage-backend":
            if len(rest) != 1:
                return 2
            digest, n, _ = stage(cache, rest[0], None)
            print(f"backend wheels: {n} files staged, list sha256 {digest}; exactly the pins")
            return 0
        if cmd == "stage":
            if len(rest) != 2:
                return 2
            digest, n, resolved = stage(cache, rest[0], rest[1])
            print(
                f"python wheels: {n} files staged, list sha256 {digest};"
                f" complete for the image ({resolved} requirements)"
            )
            return 0
        if rest:
            return 2
        requirements = None if cmd.endswith("-backend") else export_requirements()
        if cmd == "verify-backend":
            n, _ = verify(cache, None)
            print(f"verified: {n} pinned backend files, exactly the backend pins for the image")
            return 0
        if cmd == "verify":
            n, resolved = verify(cache, requirements)
            print(
                f"verified: {n} pinned files, complete for the image"
                f" ({resolved} requirements) and the backend"
            )
            return 0
        record = []
        try:
            missing = fetch(cache, requirements, record=record)
        finally:
            for entry in record:
                print("record: " + json.dumps(entry, sort_keys=True))
        print(f"missing: {len(missing)}")
        for name in missing:
            print(f"  {name}")
        return 1 if missing else 0
    except (
        Refused,
        OSError,
        UnicodeDecodeError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"refusing: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
