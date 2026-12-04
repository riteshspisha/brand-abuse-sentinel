#!/usr/bin/env python3
"""The verified local copy of the Ubuntu snapshot files the image's APT step needs (B7 U13).

    python3 -I scripts/ubuntu-snapshot-cache.py fetch  <cache dir>   acquire what is missing
    python3 -I scripts/ubuntu-snapshot-cache.py verify <cache dir> [--keyring <gpg keyring>]
    python3 -I scripts/ubuntu-snapshot-cache.py stage  <cache dir> <new dir>
    python3 -I scripts/ubuntu-snapshot-cache.py derive <cache dir> <name=version>...

docker/ubuntu-snapshot.lock names every file, in `sha256sum` format, relative to the cache
root: ubuntu/<snapshot>/dists/<suite>/InRelease, the main and universe amd64 Packages.gz of
each suite, and the pool .debs of the package closure. The Dockerfile pins the lock by its
sha256 and checks the staged copy against it again; APT then verifies the InRelease
signatures with the base image's Ubuntu archive keyring, and every index and package against
them, as for any archive. This tool adds no trust: it only refuses early.

verify and stage (offline) require:
- exactly the locked files, each a regular file (no link, no extra or partial file), each
  with its locked sha256;
- the chain: each InRelease is one clearsigned document of its suite, whose SHA256 list holds
  each locked Packages.gz with that size and hash; each locked .deb is the Filename of a
  stanza with that Size and SHA256 in a locked Packages.gz. --keyring adds gpgv on each
  InRelease (a good signature by the Ubuntu Archive Automatic Signing Key (2018)).
stage then copies the files and the lock into a new directory and hashes each copy.
fetch is bounded: one attempt per source per file per run, HTTPS only, no redirects, no proxy
or curl settings. A file is kept only when its bytes have the locked sha256; a held file is
never fetched again and a differing one is never overwritten. Sources: an InRelease only
from the snapshot; a Packages.gz from the snapshot, then archive.ubuntu.com by hash; a .deb
from the snapshot, then archive.ubuntu.com and security.ubuntu.com (the same pool path).
Timed-out bytes of a content-addressed file stay in <file>.part for the next run (verify
refuses while one exists).
derive prints a lock (to refresh it) from the cache's InRelease files and a name=version
closure; run verify --keyring on the complete cache before relying on it.
Exit: 0 ok; 1 refused or incomplete; 2 usage.
"""

import gzip
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

REPO = Path(__file__).resolve().parents[1]
LOCK = REPO / "docker" / "ubuntu-snapshot.lock"
SUITES = ("noble", "noble-updates", "noble-security")
COMPONENTS = ("main", "universe")
SNAPSHOT_ID = re.compile(r"\d{8}T\d{6}Z")
CURL = "/usr/bin/curl"
GPGV = "/usr/bin/gpgv"
FPR = "F6ECB3762474EDA9D21B7022871920D1991BC93C"  # Ubuntu Archive Automatic Signing Key (2018)


class Refused(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_lock(text):
    """[(sha256, relative path)] and the snapshot ID, or Refused. Paths are plain, relative,
    unique, under one ubuntu/<ID>/: every suite's InRelease and two Packages.gz, and .debs."""
    entries, seen = [], set()
    for n, line in enumerate(text.splitlines(), 1):
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if not m:
            raise Refused(f"lock line {n} is not '<sha256>  <path>'")
        rel = PurePosixPath(m.group(2))
        if (
            rel.is_absolute()
            or any(p in ("", ".", "..") for p in rel.parts)
            or str(rel) != m.group(2)
        ):
            raise Refused(f"lock line {n}: not a plain relative path")
        if rel in seen:
            raise Refused(f"lock line {n}: repeated path")
        seen.add(rel)
        entries.append((m.group(1), m.group(2)))
    ids = {PurePosixPath(p).parts[1] for _, p in entries if len(PurePosixPath(p).parts) > 2}
    if len(ids) != 1 or not all(PurePosixPath(p).parts[0] == "ubuntu" for _, p in entries):
        raise Refused("lock paths are not all under one ubuntu/<snapshot>/")
    snap = ids.pop()
    if not SNAPSHOT_ID.fullmatch(snap):
        raise Refused(f"snapshot ID {snap!r} is not a full UTC timestamp")
    base = f"ubuntu/{snap}/"
    want_idx = {f"{base}dists/{s}/InRelease" for s in SUITES}
    want_idx |= {
        f"{base}dists/{s}/{c}/binary-amd64/Packages.gz" for s in SUITES for c in COMPONENTS
    }
    paths = {p for _, p in entries}
    if not want_idx <= paths:
        raise Refused(f"lock lacks index files: {sorted(want_idx - paths)}")
    others = paths - want_idx
    if not others or not all(p.startswith(f"{base}pool/") and p.endswith(".deb") for p in others):
        raise Refused("lock holds files other than the suites' indexes and pool .debs")
    return entries, snap


def fields(block):
    return dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", block, re.M))


def signed_body(text, suite):
    """The clearsigned InRelease's fields and its SHA256 list {name: (sha256, size)}."""
    head, sig = "-----BEGIN PGP SIGNED MESSAGE-----\n", "\n-----BEGIN PGP SIGNATURE-----\n"
    markers = (
        "-----BEGIN PGP SIGNED MESSAGE-----",
        "-----BEGIN PGP SIGNATURE-----",
        "-----END PGP SIGNATURE-----",
    )
    if (
        not text.startswith(head)
        or text.count(sig) != 1
        or any(text.count(m) != 1 for m in markers)
        or not text.endswith("-----END PGP SIGNATURE-----\n")
    ):
        raise Refused(f"{suite} InRelease is not one clearsigned document")
    body = text[len(head) : text.index(sig)].split("\n\n", 1)[-1]
    f = fields(body)
    if (f.get("Origin"), f.get("Suite"), f.get("Codename")) != ("Ubuntu", suite, "noble"):
        raise Refused(f"{suite} InRelease is not Ubuntu's {suite}")
    listed, on = {}, False
    for line in body.splitlines():
        if line.startswith("SHA256:"):
            on = True
        elif on and line.startswith(" "):
            h, size, name = line.split()
            listed[name] = (h, int(size))
        else:
            on = False
    return listed


def stanzas(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for block in f.read().split("\n\n"):
            st = fields(block)
            if "Package" in st:
                yield st


def verify(cache, lock_text, keyring=None):
    """The snapshot ID, or Refused unless <cache> is exactly the lock's files forming the chain."""
    entries, snap = read_lock(lock_text)
    root = Path(cache)
    if root.is_symlink() or not root.is_dir():
        raise Refused(f"{cache} is not a directory")
    found = set()
    for dirpath, dirs, files in os.walk(root):
        for name in dirs + files:
            p = Path(dirpath, name)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink() or not (p.is_dir() or p.is_file()):
                raise Refused(f"{rel} is a link or not a regular file")
            if p.is_file():
                found.add(rel)
    locked = {p for _, p in entries}
    if found != locked:
        missing, extra = sorted(locked - found), sorted(found - locked)
        raise Refused(
            f"not exactly the locked files: missing {missing[:5]}, unexpected {extra[:5]}"
            f" ({len(missing)} missing, {len(extra)} unexpected)"
        )
    for h, rel in entries:
        if sha256(root / rel) != h:
            raise Refused(f"{rel} differs from the lock")
    base = f"ubuntu/{snap}/"
    digest = dict((p, h) for h, p in entries)
    debs = {p: h for p, h in digest.items() if p.startswith(f"{base}pool/")}
    matched = set()
    for suite in SUITES:
        rel = f"{base}dists/{suite}/InRelease"
        listed = signed_body((root / rel).read_text(encoding="utf-8"), suite)
        if keyring is not None:
            cmd = [
                GPGV,
                "--status-fd",
                "1",
                "--keyring",
                str(Path(keyring).resolve()),
                str(root / rel),
            ]
            p = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
            valid = [
                ln.split() for ln in p.stdout.splitlines() if ln.startswith("[GNUPG:] VALIDSIG ")
            ]
            if p.returncode != 0 or not any(v[2:3] == [FPR] for v in valid):
                raise Refused(f"{suite} InRelease: no good signature by {FPR}")
        for comp in COMPONENTS:
            name = f"{comp}/binary-amd64/Packages.gz"
            prel = f"{base}dists/{suite}/{name}"
            if listed.get(name) != (digest[prel], (root / prel).stat().st_size):
                raise Refused(f"{prel} is not the one {suite} InRelease lists")
            for st in stanzas(root / prel):
                fn = f"{base}{st.get('Filename', '')}"
                if (
                    fn in debs
                    and st.get("SHA256") == debs[fn]
                    and st.get("Size") == str((root / fn).stat().st_size)
                ):
                    matched.add(fn)
    if matched != set(debs):
        unlisted = sorted(set(debs) - matched)
        raise Refused(f"package files no locked index lists with that hash and size: {unlisted}")
    return snap


def stage(cache, out, lock_text):
    verify(cache, lock_text)
    dest = Path(out)
    if dest.exists() or dest.is_symlink():
        raise Refused(f"{out} exists")
    dest.mkdir(mode=0o755)
    entries = read_lock(lock_text)[0]
    for h, rel in entries:
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(cache) / rel, dest / rel)
        if sha256(dest / rel) != h:  # the copy too (the Dockerfile checks it once more)
            raise Refused(f"the copy of {rel} differs from the lock")
    (dest / "ubuntu-snapshot.lock").write_text(lock_text)
    # COPY keeps these modes: readable by APT's unprivileged _apt fetcher whatever the umask.
    for p in [dest, *dest.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return hashlib.sha256(lock_text.encode()).hexdigest(), len(entries)


def _curl(url, part, timeout, resume):
    cmd = [CURL, "-q", "-sS", "--proto", "=https", "--max-redirs", "0", "--connect-timeout", "10",
           "--max-time", str(timeout), "--speed-limit", "1024", "--speed-time", "60",
           "-A", "brandsentinel-build-input", "-o", str(part), "-w", "%{http_code}"]  # fmt: skip
    if resume:
        cmd += ["-C", "-"]
    env = {"PATH": "/usr/bin:/bin"}
    p = subprocess.run([*cmd, "--", url], capture_output=True, text=True, env=env, check=False)  # noqa: S603
    return p.stdout.strip() or "000", p.returncode


def sources(rel, snap, h):
    snapshot = f"https://snapshot.ubuntu.com/ubuntu/{snap}"
    tail = rel.removeprefix(f"ubuntu/{snap}/")
    if tail.endswith("/InRelease"):
        return [f"{snapshot}/{tail}"], False
    if tail.endswith("/Packages.gz"):
        byhash = f"{tail.rsplit('/', 1)[0]}/by-hash/SHA256/{h}"
        return [f"{snapshot}/{byhash}", f"https://archive.ubuntu.com/ubuntu/{byhash}"], True
    return [f"{snapshot}/{tail}", f"https://archive.ubuntu.com/ubuntu/{tail}",
            f"https://security.ubuntu.com/ubuntu/{tail}"], True  # fmt: skip


def fetch(cache, lock_text, log=print):
    """Acquire every locked file not yet held with its locked hash; return those still missing."""
    entries, snap = read_lock(lock_text)
    root = Path(cache)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    missing = []
    for h, rel in entries:
        dest = root / rel
        if dest.is_file() and not dest.is_symlink() and sha256(dest) == h:
            continue
        if dest.exists() or dest.is_symlink():
            raise Refused(f"{rel} exists and differs from the lock: inspect it, never overwritten")
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        if part.is_symlink() or (part.exists() and not part.is_file()):
            raise Refused(f"{rel}.part is not a regular file: inspect it, never written through")
        urls, addressed = sources(rel, snap, h)
        for url in urls:
            if part.exists() and not addressed:
                part.unlink()
            held = part.stat().st_size if part.exists() else 0
            status, code = _curl(url, part, 900, addressed and held > 0)
            done = status in ("200", "206") and code == 0
            if part.exists() and done and sha256(part) == h:
                part.chmod(0o444)
                part.rename(dest)
                log(f"verified {rel} from {url}")
                break
            if part.exists():
                if not addressed or done:  # not resumable, or complete with other bytes
                    part.unlink()
                elif not (status in ("200", "206") and code == 28):  # 28: timed out, resumable
                    # A failed source may have appended an error body: back to what was held.
                    if held == 0:
                        part.unlink()
                    else:
                        with part.open("r+b") as f:
                            f.truncate(held)
            log(f"not yet: {rel} from {url} (HTTP {status}, curl {code})")
        else:
            missing.append(rel)
    return missing


def derive(cache, pins, snap):
    """The lock for <cache>'s InRelease files and a name=version closure: each index hash from
    its InRelease, each .deb from its stanza in a present index that has the listed hash."""
    base = f"ubuntu/{snap}/"
    root = Path(cache)
    out, want = [], dict(p.split("=", 1) for p in pins)
    for suite in SUITES:
        rel = f"{base}dists/{suite}/InRelease"
        listed = signed_body((root / rel).read_text(encoding="utf-8"), suite)
        out.append((sha256(root / rel), rel))
        for comp in COMPONENTS:
            name = f"{comp}/binary-amd64/Packages.gz"
            out.append((listed[name][0], f"{base}dists/{suite}/{name}"))
    found = {}
    for h, rel in [e for e in out if e[1].endswith("Packages.gz")]:
        if not (root / rel).is_file() or sha256(root / rel) != h:
            print(f"derive: {rel} absent or not the listed file: not scanned", file=sys.stderr)
            continue
        for st in stanzas(root / rel):
            if want.get(st["Package"]) == st["Version"]:
                found.setdefault((st["Package"], st["Filename"]), st["SHA256"])
    names = {n for n, _ in found}
    if names != set(want) or len(found) != len(want):
        raise Refused(f"the closure does not resolve to one file per package: {sorted(found)}")
    out += [(h, f"{base}{fn}") for (_, fn), h in found.items()]
    return "".join(f"{h}  {rel}\n" for h, rel in sorted(out, key=lambda e: e[1]))


def main(argv):
    if len(argv) < 2 or argv[0] not in ("fetch", "verify", "stage", "derive"):
        print(__doc__, file=sys.stderr)
        return 2
    cmd, cache, rest = argv[0], argv[1], argv[2:]
    try:
        if cmd == "derive":
            snap = re.search(
                r"^ARG UBUNTU_SNAPSHOT=(\S+)$",
                (REPO / "docker/Dockerfile.sandbox").read_text(),
                re.M,
            )
            if snap is None:
                raise Refused("the Dockerfile names no ARG UBUNTU_SNAPSHOT")
            sys.stdout.write(derive(cache, rest, snap.group(1)))
            return 0
        lock_text = LOCK.read_text()
        if cmd == "verify":
            keyring = rest[1] if rest[:1] == ["--keyring"] and len(rest) == 2 else None
            if rest and keyring is None:
                return 2
            snap = verify(cache, lock_text, keyring)
            n = len(read_lock(lock_text)[0])
            good = ", signatures good" if keyring else ""
            print(f"verified: {n} files of snapshot {snap}, chain consistent{good}")
        elif cmd == "stage":
            if len(rest) != 1:
                return 2
            digest, n = stage(cache, rest[0], lock_text)
            print(f"apt snapshot copy: lock sha256 {digest}, {n} files")
        else:
            missing = fetch(cache, lock_text)
            print(f"missing: {len(missing)}")
            for rel in missing:
                print(f"  {rel}")
            return 1 if missing else 0
    except (
        Refused,
        OSError,
        UnicodeDecodeError,
        EOFError,
        gzip.BadGzipFile,
        ValueError,
        KeyError,
    ) as exc:
        print(f"refusing: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
