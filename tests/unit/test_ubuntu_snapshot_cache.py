# ruff: noqa: E501  (fixture lines are literal)
"""scripts/ubuntu-snapshot-cache.py: the verified local copy of the Ubuntu snapshot files (B7 U13).

The copy must be exactly docker/ubuntu-snapshot.lock (no missing, changed, extra, partial or linked
file) and form the chain InRelease -> Packages.gz -> .deb; staging refuses before anything is
copied; fetching keeps only bytes with the locked hash, never fetches a held file again, never
overwrites a differing one, and takes an InRelease only from the snapshot."""

import gzip
import hashlib
import importlib.util
import os
import stat
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts" / "ubuntu-snapshot-cache.py"
SPEC = importlib.util.spec_from_file_location("ubuntu_snapshot_cache", SCRIPT)
usc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(usc)

S = "20261128T000000Z"
B = f"ubuntu/{S}/"
SUITES = ("noble", "noble-updates", "noble-security")
FPR = usc.FPR


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _packages(stanzas: list[tuple[str, str, bytes]]) -> bytes:
    text = "".join(
        f"Package: {name}\nVersion: {ver}\nFilename: pool/main/{name[0]}/{name}/{name}_{ver}_all.deb\n"
        f"Size: {len(body)}\nSHA256: {_h(body)}\n\n"
        for name, ver, body in stanzas
    )
    return gzip.compress(text.encode(), mtime=0)


def _inrelease(suite: str, listed: dict[str, bytes]) -> bytes:
    sha = "".join(f" {_h(b)} {len(b):>16} {name}\n" for name, b in listed.items())
    return (
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n"
        f"Origin: Ubuntu\nLabel: Ubuntu\nSuite: {suite}\nCodename: noble\n"
        f"Date: Fri, 27 Nov 2026 06:17:14 UTC\nAcquire-By-Hash: yes\nSHA256:\n{sha}"
        "-----BEGIN PGP SIGNATURE-----\n\nfake\n-----END PGP SIGNATURE-----\n"
    ).encode()


DEBS = {"noble-updates": [("aa", "1.0", b"deb aa\n")], "noble": [("bb", "2.0", b"deb bb\n")]}


def _tree() -> dict[str, bytes]:
    """Every file of a consistent synthetic copy, by relative path."""
    files = {}
    for suite in SUITES:
        main = _packages(DEBS.get(suite, []))
        universe = _packages([])
        files[f"{B}dists/{suite}/main/binary-amd64/Packages.gz"] = main
        files[f"{B}dists/{suite}/universe/binary-amd64/Packages.gz"] = universe
        files[f"{B}dists/{suite}/InRelease"] = _inrelease(
            suite,
            {"main/binary-amd64/Packages.gz": main, "universe/binary-amd64/Packages.gz": universe},
        )
        for name, ver, body in DEBS.get(suite, []):
            files[f"{B}pool/main/{name[0]}/{name}/{name}_{ver}_all.deb"] = body
    return files


def _lock(files: dict[str, bytes]) -> str:
    return "".join(f"{_h(b)}  {rel}\n" for rel, b in sorted(files.items()))


def _write(root: Path, files: dict[str, bytes]) -> Path:
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(body)
    return root


@pytest.fixture
def cache(tmp_path):
    return _write(tmp_path / "cache", _tree())


LOCK = _lock(_tree())
DEB = f"{B}pool/main/a/aa/aa_1.0_all.deb"


# --- verify -----------------------------------------------------------------------------------


def test_a_complete_consistent_copy_verifies(cache):
    assert usc.verify(cache, LOCK) == S


def test_the_repository_lock_is_well_formed():
    entries, snap = usc.read_lock(usc.LOCK.read_text())
    assert len(entries) == 3 + 6 + 11 and snap == S


@pytest.mark.parametrize(
    ("case", "change"),
    [
        ("missing", lambda r: (r / DEB).unlink()),
        ("modified", lambda r: (r / DEB).write_bytes(b"deb aa, altered\n")),
        ("modified-index", lambda r: (r / f"{B}dists/noble/universe/binary-amd64/Packages.gz").write_bytes(b"x")),
        ("unexpected", lambda r: (r / f"{B}pool/main/a/aa/zz_1_all.deb").write_bytes(b"z")),
        ("unexpected-at-root", lambda r: (r / "README").write_bytes(b"z")),
        ("partial", lambda r: (r / f"{DEB}.part").write_bytes(b"d")),
        ("link-file", lambda r: ((r / DEB).unlink(), (r / DEB).symlink_to(r / f"{B}dists/noble/InRelease"))),
        ("link-dir", lambda r: (r / f"{B}pool/x").symlink_to(r / f"{B}pool/main")),
        ("fifo", lambda r: os.mkfifo(r / f"{B}pool/fifo")),
    ],
)  # fmt: skip
def test_verify_refuses_a_copy_that_is_not_exactly_the_lock(cache, case, change):
    change(cache)
    with pytest.raises(usc.Refused):
        usc.verify(cache, LOCK)


def test_verify_refuses_a_cache_path_that_is_a_link(cache, tmp_path):
    (tmp_path / "alias").symlink_to(cache)
    with pytest.raises(usc.Refused):
        usc.verify(tmp_path / "alias", LOCK)


@pytest.mark.parametrize(
    ("case", "lock"),
    [
        ("malformed", LOCK.replace("  ", " ", 1)),
        ("absolute", LOCK + f"{'0' * 64}  /etc/passwd\n"),
        ("dotdot", LOCK + f"{'0' * 64}  {B}pool/../../x.deb\n"),
        ("repeated", LOCK + LOCK.splitlines(keepends=True)[0]),
        ("two-snapshots", LOCK + f"{'0' * 64}  ubuntu/20240101T000000Z/pool/x.deb\n"),
        ("not-a-timestamp", LOCK.replace(S, "latest")),
        ("index-missing", "".join(ln for ln in LOCK.splitlines(True) if "noble-security/InRelease" not in ln)),
        ("other-file", LOCK + f"{'0' * 64}  {B}dists/noble/Release\n"),
        ("no-packages", "".join(ln for ln in LOCK.splitlines(True) if "/pool/" not in ln)),
        ("empty", ""),
    ],
)  # fmt: skip
def test_a_malformed_lock_is_refused(cache, case, lock):
    with pytest.raises(usc.Refused):
        usc.verify(cache, lock)


def _relock(root: Path, rel: str, body: bytes) -> str:
    (root / rel).write_bytes(body)
    files = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    return _lock(files)


def test_verify_refuses_an_index_its_inrelease_does_not_list(cache):
    # the lock and the files agree, the chain does not: InRelease lists the original index
    lock = _relock(
        cache,
        f"{B}dists/noble/main/binary-amd64/Packages.gz",
        _packages(DEBS["noble"] + [("cc", "1", b"c")]),
    )
    with pytest.raises(usc.Refused, match="InRelease lists"):
        usc.verify(cache, lock)


def test_verify_refuses_a_package_no_locked_index_lists(cache):
    lock = _relock(cache, DEB, b"a different package with its own hash\n")
    with pytest.raises(usc.Refused, match="no locked index lists"):
        usc.verify(cache, lock)


@pytest.mark.parametrize(
    "inrelease",
    [
        lambda b: b.replace(b"Suite: noble-updates", b"Suite: noble-proposed"),
        lambda b: b.replace(b"Origin: Ubuntu", b"Origin: Elsewhere"),
        lambda b: b + b"Appended: after the signature\n",
        lambda b: b.replace(b"-----BEGIN PGP SIGNED MESSAGE-----\n", b""),
        lambda b: b.replace(b"-----BEGIN PGP SIGNATURE-----", b"-----BEGIN PGP SIGNATURE-----\n-----BEGIN PGP SIGNATURE-----"),
    ],
)  # fmt: skip
def test_verify_refuses_an_inrelease_that_is_not_ubuntus_clearsigned_suite(cache, inrelease):
    rel = f"{B}dists/noble-updates/InRelease"
    lock = _relock(cache, rel, inrelease((cache / rel).read_bytes()))
    with pytest.raises(usc.Refused):
        usc.verify(cache, lock)


def _fake_gpgv(tmp_path, monkeypatch, out: str, code: int):
    gpgv = tmp_path / "gpgv"
    gpgv.write_text(f"#!/bin/sh\nprintf '%s\\n' '{out}'\nexit {code}\n")
    gpgv.chmod(stat.S_IRWXU)
    monkeypatch.setattr(usc, "GPGV", str(gpgv))


def test_signatures_are_checked_when_a_keyring_is_given(cache, tmp_path, monkeypatch):
    _fake_gpgv(tmp_path, monkeypatch, f"[GNUPG:] VALIDSIG {FPR} 2026-11-27 0 4 0 1 10 00 {FPR}", 0)
    assert usc.verify(cache, LOCK, keyring=tmp_path / "k.gpg") == S


@pytest.mark.parametrize(
    ("out", "code"),
    [("[GNUPG:] BADSIG 871920D1991BC93C x", 1), ("[GNUPG:] VALIDSIG 0123456789ABCDEF0123456789ABCDEF01234567 x", 0), ("", 0)],
)  # fmt: skip
def test_a_bad_or_foreign_signature_is_refused(cache, tmp_path, monkeypatch, out, code):
    _fake_gpgv(tmp_path, monkeypatch, out, code)
    with pytest.raises(usc.Refused, match="signature"):
        usc.verify(cache, LOCK, keyring=tmp_path / "k.gpg")


# --- stage ------------------------------------------------------------------------------------


def test_stage_copies_exactly_the_locked_files_and_the_lock(cache, tmp_path):
    digest, n = usc.stage(cache, tmp_path / "out", LOCK)
    assert digest == _h(LOCK.encode()) and n == len(_tree())
    got = {
        p.relative_to(tmp_path / "out").as_posix(): p.read_bytes()
        for p in (tmp_path / "out").rglob("*")
        if p.is_file()
    }
    assert got == {**_tree(), "ubuntu-snapshot.lock": LOCK.encode()}


def test_stage_creates_nothing_when_the_cache_is_refused(cache, tmp_path):
    (cache / DEB).unlink()
    with pytest.raises(usc.Refused):
        usc.stage(cache, tmp_path / "out", LOCK)
    assert not (tmp_path / "out").exists()


def test_stage_refuses_an_existing_destination(cache, tmp_path):
    (tmp_path / "out").mkdir()
    with pytest.raises(usc.Refused, match="exists"):
        usc.stage(cache, tmp_path / "out", LOCK)


def test_stage_modes_do_not_depend_on_the_umask(cache, tmp_path):
    old = os.umask(0o077)
    try:
        usc.stage(cache, tmp_path / "out", LOCK)
    finally:
        os.umask(old)
    for p in [tmp_path / "out", *(tmp_path / "out").rglob("*")]:
        assert stat.S_IMODE(p.stat().st_mode) == (0o755 if p.is_dir() else 0o644), p


def test_stage_refuses_a_copy_that_differs_from_the_lock(cache, tmp_path, monkeypatch):
    # The cache changes between verify and the copy (or the copy goes wrong): the copy is hashed.
    real = usc.shutil.copyfile

    def tampering_copy(src, dst):
        real(src, dst)
        if str(dst).endswith(".deb"):
            Path(dst).write_bytes(b"not the locked bytes")

    monkeypatch.setattr(usc.shutil, "copyfile", tampering_copy)
    with pytest.raises(usc.Refused, match=r"the copy of .* differs from the lock"):
        usc.stage(cache, tmp_path / "out", LOCK)


def test_the_cli_stage_refuses_with_exit_1_and_a_message(cache, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(usc, "LOCK", tmp_path / "lock")
    (tmp_path / "lock").write_text(LOCK)
    (cache / DEB).write_bytes(b"changed")
    assert usc.main(["stage", str(cache), str(tmp_path / "out")]) == 1
    assert "refusing:" in capsys.readouterr().err
    assert usc.main(["verify"]) == 2 and usc.main(["bogus", "x"]) == 2


# --- fetch ------------------------------------------------------------------------------------


class FakeNet:
    """Serves the synthetic tree by URL suffix; records every request."""

    def __init__(self, serve, status=None):
        self.serve, self.status, self.calls = serve, status or (lambda url: "200"), []

    def __call__(self, url, part, timeout, resume):
        self.calls.append((url, resume))
        st = self.status(url)
        body = self.serve(url)
        if st in ("200", "206") and body is not None:
            mode = "ab" if resume else "wb"
            with open(part, mode) as f:
                f.write(body)
            return st, 0
        return st, 22


def _by_suffix(files):
    def serve(url):
        for rel, body in files.items():
            tail = rel.removeprefix(B)
            if url.endswith(tail):
                return body
            if tail.endswith("Packages.gz") and url.endswith(f"by-hash/SHA256/{_h(body)}"):
                return body
        return None

    return serve


def test_fetch_acquires_every_file_and_the_result_verifies(tmp_path, monkeypatch):
    net = FakeNet(_by_suffix(_tree()))
    monkeypatch.setattr(usc, "_curl", net)
    assert usc.fetch(tmp_path / "c", LOCK, log=lambda m: None) == []
    assert usc.verify(tmp_path / "c", LOCK) == S
    assert all(u.startswith(f"https://snapshot.ubuntu.com/ubuntu/{S}/") for u, _ in net.calls)
    assert any("/by-hash/SHA256/" in u for u, _ in net.calls)


def test_fetch_never_requests_a_file_already_held(cache, monkeypatch):
    net = FakeNet(_by_suffix(_tree()))
    monkeypatch.setattr(usc, "_curl", net)
    assert usc.fetch(cache, LOCK, log=lambda m: None) == [] and net.calls == []


def test_fetch_falls_back_to_the_archive_for_a_package_and_keeps_only_the_locked_bytes(
    cache, monkeypatch
):
    (cache / DEB).unlink()
    serve = lambda url: b"tampered\n" if "snapshot" in url else _by_suffix(_tree())(url)  # noqa: E731
    net = FakeNet(serve)
    monkeypatch.setattr(usc, "_curl", net)
    assert usc.fetch(cache, LOCK, log=lambda m: None) == []
    assert [u.split("/")[2] for u, _ in net.calls] == ["snapshot.ubuntu.com", "archive.ubuntu.com"]
    assert (cache / DEB).read_bytes() == b"deb aa\n" and not (cache / f"{DEB}.part").exists()
    assert usc.verify(cache, LOCK) == S


def test_an_inrelease_comes_only_from_the_snapshot(cache, monkeypatch):
    rel = f"{B}dists/noble/InRelease"
    (cache / rel).unlink()
    net = FakeNet(lambda url: None, status=lambda url: "503")
    monkeypatch.setattr(usc, "_curl", net)
    assert usc.fetch(cache, LOCK, log=lambda m: None) == [rel]
    assert [u for u, _ in net.calls] == [
        f"https://snapshot.ubuntu.com/ubuntu/{S}/dists/noble/InRelease"
    ]


def test_fetch_reports_what_stays_missing_and_leaves_no_partial_file(cache, monkeypatch):
    (cache / DEB).unlink()
    monkeypatch.setattr(usc, "_curl", FakeNet(lambda url: b"wrong", status=lambda url: "200"))
    assert usc.fetch(cache, LOCK, log=lambda m: None) == [DEB]
    assert not (cache / DEB).exists() and not (cache / f"{DEB}.part").exists()


def test_fetch_never_overwrites_a_held_file_that_differs(cache, monkeypatch):
    (cache / DEB).write_bytes(b"something else")
    net = FakeNet(_by_suffix(_tree()))
    monkeypatch.setattr(usc, "_curl", net)
    with pytest.raises(usc.Refused, match="never overwritten"):
        usc.fetch(cache, LOCK, log=lambda m: None)
    assert (cache / DEB).read_bytes() == b"something else" and net.calls == []


def test_a_timed_out_partial_package_is_resumed_and_kept_only_when_complete(cache, monkeypatch):
    (cache / DEB).unlink()
    body = b"deb aa\n"
    calls = []

    def curl(url, part, timeout, resume):
        calls.append(resume)
        if len(calls) == 1:  # snapshot: half, then a timeout
            Path(part).write_bytes(body[:3])
            return "200", 28
        if len(calls) == 2:  # archive: the rest, resumed
            with open(part, "ab") as f:
                f.write(body[3:])
            return "206", 0
        raise AssertionError("one attempt per source")

    monkeypatch.setattr(usc, "_curl", curl)
    assert usc.fetch(cache, LOCK, log=lambda m: None) == []
    assert calls == [False, True] and (cache / DEB).read_bytes() == body


def test_a_partial_inrelease_is_never_resumed(cache, monkeypatch):
    rel = f"{B}dists/noble/InRelease"
    (cache / rel).unlink()
    (cache / f"{rel}.part").write_bytes(b"-----BEGIN PGP")
    seen = []

    def curl(url, part, timeout, resume):
        seen.append((resume, Path(part).exists()))
        return "503", 22

    monkeypatch.setattr(usc, "_curl", curl)
    usc.fetch(cache, LOCK, log=lambda m: None)
    assert seen == [(False, False)] and not (cache / f"{rel}.part").exists()


# --- derive -----------------------------------------------------------------------------------


def test_derive_reproduces_the_lock_from_the_signed_metadata(cache):
    assert usc.derive(cache, ["aa=1.0", "bb=2.0"], S) == LOCK


def test_derive_refuses_a_closure_that_does_not_resolve(cache):
    with pytest.raises(usc.Refused):
        usc.derive(cache, ["aa=1.0", "bb=9.9"], S)


@pytest.mark.parametrize("resume", [False, True])
def test_curl_is_https_only_without_redirects_config_or_caller_environment(monkeypatch, resume):
    seen = {}

    class Done:
        stdout, returncode = "200", 0

    def run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw["env"]
        return Done()

    monkeypatch.setattr(usc.subprocess, "run", run)
    assert usc._curl("https://snapshot.ubuntu.com/x", "/nonexistent/p", 30, resume) == ("200", 0)
    argv = seen["argv"]
    assert argv[0] == "/usr/bin/curl" and argv[1] == "-q"  # -q first: no .curlrc
    assert argv[argv.index("--proto") + 1] == "=https"
    assert argv[argv.index("--max-redirs") + 1] == "0"
    assert argv[-2:] == ["--", "https://snapshot.ubuntu.com/x"]
    assert ("-C" in argv) is resume
    assert seen["env"] == {"PATH": "/usr/bin:/bin"}  # no proxy or CURL_* variables


@pytest.mark.parametrize("dangling", [True, False])
def test_fetch_refuses_a_partial_file_that_is_a_link(cache, tmp_path, monkeypatch, dangling):
    target = tmp_path / "elsewhere"
    if not dangling:
        target.write_bytes(b"")
    (cache / DEB).unlink()
    (cache / (DEB + ".part")).symlink_to(target)
    monkeypatch.setattr(usc, "_curl", lambda *a: pytest.fail("curl must not run"))
    with pytest.raises(usc.Refused, match="not a regular file"):
        usc.fetch(cache, LOCK, log=lambda m: None)
    assert dangling is not target.exists()


def test_a_partial_kept_for_resume_survives_a_later_failing_source(cache, monkeypatch):
    body = _tree()[DEB]
    (cache / DEB).unlink()
    calls = []

    def net(url, part, timeout, resume):
        calls.append((url, resume))
        if len(calls) == 1:  # snapshot: times out after half the bytes
            Path(part).write_bytes(body[: len(body) // 2])
            return "200", 28
        if len(calls) == 2:  # archive: an error page appended to the partial
            with open(part, "ab") as f:
                f.write(b"<html>503</html>")
            return "503", 22
        with open(part, "ab") as f:  # security: resumes from the kept bytes
            f.write(body[len(body) // 2 :])
        return "206", 0

    monkeypatch.setattr(usc, "_curl", net)
    assert usc.fetch(cache, LOCK, log=lambda m: None) == []
    assert [r for _, r in calls] == [False, True, True]
    assert (cache / DEB).read_bytes() == body
