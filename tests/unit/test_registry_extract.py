"""Provisional registry extraction: what is requested, what is added, what is refused."""

import asyncio
import json
from types import SimpleNamespace

import pytest
import yaml
from tests.conftest import REGISTRY_PATH

from brandsentinel.config import FetchSettings
from brandsentinel.net.fetcher import Body, FetchResult, Hop, TlsInfo
from brandsentinel.registry import extract as E
from brandsentinel.registry.accounts import parse_account
from brandsentinel.registry.loader import RegistryError, load_registry
from brandsentinel.registry.robots import parse_robots

HOME = "https://isha.sadhguru.org/"
HANDLES = "https://isha.sadhguru.org/en/official-digital-handles"
ROBOTS = "https://isha.sadhguru.org/robots.txt"
PAGE = """<html><head><title>Official handles</title>
<meta property="og:site_name" content="Isha&#8203; Foundation">
<meta property="og:image" content="https://cdn.example.net/og.png">
<link rel="icon" href="/favicon.png">
<script type="application/ld+json">{"@graph": [{"@type": "Organization", "name": "Isha",
 "sameAs": ["https://www.youtube.com/@Sadhguru", "javascript:alert(1)"]}]}</script>
<script type="application/ld+json">{broken</script></head><body>
<a href="https://instagram.com/IshaFoundation/?hl=en">ig</a>
<a href="https://www.instagram.com/ishafoundation">again</a>
<a href="https://www.facebook.com/sharer/sharer.php?u=x">share</a>
<a href="https://x.com/ishafoundation/status/1">post</a>
<a href="https://isha-donate.example.com/pay">partner?</a><a href="/about">own</a>
<a href="http://[">malformed</a>
<img src="/img/isha-logo.png" alt="logo"></body></html>"""


class FakeFetcher:
    """Answers from a table; records every request. Anything else is a 404."""

    settings = FetchSettings(max_redirects=0)

    def __init__(self, table):
        self.table, self.urls, self.kwargs = table, [], []

    async def fetch(self, url, **kw):
        self.urls.append(url)
        self.kwargs.append(kw)
        spec = {"status": 404, "body": None, "final": url, "outcome": "ok"}
        spec |= self.table.get(url, {})
        r = FetchResult(url, kw["mode"], kw["purpose"], "t", outcome=spec["outcome"])
        r.status, r.final_url = spec["status"], spec["final"]
        r.hops = [Hop(url, "h", 443, tls=TlsInfo("verified"), location=spec.get("location"))]
        if r.hops[0].location:  # what the real fetcher answers with max_redirects=0
            r.outcome = "redirect_limit"
        if spec["body"] is not None:
            r.body = Body(kw["accept"][0], "utf-8", None, data=spec["body"].encode())
            r.body.truncated = spec.get("truncated")
        return r


def ok(body, **kw):
    return {"status": 200, "body": body, **kw}


@pytest.fixture
def registry():
    return load_registry(REGISTRY_PATH)[0]


def run(registry, table, *pages):
    fetcher, slept = FakeFetcher(table), []

    async def sleep(seconds):
        slept.append(seconds)

    targets = E.parse_targets([f"isha-foundation={p}" for p in pages or (HANDLES,)], registry)
    entries, report = asyncio.run(E.extract(targets, registry, fetcher, sleep=sleep))
    return SimpleNamespace(entries=entries, report=report, fetcher=fetcher, slept=slept)


def test_an_official_page_yields_only_unverified_candidates(registry):
    r = run(registry, {HANDLES: ok(PAGE)})
    assert [a["url"] for a in r.entries["accounts"]] == [
        "https://www.instagram.com/ishafoundation", "https://www.youtube.com/@sadhguru",
    ]  # fmt: skip
    assert [a["url"] for a in r.entries["reference_assets"]] == [
        "https://isha.sadhguru.org/favicon.png", "https://isha.sadhguru.org/img/isha-logo.png",
    ]  # fmt: skip
    for items in r.entries.values():
        for e in items:
            assert e["status"] == "candidate" and e["provenance"][0]["source"] == HANDLES
            assert "verified_by" not in e["provenance"][0]
    # A linked domain and an image on another host are reported, never added.
    assert "domains" not in r.entries
    assert [d["domain"] for d in r.report.linked_domains] == [
        "example.com",
    ]
    assert [q["url"] for q in r.report.questionable_links] == [
        "https://www.facebook.com/sharer/sharer.php?u=x",
        "https://x.com/ishafoundation/status/1",
    ]
    assert [i["url"] for i in r.report.offsite_images] == ["https://cdn.example.net/og.png"]
    assert [n["name"] for n in r.report.names] == ["Official handles", "Isha Foundation", "Isha"]


def test_what_a_person_must_judge_is_reported_with_its_link_and_label(registry):
    page = """<a href="https://www.facebook.com/SadhguruOther">facebook.com/Sadhguru</a>
      <a href="https://www.youtube.com/dhyanalinga.official">youtube.com/@Dhyanalinga</a>
      <a href="http://instagram.co/linga.bhairavi">instagram.co/linga.bhairavi</a>
      <a href="https://shop.sadhguru.org/x"><style>.a{b:c}</style>Shop</a>
      <a href="https://x.com/cpsavesoil">x.com/cpsavesoil</a>
      <a href="https://x.com/SJV_Hindi">x.com/SJV_Hindi</a>
      <header><img src="/search.svg" alt="Sadhguru"><img src="/logo.svg"></header>"""
    r = run(registry, {HANDLES: ok(page)})
    doubts = {q["url"]: q["why"] for q in r.report.questionable_links}
    assert doubts == {
        "https://www.facebook.com/SadhguruOther": "the label names another account",
        "https://www.youtube.com/dhyanalinga.official": "on a platform, but not an account form",
    }
    # A look-alike of a platform is never corrected into an account.
    assert [(d["domain"], d["label"]) for d in r.report.linked_domains] == [
        ("instagram.co", "instagram.co/linga.bhairavi")
    ]
    assert [h["host"] for h in r.report.own_hosts] == ["shop.sadhguru.org"]
    assert {a["handle"]: a["brand"] for a in r.entries["accounts"]} == {
        "sadhguruother": "sadhguru", "cpsavesoil": "save-soil", "sjv_hindi": "isha-foundation",
    }  # fmt: skip
    assert "brand guessed" in r.entries["accounts"][0]["provenance"][0]["note"]
    logos = [a["url"] for a in r.entries["reference_assets"] if a["kind"] == "logo"]
    assert logos == ["https://isha.sadhguru.org/logo.svg"]


def test_only_the_named_pages_and_robots_are_requested_slowly_and_verified(registry):
    r = run(registry, {HOME: ok(PAGE), HANDLES: ok(PAGE)}, HOME, HANDLES)
    assert r.fetcher.urls == [ROBOTS, HOME, HANDLES]  # no link was followed, robots read once
    assert r.slept == [E.MIN_DELAY] * 2
    for kw in r.fetcher.kwargs:
        assert (kw["mode"], kw["purpose"]) == ("verified", "reference")
        assert kw["host_allowed"]("isha.sadhguru.org")
        assert not kw["host_allowed"]("sadhguru.org") and not kw["host_allowed"]("evil.test")
    assert r.report.already_known > 0  # the second page repeats the first one's entries


@pytest.mark.parametrize(
    ("robots", "why"),
    [
        (ok("User-agent: *\nDisallow: /en/"), "disallows it"),
        (ok("User-agent: *\nDisallow: /*/official-"), "disallows it"),
        ({"status": 503}, "unreadable"),
        ({"status": 403}, "unreadable"),
        ({"status": 200}, "unreadable"),  # not text/plain: the fetcher kept no body
        (ok("User-agent: *\nAllow: /", truncated="decoded_cap"), "unreadable"),
        ({"outcome": "timeout", "status": None}, "unavailable"),
        (ok("User-agent: *\nCrawl-delay: 3600"), "crawl delay"),
    ],
)
def test_robots_refusal_or_failure_means_the_page_is_not_fetched(registry, robots, why):
    r = run(registry, {ROBOTS: robots, HANDLES: ok(PAGE)})
    assert r.fetcher.urls == [ROBOTS]
    assert r.report.pages[0]["result"] == "skipped" and why in r.report.pages[0]["why"]
    assert not any(r.entries.values())


def test_a_crawl_delay_is_honoured(registry):
    r = run(registry, {ROBOTS: ok("User-agent: *\nCrawl-delay: 20"), HANDLES: ok(PAGE)})
    assert r.slept == [20.0]


def test_redirects_are_spaced_and_counted_one_request_each(registry):
    moved = {"status": 301, "location": "/en/handles#top"}
    r = run(registry, {HANDLES: moved, HOME + "en/handles": ok(PAGE)})
    assert r.fetcher.urls == [ROBOTS, HANDLES, HOME + "en/handles"]
    assert r.slept == [E.MIN_DELAY] * 2 and r.report.requests == 3
    assert r.report.pages[0]["result"] == "read"
    assert [row["url"] for row in r.report.log] == r.fetcher.urls


@pytest.mark.parametrize(
    "location",
    ["/private/x", "https://sadhguru.org/", "http://isha.sadhguru.org/", "https://evil.test/",
     "https://isha.sadhguru.org.evil.test/", "http://["],
)  # fmt: skip
def test_a_refused_redirect_target_is_never_requested(registry, location):
    robots = ok("User-agent: *\nDisallow: /private")
    r = run(registry, {ROBOTS: robots, HANDLES: {"status": 302, "location": location}})
    assert r.fetcher.urls == [ROBOTS, HANDLES]
    assert r.report.pages[0]["result"] == "refused" and not any(r.entries.values())


def test_a_redirect_loop_stops_within_the_announced_budget(registry):
    loop = {"status": 302, "location": HANDLES}
    r = run(registry, {ROBOTS: {"status": 302, "location": ROBOTS}, HANDLES: loop, HOME: loop})
    assert r.fetcher.urls == [ROBOTS] * 6  # robots.txt unknown: no page is requested
    r = run(registry, {HANDLES: loop, HOME: loop}, HOME, HANDLES)
    assert len(r.fetcher.urls) == 13 and not any(r.entries.values())
    targets = E.parse_targets([f"sadhguru={HOME}", f"sadhguru={HANDLES}"], registry)
    assert E.most_requests(targets) == 18


def test_a_fetcher_that_follows_redirects_itself_is_refused(registry):
    fetcher = FakeFetcher({})
    fetcher.settings = FetchSettings()
    with pytest.raises(E.ExtractError):
        asyncio.run(E.extract(E.parse_targets([f"sadhguru={HOME}"], registry), registry, fetcher))
    assert fetcher.urls == [] and E._default_fetcher().settings.max_redirects == 0


def test_a_partial_page_is_discarded(registry):
    r = run(registry, {HANDLES: ok(PAGE, truncated="raw_cap")})
    assert r.report.pages[0]["result"] == "refused" and not any(r.entries.values())


@pytest.mark.parametrize(
    "spec",
    [
        "isha-foundation=http://isha.sadhguru.org/",
        "isha-foundation=https://isha.sadhguru.org:8443/",
        "isha-foundation=https://user@isha.sadhguru.org/",
        "isha-foundation=https://sadhguru.org.evil.test/",
        "isha-foundation=https://evil.test/",
        "isha-foundation=https://127.0.0.1/",
        "nobody=https://isha.sadhguru.org/",
        "isha-foundation",
    ],
)
def test_pages_outside_the_registry_s_official_domains_are_refused(registry, spec):
    with pytest.raises(E.ExtractError):
        E.parse_targets([spec], registry)


def test_the_number_of_pages_is_bounded(registry):
    with pytest.raises(E.ExtractError):
        E.parse_targets([f"sadhguru={HOME}{i}" for i in range(E.MAX_PAGES + 1)], registry)
    with pytest.raises(E.ExtractError):
        E.parse_targets([], registry)


def _main(tmp_path, *extra, table=None):
    fetcher = FakeFetcher(table or {HANDLES: ok(PAGE)})

    async def sleep(_):
        pass

    out = tmp_path / "provisional.yaml"
    argv = ["--registry", str(REGISTRY_PATH), "--page", f"isha-foundation={HANDLES}"]
    return E.main([*argv, "--out", str(out), *extra], fetcher=fetcher, sleep=sleep), fetcher, out


def test_without_fetch_nothing_is_requested_or_written(tmp_path, capsys):
    code, fetcher, out = _main(tmp_path)
    assert code == 0 and fetcher.urls == [] and not out.exists()
    printed = capsys.readouterr().out
    assert ROBOTS in printed and HANDLES in printed and "nothing was requested" in printed


def test_the_written_registry_is_valid_and_suppresses_nothing_new(tmp_path, registry):
    before = REGISTRY_PATH.read_bytes()
    code, _, out = _main(tmp_path, "--fetch")
    assert code == 0 and REGISTRY_PATH.read_bytes() == before
    new, report = load_registry(out)
    assert new.suppressing_domains() == registry.suppressing_domains()
    assert new.domains == registry.domains and new.brands == registry.brands
    assert report.counts["accounts"] == {"candidate": 2}
    assert json.loads((tmp_path / "provisional.yaml.report.json").read_text())["requests"] == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "provisional.yaml", "provisional.yaml.report.json",
    ]  # fmt: skip
    # Matching is unchanged: accounts and references take no part in it.
    from brandsentinel.matching.matcher import Matcher

    name = "sadhguru-donate.example.org"
    old_hits, new_hits = Matcher(registry).match(name).hits, Matcher(new).match(name).hits
    assert old_hits == new_hits and old_hits


def test_an_existing_output_is_never_replaced_and_failure_writes_nothing(tmp_path):
    code, fetcher, out = _main(tmp_path, "--fetch", table={ROBOTS: {"status": 500}})
    assert code == 1 and not list(tmp_path.iterdir())
    out.write_text("mine")
    code, fetcher, out = _main(tmp_path, "--fetch")
    assert code == 2 and fetcher.urls == [] and out.read_text() == "mine"


def test_a_failed_final_write_leaves_nothing_behind(tmp_path, monkeypatch):
    def link(*_):
        raise FileExistsError("appeared meanwhile")

    monkeypatch.setattr(E.os, "link", link)
    code, _, _ = _main(tmp_path, "--fetch")
    assert code == 2 and not list(tmp_path.iterdir())


def test_kept_bytes_are_named_by_their_digest_and_never_overwrite(tmp_path):
    keep = tmp_path / "pages"
    code, _, out = _main(tmp_path, "--fetch", "--keep", str(keep))
    report = json.loads((tmp_path / "provisional.yaml.report.json").read_text())
    assert code == 0 and [p.name for p in keep.iterdir()] == [report["pages"][0]["sha256"]]
    assert next(keep.iterdir()).read_bytes() == PAGE.encode()
    out.unlink()
    code, fetcher, _ = _main(tmp_path, "--fetch", "--keep", str(keep))
    assert code == 2 and fetcher.urls == []


def test_root_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(E.os, "geteuid", lambda: 0)
    code, fetcher, _ = _main(tmp_path, "--fetch")
    assert code == 2 and fetcher.urls == []


# --- accounts ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://m.facebook.com/IshaFoundation/", ("facebook", "ishafoundation")),
        ("http://twitter.com/SadhguruJV?s=20", ("x", "sadhgurujv")),
        ("https://www.youtube.com/channel/UCabcDEF", ("youtube", "channel/UCabcDEF")),
        ("https://www.linkedin.com/company/Isha-F/", ("linkedin", "company/isha-f")),
        ("https://t.me/s/sadhguru", ("telegram", "sadhguru")),
        ("https://www.threads.net/@sadhguru", ("threads", "sadhguru")),
        ("https://www.tiktok.com/@Sadhguru.X?lang=en", ("tiktok", "sadhguru.x")),
        ("https://www.instagram.com/sadhgurutelugu/reels/", ("instagram", "sadhgurutelugu")),
        ("https://www.facebook.com/profile.php?id=61559300803465",
         ("facebook", "id/61559300803465")),
        ("https://www.facebook.com/people/A-B/61559181081316/", ("facebook", "id/61559181081316")),
        ("https://www.youtube.com/@SadhguruRom%C3%A2n%C4%83",
         ("youtube", "sadhgururom\u00e2n\u0103")),
        ("https://www.youtube.com/@\uc0ac\ub4dc\uad6c\ub8e8",
         ("youtube", "\uc0ac\ub4dc\uad6c\ub8e8")),
    ],
)  # fmt: skip
def test_account_links_have_one_canonical_form(url, expected):
    ref = parse_account(url)
    assert (ref.platform, ref.handle) == expected
    assert parse_account(ref.url) == ref  # stable


@pytest.mark.parametrize(
    "url",
    [
        None, "", "javascript:alert(1)", "https://facebook.com.evil.test/isha",
        "https://evil.test/facebook.com/isha", "https://x.com/intent/tweet", "https://x.com/",
        "https://x.com@evil.test/isha", "https://user@x.com/isha", "https://x.com:8443/isha",
        "https://www.instagram.com/p/abc/", "https://www.youtube.com/watch?v=1",
        "https://www.tiktok.com/sadhguru", "https://www.tiktok.com/@a/video/1",
        "https://www.instagram.com/a/followers/", "https://instagram.co/linga.bhairavi",
        "https://www.facebook.com/profile.php", "https://www.facebook.com/profile.php?id=1&id=2",
        "https://www.facebook.com/profile.php?id=abcdef", "https://www.facebook.com/people/a/b",
        "https://www.youtube.com/@a%E2%80%AEb%C4%83", "https://www.youtube.com/@%FF",
        "https://www.youtube.com/@%E2%80%8B", "https://www.youtube.com/@",
        "https://www.youtube.com/@%C4%83%2F..", "https://www.youtube.com/@%C4%83%3Cb%3E",
        "https://x.com/%3Cscript%3E", "http://[", "https://x.com/..",
    ],
)  # fmt: skip
def test_links_that_are_not_accounts(url):
    assert parse_account(url) is None


def test_registry_accounts_are_checked(tmp_path):
    data = yaml.safe_load(REGISTRY_PATH.read_text())
    prov = [{"source": "t", "recorded_by": "t", "recorded_at": "2026-12-20"}]
    good = {"platform": "x", "handle": "isha", "url": "https://x.com/isha",
            "brand": "isha-foundation", "status": "candidate", "provenance": prov}  # fmt: skip

    def load(*accounts):
        path = tmp_path / "r.yaml"
        path.write_text(yaml.safe_dump(data | {"accounts": list(accounts)}))
        return load_registry(path)

    assert load(good)[1].counts["accounts"] == {"candidate": 1}
    for bad in (
        [good, good], [good | {"brand": "nobody"}], [good | {"url": "https://evil.test/isha"}],
        [good | {"handle": "other"}], [good | {"status": "confirmed"}],
    ):  # fmt: skip
        with pytest.raises(RegistryError):
            load(*bad)


# --- robots.txt ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "path", "allowed"),
    [
        ("", "/a", True),
        ("User-agent: *\nDisallow:", "/a", True),
        ("User-agent: *\nDisallow: /", "/a", False),
        ("User-agent: *\nDisallow: /\nAllow: /en/", "/en/x", True),  # longest match
        ("User-agent: *\nAllow: /en\nDisallow: /en", "/en", True),  # a tie allows
        ("User-agent: *\nDisallow: /*.pdf$", "/a/b.pdf", False),
        ("User-agent: *\nDisallow: /*.pdf$", "/a/b.pdf?x=1", True),
        ("User-agent: *\nDisallow: /*?s=", "/find?s=1", False),
        ("User-agent: *\nDisallow: /a*a$", "/a", True),
        ("User-agent: other\nDisallow: /", "/a", True),
        ("User-agent: *\nDisallow:\nUser-agent: brandsentinel/2\nDisallow: /x", "/x", False),
        ("User-agent: BrandSentinel\nDisallow: /y\nUser-agent: *\nDisallow: /", "/x", True),
        ("User-agent: a\nUser-agent: *\nDisallow: /", "/x", False),  # a shared group
        ("\ufeffUser-agent: * # all\nDISALLOW : /x", "/x", False),
        ("User-agent: *\n" + "Allow: /\n" * 6000, "/x", False),  # too many rules: refuse
    ],
)
def test_robots_rules(text, path, allowed):
    assert parse_robots(text, "BrandSentinel").allows("https://h.test" + path) is allowed


def test_robots_matching_stays_linear_on_hostile_patterns():
    robots = parse_robots("User-agent: *\nDisallow: " + "/*a" * 2000 + "b$", "BrandSentinel")
    assert robots.allows("https://h.test/" + "a" * 2000)
