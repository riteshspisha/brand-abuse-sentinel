"""Provisional registry extraction from official pages (PV5-ISHA I1 and I2).

    python -m brandsentinel.registry.extract --registry registry/brands.yaml \\
        --page isha-foundation=https://isha.sadhguru.org/ --out /abs/provisional.yaml [--fetch]

Without `--fetch` it only prints what it would request. With it, it fetches exactly the
named pages and each host's `robots.txt`, through the hardened fetcher with verified TLS,
and writes a **new** registry file: the given registry plus `candidate` entries, each
citing its page. Nothing is confirmed, so nothing it adds can suppress a finding, and the
given registry is never changed. A report beside the file lists what a person must judge.

- Only the named pages are requested. Links are read, never followed. Every hop, redirects
  included, must be https on a host of a named page.
- A page must be on a domain the registry already lists as official (any active status).
- `robots.txt` is obeyed. If it cannot be read, the host's pages are not fetched: unknown
  is not permission.
- Requests are sequential, with a delay of at least `MIN_DELAY` seconds. Redirects are
  walked here, one request each, so the delay, the request budget and `robots.txt` apply
  to every hop before it is requested.
- Added to the registry: social accounts, reference pages and image URLs. Other domains a
  page links to are only reported: a link is not proof of a relationship.
- Images are recorded by URL and never downloaded. Pages are parsed, never rendered.
- `--keep DIR` saves the bytes received, so a page can be read again without a new request.
"""

import argparse
import asyncio
import hashlib
import json
import math
import os
import re
import sys
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import yaml

from brandsentinel.analysis import AnalysisContext, Page, absolute, decode_body, host_of
from brandsentinel.analysis import registrable_of as _registrable
from brandsentinel.analysis.association import BrandLexicon
from brandsentinel.analysis.images import images
from brandsentinel.matching.normalize import InvalidName, canonical_host
from brandsentinel.net.fetcher import REDIRECT_CODES, Fetcher
from brandsentinel.registry.accounts import is_platform_host, parse_account
from brandsentinel.registry.loader import RegistryError, load_registry
from brandsentinel.registry.model import Registry
from brandsentinel.registry.robots import Robots, parse_robots
from brandsentinel.textsafe import escape_terminal, sanitize_fact

EXTRACTOR = "registry-extract/2"
PRODUCT = "BrandSentinel"  # the product token of fetch.user_agent
PAGE_TYPES = ("text/html", "application/xhtml+xml")
MAX_PAGES = 12
MIN_DELAY = 5.0
MAX_REDIRECTS = 5  # for one page or robots.txt
MAX_DELAY = 60.0  # a longer Crawl-delay skips the host instead of being shortened
MAX_PAGE_BYTES = 5 * 1024 * 1024
MAX_ROBOTS_BYTES = 512 * 1024
MAX_LINKS = 5000
MAX_LD_SCRIPTS = 20
MAX_LD_CHARS = 256 * 1024
MAX_LD_NODES = 5000
MAX_PER_KIND = 20  # icons, og images or logos taken from one page
MAX_REPORTED = 200
# Being in the header, or naming a brand in the alt text, also fits menu icons and photos.
_LOGO_HINTS = {"file_name", "alt_text", "class_or_id"}
_ORG_TYPES = {"organization", "ngo", "website", "brand", "corporation", "localbusiness", "person"}


class ExtractError(Exception):
    """The request cannot be carried out as given."""


@dataclass(frozen=True)
class Target:
    brand: str
    url: str
    host: str


@dataclass
class Report:
    extractor: str = EXTRACTOR
    started_at: str = ""
    requests: int = 0
    log: list[dict] = field(default_factory=list)  # every request sent, in order
    robots: dict[str, str] = field(default_factory=dict)
    pages: list[dict] = field(default_factory=list)
    added: dict[str, int] = field(default_factory=dict)
    already_known: int = 0
    # For a person to judge; none of it is in the registry file.
    names: list[dict] = field(default_factory=list)
    linked_domains: list[dict] = field(default_factory=list)
    own_hosts: list[dict] = field(default_factory=list)  # other hosts of the page's own domain
    questionable_links: list[dict] = field(default_factory=list)
    offsite_images: list[dict] = field(default_factory=list)


def parse_targets(specs: list[str], registry: Registry) -> list[Target]:
    """`BRAND=URL` specs, checked against the registry. Raises ExtractError."""
    if not specs or len(specs) > MAX_PAGES:
        raise ExtractError(f"name between 1 and {MAX_PAGES} pages")
    brands = {b.id for b in registry.brands if b.active}
    official = [d.name for d in registry.domains if d.active and d.kind == "official"]
    out: list[Target] = []
    for spec in specs:
        brand, _, url = spec.partition("=")
        if brand not in brands:
            raise ExtractError(f"unknown brand {brand!r}")
        try:
            parts = urlsplit(url)
            port = parts.port
            host, wildcard = canonical_host(parts.hostname or "")
        except (InvalidName, ValueError) as e:
            raise ExtractError(f"invalid URL {url!r}") from e
        plain = parts.username is None and parts.password is None and not parts.fragment
        if parts.scheme != "https" or port not in (None, 443) or wildcard or not plain:
            raise ExtractError(f"{url!r} must be a plain https URL")
        if not any(host == d or host.endswith("." + d) for d in official):
            raise ExtractError(f"{host} is not on a domain the registry lists as official")
        # The canonical host, so that the recorded URL is the one requested.
        url = f"https://{host}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
        if any(t.url == url for t in out):
            raise ExtractError(f"duplicate page {url!r}")
        out.append(Target(brand, url, host))
    return out


# --- reading one page -----------------------------------------------------------------------


def _linked_data(page: Page) -> tuple[list[str], list[str]]:
    """(names, sameAs URLs) of organization-like JSON-LD nodes, bounded."""
    names: list[str] = []
    same_as: list[str] = []
    seen = 0
    for node in page.tree.css('script[type="application/ld+json"]')[:MAX_LD_SCRIPTS]:
        raw = node.text(deep=True) or ""
        if len(raw) > MAX_LD_CHARS:
            continue
        try:
            stack = [json.loads(raw)]
        except (ValueError, RecursionError):
            continue
        while stack and seen < MAX_LD_NODES:
            obj = stack.pop()
            seen += 1
            if isinstance(obj, list):
                stack.extend(obj[:MAX_LD_NODES])
            elif isinstance(obj, dict):
                stack.extend(v for v in obj.values() if isinstance(v, dict | list))
                types = _strings(obj.get("@type"))
                if _ORG_TYPES & {t.lower() for t in types}:
                    names += _strings(obj.get("name")) + _strings(obj.get("alternateName"))
                    same_as += _strings(obj.get("sameAs"))
    return names, same_as


def _strings(value) -> list[str]:
    return [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str)][:100]


def read_page(page: Page) -> dict:
    """What one official page presents: accounts, names, image URLs and linked domains."""
    ld_names, same_as = _linked_data(page)
    links = [
        (url, _label(n))
        for n in page.tree.css("a[href]")[:MAX_LINKS]
        if (url := absolute(page.base, n.attributes.get("href")))
    ]
    links += [(u, "") for u in same_as if u.lower().startswith(("http://", "https://"))]
    accounts, domains, hosts, doubts = {}, {}, {}, {}
    page_host = host_of(page.url)
    own = _registrable(page_host)
    for url, label in links:
        host = host_of(url)
        row = {"url": sanitize_fact(url, 500), "label": label}
        ref = parse_account(url)
        if ref:
            accounts.setdefault(ref.url, ref)
            shown = parse_account("https://" + label.removeprefix("https://"))
            if shown and shown != ref:
                doubts.setdefault(row["url"], row | {"why": "the label names another account"})
        elif is_platform_host(host):
            doubts.setdefault(row["url"], row | {"why": "on a platform, but not an account form"})
        elif (rd := _registrable(host)) and rd != own:
            domains.setdefault(sanitize_fact(rd, 253), row)
        elif rd and host != page_host:
            hosts.setdefault(sanitize_fact(host, 253), row)

    names = [page.title or ""]
    for n in page.tree.css("meta[content]")[:MAX_LINKS]:
        key = (n.attributes.get("property") or n.attributes.get("name") or "").lower()
        if key in ("og:site_name", "application-name"):
            names.append(n.attributes.get("content") or "")
    names = [sanitize_fact(x, 200).strip() for x in names + ld_names]

    found = images(page)
    refs = [(i["url"], "favicon") for i in found["icons"] if i["rel"] != "default"][:MAX_PER_KIND]
    refs += [(u, "og_image") for u in found["og_images"]][:MAX_PER_KIND]
    refs += [(i["url"], "logo") for i in found["images"] if _LOGO_HINTS & set(i["logo_hints"])][
        :MAX_PER_KIND
    ]
    kinds: dict[str, str] = {}
    for url, kind in refs:
        kinds.setdefault(sanitize_fact(url, 2048), kind)
    return {
        "accounts": list(accounts.values()),
        "names": list(dict.fromkeys(x for x in names if x)),
        "images": list(kinds.items()),
        "domains": [{"domain": d, **row} for d, row in domains.items()],
        "hosts": [{"host": h, **row} for h, row in hosts.items()],
        "questionable": list(doubts.values()),
    }


def _label(node) -> str:
    text = " ".join((node.text(separator=" ") or "").split())
    return "" if "{" in text else sanitize_fact(text, 200)  # CSS-in-JS puts styles in links


def brand_of(handle: str, registry: Registry, default: str) -> str:
    """The one brand whose distinctive keyword the handle contains (the longest keyword
    wins), else `default`. A guess, and recorded as one."""
    squashed = re.sub(r"[^a-z0-9]", "", handle.lower())
    hits = {
        (len(k.term), b.id)
        for b in registry.brands
        if b.active
        for k in b.keywords
        if k.active and k.tier == "high" and k.term in squashed
    }
    best = [brand for size, brand in hits if size == max(hits)[0]]
    return best[0] if len(best) == 1 else default


# --- fetching -------------------------------------------------------------------------------


class _Session:
    """Sends the requests of one run: spaced, counted, one hop at a time."""

    def __init__(self, fetcher: Fetcher, hosts: set[str], budget: int, sleep, keep) -> None:
        if fetcher.settings.max_redirects != 0:
            raise ExtractError("the fetcher must not follow redirects by itself")
        self.fetcher, self.hosts, self.sleep, self.keep = fetcher, hosts, sleep, keep
        self.budget = budget
        self.requests = 0
        self.delay = MIN_DELAY
        self.log: list[dict] = []

    async def get(self, url: str, accept, max_bytes: int, permitted: Callable[[str], bool]):
        """(result of the last hop, None) or (last result or None, why it was refused)."""
        r = None
        for _ in range(MAX_REDIRECTS + 1):
            if not permitted(url):
                return r, "redirected to a page robots.txt refuses" if r else "not permitted"
            if self.requests >= self.budget:
                return r, "request budget used up"
            if self.requests:
                await self.sleep(self.delay)
            self.requests += 1
            r = await self.fetcher.fetch(
                url, mode="verified", purpose="reference", accept=accept,
                max_bytes=max_bytes, host_allowed=self.hosts.__contains__,
            )  # fmt: skip
            row = {"url": url, "at": r.started_at, "outcome": r.outcome, "status": r.status}
            self.log.append(row)
            if r.body is not None and r.body.data:
                row["sha256"] = hashlib.sha256(r.body.data).hexdigest()
                if self.keep:
                    self.keep(row["sha256"], r.body.data)
            location = r.hops[-1].location if r.hops else None
            if r.status not in REDIRECT_CODES or not location:
                return r, None
            try:
                url = urljoin(url, location.strip()).partition("#")[0]
                parts = urlsplit(url)
                named = parts.scheme == "https" and parts.hostname in self.hosts
            except ValueError:
                named = False
            row["location"] = location
            if not named:
                return r, "redirected to a host that was not named"
        return r, "too many redirects"


def most_requests(targets: list[Target]) -> int:
    return (len({t.host for t in targets}) + len(targets)) * (1 + MAX_REDIRECTS)


async def _robots(session: _Session, host: str) -> tuple[Robots | None, str]:
    """(rules, what was found); rules are None when the host must not be fetched."""
    r, why = await session.get(
        f"https://{host}/robots.txt", ("text/plain",), MAX_ROBOTS_BYTES, lambda _: True
    )
    if why:
        return None, f"unavailable ({why})"
    if r.outcome != "ok":
        return None, f"unavailable ({r.outcome})"
    if r.status in (400, 404, 405, 410):
        return Robots(), f"none (status {r.status})"
    if r.status != 200 or r.body is None or r.body.truncated or r.body.decode_error:
        return None, f"unreadable (status {r.status})"
    rules = parse_robots(r.body.data.decode("utf-8", errors="replace"), PRODUCT)
    if (rules.crawl_delay or 0) > MAX_DELAY:
        return None, f"crawl delay over {MAX_DELAY:g} s"
    return rules, f"read ({len(rules.rules)} rules apply)"


async def extract(
    targets: list[Target],
    registry: Registry,
    fetcher: Fetcher,
    *,
    sleep: Callable[[float], Awaitable] = asyncio.sleep,
    now: datetime | None = None,
    keep: Callable[[str, bytes], None] | None = None,
) -> tuple[dict[str, list[dict]], Report]:
    """Fetch and read the targets. Returns (registry entries by section, report)."""
    now = now or datetime.now(UTC)
    report = Report(started_at=now.isoformat(timespec="seconds"))
    hosts = {t.host for t in targets}
    session = _Session(fetcher, hosts, most_requests(targets), sleep, keep)
    context = AnalysisContext(lexicon=BrandLexicon.from_registry(registry))
    rules: dict[str, Robots | None] = {}
    entries: dict[str, list[dict]] = {"accounts": [], "reference_pages": [], "reference_assets": []}
    known = {a.url for a in registry.accounts} | {p.url for p in registry.reference_pages}
    known |= {a.url for a in registry.reference_assets if a.url}
    asset_ids = {a.id for a in registry.reference_assets}

    def permitted(url: str) -> bool:
        robots = rules.get(host_of(url) or "")
        return robots is not None and robots.allows(url)

    for t in targets:
        if t.host not in rules:
            rules[t.host], report.robots[t.host] = await _robots(session, t.host)
            robots = rules[t.host]
            if robots and robots.crawl_delay:
                session.delay = max(session.delay, robots.crawl_delay)
        robots = rules[t.host]
        row = {"url": t.url, "brand": t.brand}
        report.pages.append(row)
        if robots is None or not robots.allows(t.url):
            row["result"] = "skipped"
            row["why"] = "robots.txt " + ("disallows it" if robots else report.robots[t.host])
            continue
        r, why = await session.get(t.url, PAGE_TYPES, MAX_PAGE_BYTES, permitted)
        if r is not None:
            row["status"], row["final_url"] = r.status, r.final_url
        if why := why or _unusable(r):
            row["result"], row["why"] = "refused", why
            continue
        digest = hashlib.sha256(r.body.data).hexdigest()
        page = Page(decode_body(r.body.data, r.body.charset), r.final_url, context)
        found = read_page(page)
        row |= {"result": "read", "sha256": digest, "bytes": len(r.body.data)}
        row |= {k: len(v) for k, v in found.items()}

        provenance = [{
            "source": t.url, "recorded_by": EXTRACTOR, "recorded_at": now.date(),
            "note": f"read {report.started_at}, page sha256 {digest[:16]}; not verified",
        }]  # fmt: skip

        def add(section: str, url: str, entry: dict, t=t, provenance=provenance) -> None:
            if url in known:
                report.already_known += 1
                return
            known.add(url)
            entries[section].append(
                {"brand": t.brand, **entry, "status": "candidate", "provenance": provenance}
            )

        add("reference_pages", t.url, {"url": t.url})
        for ref in found["accounts"]:
            brand = brand_of(ref.handle, registry, t.brand)
            note = provenance[0]["note"] + f"; brand guessed: {brand}"
            cited = [{**provenance[0], "note": note}]
            add("accounts", ref.url, {**ref._asdict(), "brand": brand}, provenance=cited)
        for url, kind in found["images"]:
            host = host_of(url)
            if not (url.startswith("https://") and host and _on_official(registry, host)):
                report.offsite_images.append({"url": url, "kind": kind, "page": t.url})
                continue
            asset_id = _asset_id(t.brand, kind, url)
            if asset_id not in asset_ids:
                asset_ids.add(asset_id)
                add("reference_assets", url, {"id": asset_id, "kind": kind, "url": url})
        report.names += [{"name": x, "brand": t.brand, "page": t.url} for x in found["names"]]
        report.linked_domains += [{**d, "page": t.url} for d in found["domains"]]
        report.own_hosts += [{**h, "page": t.url} for h in found["hosts"]]
        report.questionable_links += [{**q, "page": t.url} for q in found["questionable"]]
    for section in ("names", "linked_domains", "own_hosts", "questionable_links", "offsite_images"):
        setattr(report, section, getattr(report, section)[:MAX_REPORTED])
    report.requests, report.log = session.requests, session.log
    report.added = {k: len(v) for k, v in entries.items()}
    return entries, report


def _unusable(r) -> str | None:
    if r.outcome != "ok":
        return f"fetch {r.outcome}" + (f" ({r.error.get('kind')})" if r.error else "")
    if r.status in REDIRECT_CODES or r.status != 200:
        return f"status {r.status}"
    if not r.trusted_reference:
        return "not every hop used verified TLS"
    if r.body is None or not r.body.data:
        return "not an HTML page"
    if r.body.truncated or r.body.decode_error:
        return "the page could not be read completely"
    return None


def _on_official(registry: Registry, host: str) -> bool:
    return any(
        host == d.name or host.endswith("." + d.name)
        for d in registry.domains
        if d.active and d.kind == "official"
    )


def _asset_id(brand: str, kind: str, url: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "-", urlsplit(url).path.rsplit("/", 1)[-1].lower()).strip("-")
    digest = hashlib.sha256(url.encode()).hexdigest()[:8]
    return "-".join(p for p in (brand, kind.replace("_", "-"), name[:40].strip("-"), digest) if p)


# --- writing -------------------------------------------------------------------------------


def write_registry(base: Path, entries: dict[str, list[dict]], report: Report, out: Path) -> None:
    """Write `out` (a new registry file) and `out`.report.json. Neither may exist. The
    result is validated before anything is written."""
    raw = yaml.safe_load(base.read_text(encoding="utf-8"))
    for section, items in entries.items():
        raw[section] = [*(raw.get(section) or []), *items]
    text = (
        f"# Provisional registry written by {EXTRACTOR} at {report.started_at}.\n"
        f"# {base.name} plus unverified candidates read from official pages. Nothing added\n"
        "# here suppresses a finding. Only the organization confirms an entry.\n"
    ) + yaml.dump(raw, Dumper=_NoAliases, sort_keys=False, allow_unicode=False, width=100)
    report_path = out.with_name(out.name + ".report.json")
    if os.path.lexists(out) or os.path.lexists(report_path):
        raise ExtractError("the output or its report already exists")
    tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
    try:
        _write_new(tmp, text)
        load_registry(tmp)
        _write_new(report_path, json.dumps(asdict(report), indent=2) + "\n")
        try:
            os.link(tmp, out)  # unlike rename, never replaces a file that appeared meanwhile
        except OSError:
            report_path.unlink(missing_ok=True)  # a report never stands without its registry
            raise
    finally:
        tmp.unlink(missing_ok=True)


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data) -> bool:
        return True


def _write_new(path: Path, content: str | bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(content.encode() if isinstance(content, str) else content)


# --- entry point ----------------------------------------------------------------------------


def plan_text(targets: list[Target], settings) -> str:
    hosts = list(dict.fromkeys(t.host for t in targets))
    lines = [f"GET https://{h}/robots.txt" for h in hosts]
    lines += [f"GET {t.url}  [{t.brand}]" for t in targets]
    most = most_requests(targets)
    lines.append(
        f"{len(lines)} requests (at most {most} with redirects, on these hosts only), one at a"
        f" time, at least {math.ceil(MIN_DELAY)} s apart, as {settings.user_agent!r}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None, *, fetcher: Fetcher | None = None, sleep=None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m brandsentinel.registry.extract", description=__doc__.split("\n")[0]
    )
    p.add_argument(
        "--registry", required=True, type=Path, help="the registry to extend (read only)"
    )
    p.add_argument("--page", action="append", default=[], metavar="BRAND=URL", help="repeatable")
    p.add_argument("--out", required=True, type=Path, help="new registry file to write")
    p.add_argument("--fetch", action="store_true", help="send the requests (default: print them)")
    p.add_argument("--keep", type=Path, metavar="DIR", help="new directory for the bytes received")
    a = p.parse_args(argv)
    if os.geteuid() == 0:
        print("refused: extraction does not run as root", file=sys.stderr)
        return 2
    try:
        registry, _ = load_registry(a.registry)
        targets = parse_targets(a.page, registry)
        if os.path.lexists(a.out) or not a.out.parent.is_dir():
            raise ExtractError("--out must be a new file in an existing directory")
        if fetcher is None:
            fetcher = _default_fetcher()
        print(escape_terminal_lines(plan_text(targets, fetcher.settings)))
        if not a.fetch:
            print("plan only: nothing was requested (add --fetch to send these requests)")
            return 0
        keep = None
        if a.keep:
            a.keep.mkdir(mode=0o700)  # never an existing directory

            def keep(digest: str, data: bytes) -> None:
                path = a.keep / digest
                if not path.exists():
                    _write_new(path, data)

        entries, report = asyncio.run(
            extract(targets, registry, fetcher, sleep=sleep or asyncio.sleep, keep=keep)
        )
        if not any(row["result"] == "read" for row in report.pages):
            for row in report.pages:
                print(escape_terminal(f"{row['url']}: {row['result']} ({row['why']})"))
            print("no page could be read; nothing written", file=sys.stderr)
            return 1
        write_registry(a.registry, entries, report, a.out)
    except (ExtractError, RegistryError, OSError) as e:
        print(f"refused: {escape_terminal(str(e))}", file=sys.stderr)
        return 2
    for row in report.pages:
        why = f" ({row['why']})" if row.get("why") else ""
        print(escape_terminal(f"{row['url']}: {row['result']}{why}"))
    added = ", ".join(f"{n} {k}" for k, n in report.added.items())
    print(f"added as candidates: {added}; already known: {report.already_known}")
    return 0 if all(row["result"] == "read" for row in report.pages) else 1


def escape_terminal_lines(text: str) -> str:
    return "\n".join(escape_terminal(line) for line in text.split("\n"))


def _default_fetcher() -> Fetcher:
    from brandsentinel.config import Config, FetchSettings
    from brandsentinel.pipeline.stages import build_network

    # Redirects are walked by _Session, never inside the fetcher.
    return build_network(Config(fetch=FetchSettings(max_redirects=0)))[1]


if __name__ == "__main__":
    raise SystemExit(main())
