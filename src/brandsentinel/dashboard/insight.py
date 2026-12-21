"""What the stored evidence says about each case, read once per snapshot (PV5-ISHA).

Every value comes from the case's current evidence bundle and policy result, or, for a
case that is not scored yet, from how its name was found (`case_discovery`). Nothing is
rescored and nothing is inferred beyond what a rule of this module states:

- **What was seen** (`SEEN`): how far the page request got. An error answer, a page built
  by script, an empty page or an unfollowed redirect is *not* a page read, whatever the
  stored category says.
- **Read with care** (`CAUTIONS`): fixed, evidence-tied warnings beside a provisional
  score, for the patterns known to mislead today (an error answer taken for the site's
  page, a for-sale page, a score that rests on words alone). They never change a score.

Every string a template shows has passed `views._v` (capped, defanged, invisible
characters made visible). `keys` hold raw lowercase values used only for equality
(related cases, look up), never shown.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime

from brandsentinel.dashboard.names import defang_host
from brandsentinel.dashboard.views import _v

MAX_LIST = 10


@dataclass(frozen=True)
class Seen:
    code: str
    word: str
    means: str


SEEN = {
    "unscored": Seen(
        "unscored", "Not looked at yet", "Only the name and its DNS answer are recorded."
    ),
    "not_fetched": Seen(
        "not_fetched", "No page request", "Registration data only; the site was not requested."
    ),
    "redirect": Seen(
        "redirect",
        "Redirect not followed",
        "The site sent the request to another host, which was not read.",
    ),
    "failed": Seen("failed", "Page request failed", "No page content was received."),
    "error": Seen(
        "error",
        "Error answer",
        "The answer was an error page. It may come from the site, its host or a filter on"
        " the network in between: the site's own content is unknown.",
    ),
    "script": Seen(
        "script",
        "Built by script, not seen",
        "The page builds its content with script and was not rendered.",
    ),
    "empty": Seen("empty", "Empty page", "The page answered with no readable text."),
    "read": Seen("read", "Page read", "One page was fetched and read as static HTML."),
}
SEEN_ORDER = tuple(SEEN)


@dataclass(frozen=True)
class Caution:
    code: str
    word: str
    means: str


CAUTIONS = {
    "error_answer": Caution(
        "error_answer",
        "Category comes from an error answer",
        "The stored category was reached on an error page, not on the site's content. Treat"
        " the site as unknown until its page is read from an unfiltered network.",
    ),
    "for_sale": Caution(
        "for_sale",
        "For-sale or parked page",
        "Sale or parking text was found. A name offered for sale is a risk to watch, not"
        " impersonation by itself.",
    ),
    "words_only": Caution(
        "words_only",
        "Rests on the name and page words",
        "No login form, payment or donation request was recorded. An unrelated business or"
        " a fan site that uses the same words can reach the same score.",
    ),
    "disclaimer": Caution(
        "disclaimer",
        "The page carries a disclaimer",
        "Its own words, recorded as context. A disclaimer is never relief and proves nothing.",
    ),
}

# Abuse rules that can fire on words alone (no request for credentials or money).
_WORD_RULES = frozenset(
    {"lookalike_domain_brand_content", "unauthorized_commerce", "false_association_claim"}
)

# Plain meanings of the engine's unknown codes. Codes not listed are shown as stored.
GAP_WORDS = {
    "not_fetched": "The page was not requested.",
    "fetch_redirect_limit": "Redirects were not followed to the end.",
    "fetch_blocked_redirect": "A redirect was refused by the network policy.",
    "fetch_timeout": "The page request timed out.",
    "fetch_connect_error": "No connection to the site.",
    "fetch_pending_retry": "The page request failed and was not retried.",
    "no_html_content": "The answer held no readable HTML.",
    "http_error_status": "The answer was an error page, not the site's content.",
    "network_block_page": "A filter on the network path showed its block page instead.",
    "js_shell": "The page builds its content with script; it was not rendered.",
    "empty_page": "The page had no readable text.",
    "image_only": "The page is mostly images; their content is unknown.",
    "media_disabled": "Images, QR codes and logos were not examined (media analysis off).",
    "render_disabled": "The page was not opened in the isolated browser (rendering off).",
    "enrichment_not_run": "No DNS, registration or certificate data was collected.",
    "enrichment_error_rdap": "The registration lookup (RDAP) failed or has no service.",
    "enrichment_error_dns": "The DNS lookup failed.",
    "enrichment_error_tls": "The certificate could not be read.",
    "reference_corpus_empty": "No reference images exist, so visual matching is inert.",
    "media_rejected": "Some images were rejected by the media sandbox.",
}


@dataclass(frozen=True)
class Insight:
    case_id: int
    scored: bool
    seen: Seen
    http: str  # "HTTP 503", "" when no answer
    title: str  # captured page title, shown as text
    destination: str  # where an unfollowed redirect pointed, defanged
    why: str  # the strongest stored reason, as stored
    cautions: tuple[Caution, ...]
    registrar: str
    registered: str  # YYYY-MM-DD or ""
    expires: str
    nameservers: tuple[str, ...]
    addresses: tuple[str, ...]
    origin: str  # how the name was found
    matched: tuple[str, ...]  # registry terms the name matched
    brands: tuple[str, ...]  # brand ids from the matcher's hits (raw ids, validated later)
    unknowns: tuple[str, ...] = ()  # the result's unknown codes (prose entries left out)
    keys: tuple[tuple[str, str], ...] = ()  # (kind, raw lowercase value), never shown


def _date(value) -> str:
    if not isinstance(value, str) or len(value) < 10:
        return ""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(UTC).date().isoformat()
    except ValueError:
        return ""


def _loads(text) -> dict:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _seen(b: dict) -> Seen:
    http, page = b.get("http") or {}, b.get("page") or {}
    if not http.get("fetched"):
        return SEEN["not_fetched"]
    outcome = http.get("outcome")
    # The fetcher records the first request as a hop before it connects, so a one-hop
    # chain is not a redirect: only a hop that names a location, or a second hop, is.
    chain = http.get("redirect_chain") if isinstance(http.get("redirect_chain"), list) else []
    redirected = len(chain) > 1 or any(isinstance(h, dict) and h.get("location") for h in chain)
    if outcome in ("redirect_limit", "blocked_redirect") or (outcome != "ok" and redirected):
        return SEEN["redirect"]
    if outcome != "ok":
        return SEEN["failed"]
    status = http.get("status")
    if isinstance(status, int) and status >= 400:
        return SEEN["error"]
    if page.get("js_shell"):
        return SEEN["script"]
    if page.get("empty") or not page.get("available"):
        return SEEN["empty"]
    return SEEN["read"]


def _destination(b: dict) -> str:
    for hop in reversed((b.get("http") or {}).get("redirect_chain") or []):
        location = hop.get("location") if isinstance(hop, dict) else None
        if isinstance(location, str) and location:
            host = location.split("://", 1)[-1].split("/", 1)[0].split("@")[-1].split(":")[0]
            return _v(defang_host(host.lower()), 253) if host else ""
    return ""


def _cautions(b: dict, r: dict, seen: Seen) -> tuple[Caution, ...]:
    out = []
    reasons = r.get("reasons") or []
    labels = set(r.get("labels") or [])
    if seen.code == "error":
        out.append(CAUTIONS["error_answer"])
    if (b.get("page") or {}).get("parked_cues") or "parked" in labels:
        out.append(CAUTIONS["for_sale"])
    abuse = {x.get("rule") for x in reasons if x.get("kind") == "abuse"}
    cred, pay = b.get("credential") or {}, b.get("payment") or {}
    asks = (
        cred.get("forms") or cred.get("password_fields") or pay.get("observations")
        or pay.get("card_fields")
    )  # fmt: skip
    if abuse and abuse <= _WORD_RULES and not asks:
        out.append(CAUTIONS["words_only"])
    assoc, editorial = b.get("association") or {}, b.get("editorial") or {}
    if assoc.get("disclaimers") or editorial.get("disclaimer_cues"):
        out.append(CAUTIONS["disclaimer"])
    return tuple(out)


def _why(r: dict) -> str:
    order = {"abuse": 0, "supporting": 1}
    reasons = [x for x in r.get("reasons") or [] if x.get("kind") in order and x.get("points")]
    reasons.sort(key=lambda x: (order[x["kind"]], -int(x.get("points") or 0)))
    return _v(reasons[0].get("summary") or reasons[0].get("rule") or "", 200) if reasons else ""


def _origin(source, target, method) -> str:
    parts = [_v(source or "", 40)]
    if method:
        parts.append(_v(method, 40))
    if target:
        parts.append("of " + _v(defang_host(target), 253))
    return " ".join(p for p in parts if p)


def _strings(values, limit=MAX_LIST) -> list[str]:
    return [v for v in (values if isinstance(values, list) else [])[:limit] if isinstance(v, str)]


def build(snap) -> dict[int, Insight]:
    """One Insight per readable case. Unreadable cases get none."""
    conn = snap.conn
    found = {
        row[0]: row[1:]
        for row in conn.execute(
            "SELECT case_id, source, target, method, hits_json, dns_json FROM case_discovery"
        )
    }
    out: dict[int, Insight] = {}
    for case_id, host, bundle_json, result_json in conn.execute(
        "SELECT c.id, k.name, s.bundle_json, s.result_json FROM cases c"
        " JOIN candidates k ON k.id = c.candidate_id"
        " LEFT JOIN scores s ON s.id = c.score_id ORDER BY c.id"
    ):
        if case_id in snap.unreadable:
            continue
        source, target, method, hits_json, dns_json = found.get(case_id, (None,) * 5)
        hits = [h for h in json.loads(hits_json or "[]") if isinstance(h, dict)]
        dns = _loads(dns_json)
        b, r = _loads(bundle_json), _loads(result_json)
        scored = bool(bundle_json and result_json)
        if scored:
            hits = [h for h in (b.get("discovery") or {}).get("hits") or [] if isinstance(h, dict)]
        infra = b.get("infrastructure") or {}
        rdap, bdns = infra.get("rdap") or {}, infra.get("dns") or {}
        ns = [x.rstrip(".").lower() for x in _strings(bdns.get("ns") or dns.get("ns"))]
        addresses = _strings((bdns.get("a") or []) + (bdns.get("aaaa") or [])) or _strings(
            dns.get("a")
        )
        registrar = rdap.get("registrar") if isinstance(rdap.get("registrar"), str) else ""
        http = b.get("http") or {}
        status = http.get("status")
        seen = _seen(b) if scored else SEEN["unscored"]
        title = (b.get("page") or {}).get("title")
        final = http.get("final_host") if isinstance(http.get("final_host"), str) else ""
        keys = {("name", host.lower())}
        keys |= {("nameserver", x) for x in ns}
        keys |= {("address", x.lower()) for x in addresses}
        if registrar:
            keys.add(("registrar", registrar.lower()))
        if final and final.lower() != host.lower():
            keys.add(("final_host", final.lower()))
        if isinstance(title, str) and title.strip():
            keys.add(("title", title.strip().lower()[:300]))
        out[case_id] = Insight(
            case_id=case_id,
            scored=scored,
            seen=seen,
            http=f"HTTP {int(status)}" if isinstance(status, int) else "",
            title=_v(title, 200) if isinstance(title, str) and title.strip() else "",
            destination=_destination(b) if seen.code == "redirect" else "",
            why=_why(r),
            cautions=_cautions(b, r, seen) if scored else (),
            registrar=_v(registrar, 120),
            registered=_date(rdap.get("registered_at")),
            expires=_date(rdap.get("expires_at")),
            nameservers=tuple(_v(defang_host(x), 253) for x in ns),
            addresses=tuple(_v(x, 64) for x in addresses),
            origin=_origin(source, target, method),
            matched=tuple(
                dict.fromkeys(
                    _v(f"{h.get('type', '')} {h.get('keyword', '')}".strip(), 120) for h in hits
                )
            ),
            brands=tuple(sorted({h["brand"] for h in hits if isinstance(h.get("brand"), str)})),
            keys=tuple(sorted(keys)),
            unknowns=tuple(
                _v(u, 80) for u in r.get("unknowns") or [] if isinstance(u, str) and " " not in u
            ),
        )
    return out


def gap_meaning(code: str) -> str:
    if code in GAP_WORDS:
        return GAP_WORDS[code]
    if code.startswith("fetch_"):
        return "The page request did not finish."
    if code.startswith("enrichment_error_"):
        return "One registration or DNS lookup failed."
    return ""
