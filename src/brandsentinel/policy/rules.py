"""Policy rules (U14, KTD17). Each reads only the EvidenceBundle.

Three kinds of rule add or subtract points; weights live in `config/policy.yaml`:

- `abuse`: independently observed abuse evidence. Only these can lift a case to
  P1 or P2. Each needs a protected brand tied to the behaviour (a credential
  form whose surrounding text names the brand, a payee claiming the brand). Most
  apply only to hosts the registry does not vouch for; the destination rules
  below apply to the hosts it does.
- `supporting`: signals that describe risk but cannot reach P1/P2 alone (domain
  similarity, recent registration, parking, lure language, redirects).
- `relief`: registry-derived facts only (confirmed official domain, confirmed
  payee, confirmed relationship). Page-provided signals (article markup,
  bylines, parody labels, disclaimers) are never relief (R29, AE15).

A confirmed official domain or relationship says who may present a brand, not
where that site may send credentials or money. So on a vouched host, a
brand-tied credential form that submits to a domain the registry does not
confirm, or a payee the registry does not confirm, is still abuse evidence
(`offset_by_relief=False`: registry relief cannot cancel it), which catches a
compromised official or partner site.

Context labels are computed separately in the scorer and never change points.
Nothing here asserts fraud: explanations say what was observed.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from brandsentinel.analysis import host_of, registrable_of
from brandsentinel.analysis.media_text import OCR_MISREAD
from brandsentinel.evidence.bundle import EvidenceBundle

Kind = Literal["abuse", "supporting", "relief"]
PAYEE_KINDS = frozenset({"upi", "bank_account", "merchant_key"})


@dataclass(frozen=True)
class Fired:
    explanation: str
    evidence: list[str]
    category: str | None = None
    details: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Rule:
    id: str
    kind: Kind
    category: str | None
    summary: str
    fn: Callable[[EvidenceBundle, dict], Fired | None]
    # False: points stand whatever registry relief applies (destination rules).
    offset_by_relief: bool = True


RULES: dict[str, Rule] = {}


def rule(
    id: str,
    kind: Kind,
    summary: str,
    category: str | None = None,
    *,
    offset_by_relief: bool = True,
):
    def deco(fn):
        if id in RULES:
            raise ValueError(f"rule {id!r} already defined")
        RULES[id] = Rule(id, kind, category, summary, fn, offset_by_relief)
        return fn

    return deco


# --- helpers -----------------------------------------------------------------------


def _names(b: EvidenceBundle, ids) -> str:
    known = {
        x["brand"]: x.get("name") or x["brand"]
        for x in [*b.visual.ocr_brands, *b.association.brands]
    }
    out = []
    for i in ids:
        name = known.get(i, i)
        if name not in out:
            out.append(name)
    return ", ".join(out) or "a protected brand"


names_of = _names  # display names of brand ids, for the scorer's notes


def official(b: EvidenceBundle) -> bool:
    return bool(b.registry.official_domain)


def redirected_to_official(b: EvidenceBundle) -> bool:
    return bool(b.registry.final_url_official_domain) and not official(b)


def related(b: EvidenceBundle) -> bool:
    return bool(b.registry.confirmed_relationships)


def registry_cleared(b: EvidenceBundle) -> bool:
    """The registry vouches for this host or the page it served: a confirmed
    official domain (or the fetch ended on one), or a confirmed relationship.

    This confirms brand affiliation only. It clears rules about presenting the
    brand, never where the site sends credentials or payments (see the
    destination rules)."""
    return official(b) or redirected_to_official(b) or related(b)


def domain_uses_brand(b: EvidenceBundle) -> bool:
    return b.discovery.domain_match in ("strong", "weak")


def _uniq(*groups: list[str]) -> list[str]:
    out: list[str] = []
    for g in groups:
        for r in g:
            if r not in out:
                out.append(r)
    return out


def credential_tie(
    b: EvidenceBundle, presented: list[str] | None = None
) -> tuple[list[str], str] | None:
    """The brands a credential request is tied to, and how, or None.

    Tied when a credential form's own text or enclosing block names a brand,
    when the domain name strongly matches a brand (or weakly, with a strong brand
    mention on the page: a common word such as a person's name is not enough),
    or when the page presents a brand and uses account-verification lure language."""
    c = b.credential
    if not (c.forms or c.password_fields_outside_forms):
        return None
    # A weak term alone (a common word such as a place or person's name) is no tie.
    near = sorted(
        {
            x["brand"]
            for f in c.forms
            for x in f.get("brands_in_context") or []
            if x.get("strength") == "strong"
        }
    )
    if near:
        return near, f"the form's surrounding text names {_names(b, near)}"
    m = b.discovery.domain_match
    if m == "strong" or (m == "weak" and b.association.strong_mention):
        brands = sorted({h.get("brand") for h in b.discovery.hits if h.get("brand")})
        return brands, f"the domain name matches {_names(b, brands)} ({m})"
    lure = any(lu.get("category") == "account_verification" for lu in b.page.lures)
    presented = presented_brands(b) if presented is None else presented
    if presented and lure:
        return presented, (
            f"the page presents {_names(b, presented)} and asks the reader to"
            " verify or confirm an account"
        )
    return None


# An identifier read from an image within two characters of a confirmed payee is
# never relief: it counts as an unconfirmed payee (lookalike payees are a fraud
# pattern; a genuine misreading is explained in the manual-review note).
CLAIMS = ("claims_brand_unconfirmed", OCR_MISREAD)


def unconfirmed_payees(b: EvidenceBundle, attributions=CLAIMS):
    return [
        o
        for o in b.payment.observations
        if o.kind in PAYEE_KINDS and o.payee_identifier and o.attribution in attributions
    ]


def _payee_text(observations) -> str:
    parts = []
    for o in observations[:5]:
        name = f" ({o.payee_name!r})" if o.payee_name else ""
        parts.append(f"{o.kind} {o.payee_identifier}{name}")
    more = f" and {len(observations) - 5} more" if len(observations) > 5 else ""
    return "; ".join(parts) + more


def _registrable(url: str) -> str | None:
    return registrable_of(host_of(url))


def presented_brands(b: EvidenceBundle) -> list[str]:
    """Brands the page presents: by a strong term in its title, headings or image
    alt text, or read by OCR from one of its images (M6)."""
    return sorted(set(b.association.presented) | set(b.visual.ocr_presented))


def donation_cues(b: EvidenceBundle) -> list[str]:
    """Donation language in the page text or read from its images."""
    return list(dict.fromkeys(b.payment.donation_cues + b.visual.donation_cues))


def active_signals(b: EvidenceBundle) -> list[str]:
    """What on the page asks the visitor for something, claims a relationship, copies
    an asset or behaves differently for a browser (policy/6). A page with none of these
    only shows words; the passive word rules below read it with more care."""
    out = []
    if b.credential.forms or b.credential.password_fields_outside_forms:
        out.append("credential request")
    # Donation words alone ("offering", "seva") are common: they count with a means
    # of payment (an identifier, QR code or gateway) beside them.
    if b.payment.observations or (
        donation_cues(b) and (b.payment.providers or b.payment.qr_images)
    ):
        out.append("payment or donation request")
    if b.page.lures:
        out.append("lure language")
    if b.association.claims:
        out.append("association claim")
    if b.visual.matches:
        out.append("visual match")
    if (b.cloaking or {}).get("suspected"):
        out.append("cloaking")
    return out


SALE_CUES = frozenset({"for_sale", "parking_service"})


def sale_page(b: EvidenceBundle) -> bool:
    """A domain-for-sale or parking-service page with nothing on it that acts: its
    brand words advertise the name being sold. Page-provided, so it only moves a case
    from the passive word rules to `parked_typosquat` (at most P3, never below the
    parked score), and any active signal cancels it."""
    cues = {c.get("category") for c in b.page.parked_cues}
    return bool(cues & SALE_CUES) and not active_signals(b)


def brand_context(b: EvidenceBundle) -> list[str]:
    """Independent signs that a page is about the brand's own field: another
    registry brand named on the page, or at least two registry context terms (one
    common word, such as "foundation", is not enough)."""
    presented = set(presented_brands(b))
    others = sorted(
        {x.get("brand") for x in b.association.brands if x.get("brand") not in presented}
    )
    out = [f"also names {_names(b, others)}"] if others else []
    terms = b.association.context_terms
    if len(terms) >= 2:
        out.append("uses the ecosystem words " + ", ".join(terms[:5]))
    return out


def shared_name_page(b: EvidenceBundle, p: dict) -> bool:
    """A content-rich page that presents a brand's words with no brand context and
    nothing that acts: plausibly another business or subject sharing the words. A
    thin page (a typical lookalike) is never treated so."""
    limit = int(p.get("brand_context_min_text_chars", 1500))
    return (
        bool(presented_brands(b))
        and b.page.text_chars >= limit
        and not brand_context(b)
        and not active_signals(b)
    )


def _brand_present(b: EvidenceBundle) -> bool:
    return b.association.strong_mention or bool(presented_brands(b))


def _vouched_by(b: EvidenceBundle) -> str:
    if official(b):
        return f"the confirmed official domain {b.registry.official_domain}"
    if redirected_to_official(b):
        return f"the confirmed official domain {b.registry.final_url_official_domain}"
    rels = b.registry.confirmed_relationships
    return (
        "a confirmed relationship ("
        + ", ".join(f"{r['from']} {r['type']} {r['to']}" for r in rels[:2])
        + ")"
    )


def _registry_refs(b: EvidenceBundle) -> list[str]:
    out = [
        f"registry:domain:{d}"
        for d in (b.registry.official_domain, b.registry.final_url_official_domain)
        if d
    ]
    if not out:
        rels = b.registry.confirmed_relationships[:3]
        out = [f"registry:relationship:{r['from']}>{r['to']}" for r in rels]
    return out


# --- abuse evidence ------------------------------------------------------------------


@rule(
    "credential_form_brand",
    "abuse",
    "Credential form tied to a protected brand on a non-official domain",
    "credential_phishing",
)
def _credential_form_brand(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b):
        return None
    tie = credential_tie(b)
    if tie is None:
        return None
    brands, how = tie
    c = b.credential
    actions = sorted({f.get("action") or "?" for f in c.forms})
    kinds = []
    if c.password_fields:
        kinds.append(f"{c.password_fields} password field(s)")
    if c.otp_fields:
        kinds.append(f"{c.otp_fields} one-time-code field(s)")
    where = f" posting to {', '.join(actions)}" if actions else " outside any form"
    return Fired(
        f"The page asks for credentials ({', '.join(kinds) or 'password'}){where}, and {how};"
        " the host is not a confirmed official domain.",
        _uniq(c.refs, b.association.refs, b.discovery.refs),
        details={"brands": brands, "actions": actions},
    )


@rule(
    "credential_cross_origin",
    "abuse",
    "Brand-tied credential form submits to a different registrable domain",
    "credential_phishing",
)
def _credential_cross_origin(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or credential_tie(b) is None or not b.credential.cross_origin_forms:
        return None
    domains = sorted(
        {f.get("action_registrable_domain") for f in b.credential.forms if f.get("cross_origin")}
    )
    return Fired(
        f"A credential form submits to another registrable domain ({', '.join(domains)}).",
        b.credential.refs,
    )


@rule(
    "payment_brand_unconfirmed_payee",
    "abuse",
    "Payment destination presented under a protected brand, payee not confirmed",
    "payment_fraud",
)
def _payment_unconfirmed(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b):
        return None
    payees = unconfirmed_payees(b)
    gateway_checkout = [
        o
        for o in b.payment.observations
        if o.kind == "gateway"
        and o.attribution == "claims_brand_unconfirmed"
        and (o.source in ("form_action", "link", "iframe") or b.payment.card_fields)
    ]
    if not payees and not gateway_checkout:
        return None
    category = "donation_fraud" if donation_cues(b) else "payment_fraud"
    if payees:
        brands = sorted({x for o in payees for x in o.attributed_brands})
        text = (
            f"Payment identifier(s) {_payee_text(payees)} are presented under"
            f" {_names(b, brands)} (payee name or page) and are not confirmed registry payees."
        )
    else:
        providers = sorted({o.provider or "?" for o in gateway_checkout})
        text = (
            f"A checkout through {', '.join(providers)} (card fields or checkout destination) is "
            "presented under a protected brand with no confirmed payee."
        )
    return Fired(
        text,
        _uniq(b.payment.refs, b.association.refs),
        category,
        {"payees": [o.payee_identifier for o in payees]},
    )


@rule(
    "donation_appeal_unconfirmed_payee",
    "abuse",
    "Donation appeal naming a protected brand with a payee that is not confirmed",
    "donation_fraud",
)
def _donation_unconfirmed(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or not donation_cues(b):
        return None
    if not (_brand_present(b) or b.discovery.domain_match == "strong"):
        return None
    # Payees that claim the brand are already counted by
    # payment_brand_unconfirmed_payee; this rule adds only the ones it cannot see.
    payees = unconfirmed_payees(b, ("unrelated",))
    if not payees:
        return None
    brands = presented_brands(b) or [
        x["brand"] for x in b.association.brands if x.get("strength") == "strong"
    ]
    return Fired(
        f"The page appeals for donations ({', '.join(donation_cues(b)[:5])}) in the name"
        f" of {_names(b, brands)} and directs them to {_payee_text(payees)}, which is not a"
        " confirmed registry payee.",
        _uniq(b.payment.refs, b.association.refs),
    )


@rule(
    "credential_unapproved_destination",
    "abuse",
    "Registry-vouched host sends brand-tied credentials to a domain the registry does not confirm",
    "credential_phishing",
    offset_by_relief=False,
)
def _credential_unapproved(b: EvidenceBundle, p: dict) -> Fired | None:
    if not registry_cleared(b):
        return None  # credential_form_brand and credential_cross_origin cover these hosts
    tie = credential_tie(b)
    if tie is None:
        return None
    brands, how = tie
    unapproved = unapproved_destinations(b, brands)
    if not unapproved:
        return None
    detail = "; ".join(f"{d['domain']} ({d['why']})" for d in unapproved)
    return Fired(
        f"A credential form ({how}) submits to {detail}. The host is vouched for by"
        f" {_vouched_by(b)}, but that confirms brand affiliation, not this credential"
        " destination; it may be compromised.",
        _uniq(b.credential.refs, b.association.refs, _registry_refs(b)),
        details={"brands": brands, "destinations": [d["domain"] for d in unapproved]},
    )


def unapproved_destinations(b: EvidenceBundle, tie_brands: list[str]) -> list[dict]:
    """Off-site credential destinations the registry does not approve for the
    brand of this credential flow: the brands the form is tied to, or the host's
    vouching brands when the tie names none. Approval for another brand does not
    count, even one the host is affiliated with, and a relationship that names
    no brand approves nothing (it is reported as ambiguous)."""
    flow = set(tie_brands) or set(b.registry.vouching_brands)
    out = []
    for d in b.registry.credential_destinations:
        approved = set(d.get("approved_for") or [])
        if flow and approved & flow:
            continue
        if not flow:
            why = "the credential flow's brand could not be determined"
        elif approved:
            why = "confirmed only for " + _names(b, sorted(approved))
        elif d.get("ambiguous"):
            why = "only a confirmed relationship that names no brand: " + ", ".join(
                d["ambiguous"][:2]
            )
        else:
            why = "no confirmed registry domain or relationship"
        out.append({"domain": d["domain"], "why": why})
    return out


@rule(
    "payee_unapproved_on_vouched_host",
    "abuse",
    "Registry-vouched host directs brand payments or donations to a payee the registry"
    " does not confirm",
    "payment_fraud",
    offset_by_relief=False,
)
def _payee_unapproved_vouched(b: EvidenceBundle, p: dict) -> Fired | None:
    if not registry_cleared(b):
        return None  # the payment and donation rules cover these hosts
    donation = bool(donation_cues(b)) and _brand_present(b)
    # A partner taking payment under its own name is ordinary; a payee that claims
    # the brand by name, or a donation appeal in the brand's name, needs a
    # confirmed registry payee.
    payees = [
        o
        for o in unconfirmed_payees(b, (*CLAIMS, "unrelated"))
        # The reason wording comes from analysis.payment._attribute.
        if donation or (o.attribution_reason or "").startswith("payee name")
    ]
    if not payees:
        return None
    what = (
        f"a donation appeal ({', '.join(donation_cues(b)[:5])})"
        if donation
        else "a payee named for the brand"
    )
    return Fired(
        f"The page directs {what} to {_payee_text(payees)}, which is not a confirmed registry"
        f" payee. The host is vouched for by {_vouched_by(b)}, but that confirms brand"
        " affiliation, not this payment recipient.",
        _uniq(b.payment.refs, b.association.refs, _registry_refs(b)),
        "donation_fraud" if donation else "payment_fraud",
        {"payees": [o.payee_identifier for o in payees]},
    )


@rule(
    "false_association_claim",
    "abuse",
    "Claims an official, partner or authorised relationship that the registry does not confirm",
    "false_association",
)
def _false_association(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or not b.association.claims:
        return None
    claims = b.association.claims
    kinds = sorted({c.get("kind") for c in claims})
    brands = sorted({x for c in claims for x in c.get("brands", [])})
    return Fired(
        f"The page claims a relationship ({', '.join(kinds)}) with {_names(b, brands)}:"
        f" {claims[0].get('snippet')!r}; no confirmed relationship exists in the registry.",
        b.association.refs,
    )


@rule(
    "lookalike_domain_brand_content",
    "abuse",
    "Brand-lookalike domain serves content presenting the brand",
    "impersonation",
)
def _lookalike(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b):
        return None
    if b.discovery.domain_match != "strong" or not presented_brands(b):
        return None
    # Scored by parked_typosquat or brand_words_without_brand_context instead.
    if sale_page(b) or shared_name_page(b, p):
        return None
    hits = [f"{h.get('type')}:{h.get('keyword')}" for h in b.discovery.hits[:5]]
    corroboration = brand_context(b) + active_signals(b)
    return Fired(
        f"The domain matches the brand strongly ({', '.join(hits)}) and the page presents"
        f" {_names(b, presented_brands(b))} in its title, headings or image text"
        + (f"; the page {'; '.join(corroboration)}." if corroboration else "."),
        _uniq(b.discovery.refs, b.association.refs),
    )


@rule(
    "unauthorized_commerce",
    "abuse",
    "Sells under a protected brand without a confirmed relationship",
    "unauthorized_commerce",
)
def _commerce(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or not b.commerce.commerce:
        return None
    if not (presented_brands(b) or b.association.claims):
        return None
    if sale_page(b) or shared_name_page(b, p):  # the offer is the name, or another business
        return None
    brands = presented_brands(b) or sorted(
        {x for c in b.association.claims for x in c.get("brands", [])}
    )
    offer = ", ".join((b.commerce.prices + b.commerce.calls_to_action)[:4])
    return Fired(
        f"The page sells or books ({offer}) under {_names(b, brands)} with no confirmed"
        " relationship in the registry.",
        _uniq(b.commerce.refs, b.association.refs),
    )


def _match_text(b: EvidenceBundle, matches) -> str:
    parts = []
    for m in matches[:3]:
        ref = m.reference
        how = (
            "byte-identical"
            if m.method == "sha256"
            else f"perceptual hash distances pHash {m.phash_distance}, dHash {m.dhash_distance}"
        )
        parts.append(
            f"{m.role} image {m.image_ref} matches the {ref.get('kind')} of"
            f" {_names(b, [ref.get('brand')])} ({ref.get('origin')}: {ref.get('source')}; {how})"
        )
    more = f" and {len(matches) - 3} more" if len(matches) > 3 else ""
    return "; ".join(parts) + more


MEDIA_SOURCES = frozenset({"qr_code", "image_text"})


def _independent_of(o, matched: set[str]) -> bool:
    """Whether payment observation `o` comes from outside the matched images. A
    payee read from an image whose source image is unknown (a bundle stored
    before the image was recorded) cannot be shown to be independent."""
    if o.source not in MEDIA_SOURCES:
        return True
    return o.image_sha256 is not None and o.image_sha256 not in matched


def visual_corroboration(b: EvidenceBundle, brands: set[str]) -> list[tuple[str, list[str]]]:
    """Independent signs that this page or domain presents one of `brands` (the
    brands whose reference assets an image matched): (what, evidence refs).

    A visual match alone is no proof of impersonation, and neither is OCR of the
    matched image itself, so only evidence from outside the matched images
    counts: the domain name, the page presenting the brand in its title,
    headings or alt text, association claims, brand-tied
    credential or payment requests, or brand text read from another image."""
    out: list[tuple[str, list[str]]] = []
    hit = sorted(brands & {h.get("brand") for h in b.discovery.hits})
    if hit and b.discovery.domain_match in ("strong", "weak"):
        out.append((f"the domain name matches {_names(b, hit)}", b.discovery.refs))
    # Presented (title, headings, alt text), not merely mentioned in passing.
    named = sorted(brands & set(b.association.presented))
    if named:
        out.append((f"the page presents {_names(b, named)} in its text", b.association.refs))
    claimed = sorted(brands & {x for c in b.association.claims for x in c.get("brands", [])})
    if claimed:
        out.append(
            (f"the page claims an association with {_names(b, claimed)}", b.association.refs)
        )
    matched = {m.image_sha256 for m in b.visual.matches}
    shot = (b.render.screenshot or {}).get("sha256")
    if matched and shot:
        # The screenshot shows every image on the page, the matched ones too: its
        # text and QR codes are never independent of a match.
        matched.add(shot)
    if shot in {m.image_sha256 for m in b.visual.matches if m.role == "screenshot"}:
        # And a matched screenshot shows every page image: their text is part of it.
        matched |= {i.sha256 for i in b.visual.images if i.sha256}
    unmatched_ocr = {
        x["brand"]
        for x in b.visual.ocr_brands
        if x.get("strength") == "strong" and set(x["images"]) - matched
    }
    other = sorted(brands & unmatched_ocr)
    if other:
        out.append((f"another image on the page shows {_names(b, other)}", b.visual.refs))
    # Brands the page presents without the matched images' own text: payee and
    # credential ties count only when they rest on these, or on the payee's name.
    outside = sorted(set(b.association.presented) | unmatched_ocr)
    tie = credential_tie(b, presented=outside)
    if tie and brands & set(tie[0]):
        out.append(("a credential form is tied to the brand", b.credential.refs))
    payees = [
        o
        for o in unconfirmed_payees(b)
        if brands & set(o.attributed_brands)
        and _independent_of(o, matched)
        and (
            (o.attribution_reason or "").startswith(("payee name", "read by OCR"))
            or brands & set(outside)
        )
    ]
    if payees:
        out.append(("an unconfirmed payee is presented under the brand", b.payment.refs))
    return out


@rule(
    "copied_asset_match",
    "abuse",
    "An image matches a brand reference asset and the page or domain also presents that brand",
    "impersonation",
)
def _copied_asset(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or not b.visual.matches:
        return None
    brands = {m.reference.get("brand") for m in b.visual.matches}
    support = visual_corroboration(b, brands)
    if not support:
        return None  # visual_match_uncorroborated
    return Fired(
        f"{_match_text(b, b.visual.matches)}. Corroborated by: "
        + "; ".join(what for what, _ in support)
        + ". The host is not vouched for by the registry.",
        _uniq(*(m.refs for m in b.visual.matches), *(refs for _, refs in support)),
        details={"brands": sorted(brands), "corroboration": [w for w, _ in support]},
    )


@rule(
    "cloaking_suspected",
    "abuse",
    "The page shown to a browser differs materially from the one shown to the static fetcher,"
    " and the page or domain presents a protected brand",
    "impersonation",
)
def _cloaking(b: EvidenceBundle, p: dict) -> Fired | None:
    c = b.cloaking or {}
    if official(b) or registry_cleared(b) or not c.get("suspected"):
        return None
    shown = c.get("rendered", {}).get("brands") or c.get("static", {}).get("brands")
    if not (_brand_present(b) or domain_uses_brand(b) or shown):
        return None
    fields = [d.get("field") for d in c.get("differences") or []]
    return Fired(
        "Static fetch and browser were shown different pages (" + ", ".join(fields) + ");"
        f" the case is scored on the {c.get('score_on', 'rendered')} page.",
        _uniq(c.get("refs") or [], b.render.refs, b.http.refs),
        details={"differences": fields, "score_on": c.get("score_on")},
    )


# --- supporting signals ----------------------------------------------------------------


@rule(
    "visual_match_uncorroborated",
    "supporting",
    "An image matches a brand reference asset, with nothing else tying the page to the brand",
)
def _visual_uncorroborated(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or not b.visual.matches:
        return None
    brands = {m.reference.get("brand") for m in b.visual.matches}
    if visual_corroboration(b, brands):
        return None
    return Fired(
        f"{_match_text(b, b.visual.matches)}. Nothing else on the page or in the domain name"
        " ties it to the brand, so the match alone is not treated as impersonation.",
        _uniq(*(m.refs for m in b.visual.matches)),
    )


@rule(
    "brand_words_without_brand_context",
    "supporting",
    "A content-rich page uses a brand's words with no other sign of the brand",
    "shared_name",
)
def _shared_name(b: EvidenceBundle, p: dict) -> Fired | None:
    if registry_cleared(b) or not shared_name_page(b, p):
        return None
    if not (domain_uses_brand(b) or b.commerce.commerce):
        return None
    terms = b.association.context_terms
    seen = f" (only: {', '.join(terms)})" if terms else ""
    return Fired(
        f"The page presents {_names(b, presented_brands(b))} in {b.page.text_chars}"
        " characters of text, but names no other registry brand, uses fewer than two"
        f" ecosystem words{seen}, and asks for nothing: possibly another business or"
        " subject that shares the words. Not scored as impersonation; confirm by reading it.",
        _uniq(b.association.refs, b.page.refs, b.discovery.refs),
    )


@rule("domain_similarity_strong", "supporting", "Domain name strongly matches a brand")
def _sim_strong(b: EvidenceBundle, p: dict) -> Fired | None:
    if b.discovery.domain_match != "strong" or official(b):
        return None
    hits = [f"{h.get('type')}:{h.get('keyword')}" for h in b.discovery.hits[:5]]
    return Fired(f"Discovery matched the name strongly ({', '.join(hits)}).", b.discovery.refs)


@rule("domain_similarity_weak", "supporting", "Domain name weakly matches a brand")
def _sim_weak(b: EvidenceBundle, p: dict) -> Fired | None:
    if b.discovery.domain_match != "weak" or official(b):
        return None
    hits = [f"{h.get('type')}:{h.get('keyword')}" for h in b.discovery.hits[:5]]
    return Fired(f"Discovery matched the name weakly ({', '.join(hits)}).", b.discovery.refs)


@rule("recent_registration", "supporting", "Registrable domain registered recently")
def _recent(b: EvidenceBundle, p: dict) -> Fired | None:
    age = b.infrastructure.domain_age_days
    limit = int(p.get("recent_registration_days", 90))
    if age is None or age > limit or not (domain_uses_brand(b) or _brand_present(b)):
        return None
    return Fired(
        f"RDAP shows the domain was registered {age} days ago (threshold {limit}).",
        b.infrastructure.refs,
    )


@rule("dns_mixed_private", "supporting", "DNS answers mix public and private addresses")
def _mixed(b: EvidenceBundle, p: dict) -> Fired | None:
    if not b.infrastructure.dns_mixed_private:
        return None
    return Fired("DNS returned both public and private/blocked addresses.", b.infrastructure.refs)


@rule(
    "parked_typosquat",
    "supporting",
    "Brand-matching domain serves a parking or placeholder page",
    "typosquat_parked",
)
def _parked(b: EvidenceBundle, p: dict) -> Fired | None:
    if official(b) or not b.page.parked_cues or not domain_uses_brand(b):
        return None
    cues = ", ".join(sorted({c.get("cue") for c in b.page.parked_cues})[:4])
    return Fired(
        f"The brand-matching domain serves a parking/placeholder page ({cues}).",
        _uniq(b.page.refs, b.discovery.refs),
    )


@rule("social_engineering_language", "supporting", "Lure language next to brand content")
def _lures(b: EvidenceBundle, p: dict) -> Fired | None:
    if official(b) or not b.page.lures or not (_brand_present(b) or domain_uses_brand(b)):
        return None
    cats = sorted({lu.get("category") for lu in b.page.lures})
    cues = ", ".join(repr(lu.get("cue")) for lu in b.page.lures[:3])
    return Fired(f"Lure language ({', '.join(cats)}): {cues}.", b.page.refs)


@rule("client_redirect_offsite", "supporting", "Page redirects the browser to another domain")
def _client_redirect(b: EvidenceBundle, p: dict) -> Fired | None:
    if official(b) or not (domain_uses_brand(b) or _brand_present(b)):
        return None
    targets = [r.get("url") for r in b.page.meta_refresh + b.page.script_redirects if r.get("url")]
    own = b.subject.registrable_domain
    offsite = [t for t in targets if own and _registrable(t) not in (own, None)]
    if not offsite:
        return None
    return Fired(
        f"Client-side redirect (meta refresh or script) to {', '.join(offsite[:3])}.", b.page.refs
    )


@rule("blocked_redirect", "supporting", "A redirect pointed at a blocked (internal) address")
def _blocked_redirect(b: EvidenceBundle, p: dict) -> Fired | None:
    if b.http.outcome != "blocked_redirect":
        return None
    reason = (b.http.error or {}).get("reason") or (b.http.error or {}).get("kind") or "blocked"
    return Fired(
        f"The site redirected toward an address the network policy blocks ({reason});"
        " the redirect was not followed.",
        b.http.refs,
    )


@rule(
    "unobserved_content_on_lookalike",
    "supporting",
    "Strong lookalike whose content static analysis could not see",
)
def _unobserved(b: EvidenceBundle, p: dict) -> Fired | None:
    if official(b) or b.discovery.domain_match != "strong":
        return None
    gaps = [
        g
        for g in b.incomplete
        if g
        in (
            "js_shell",
            "image_only",
            "empty_page",
            "not_fetched",
            "http_error_status",
            "network_block_page",
        )
        or g.startswith("fetch_")
    ]
    if not gaps:
        return None
    return Fired(
        f"The domain strongly matches a brand but its content was not observable statically"
        f" ({', '.join(gaps)}).",
        _uniq(b.http.refs, b.page.refs, b.discovery.refs),
    )


# --- registry relief -------------------------------------------------------------------


@rule("official_domain", "relief", "Host is under a confirmed official domain")
def _official(b: EvidenceBundle, p: dict) -> Fired | None:
    if not official(b):
        return None
    d = b.registry.official_domain
    return Fired(f"The host is under the confirmed official domain {d}.", [f"registry:domain:{d}"])


@rule("redirects_to_official", "relief", "Final URL is under a confirmed official domain")
def _to_official(b: EvidenceBundle, p: dict) -> Fired | None:
    if not redirected_to_official(b):
        return None
    d = b.registry.final_url_official_domain
    return Fired(
        f"The fetch ended on the confirmed official domain {d} ({b.http.final_url}).",
        _uniq([f"registry:domain:{d}"], b.http.refs),
    )


@rule("confirmed_payee", "relief", "Payment goes to a confirmed registry payee")
def _confirmed_payee(b: EvidenceBundle, p: dict) -> Fired | None:
    known = [o for o in b.payment.observations if o.attribution == "registry_known_payee"]
    # Relief only when every payee on the page is confirmed: a hidden copy of the
    # real payee must not offset a scam payee beside it.
    if not known or unconfirmed_payees(b, (*CLAIMS, "unrelated")):
        return None
    ids = sorted({(o.registry_payee or {}).get("id", "?") for o in known})
    return Fired(
        f"Payment identifier(s) {_payee_text(known)} belong to confirmed registry payee(s)"
        f" {', '.join(ids)}.",
        _uniq([f"registry:payee:{i}" for i in ids], b.payment.refs),
    )


@rule("confirmed_relationship", "relief", "Registry confirms a relationship for this domain")
def _relationship(b: EvidenceBundle, p: dict) -> Fired | None:
    if not related(b):
        return None
    rels = b.registry.confirmed_relationships
    text = ", ".join(f"{r['from']} {r['type']} {r['to']}" for r in rels[:3])
    return Fired(
        f"The registry confirms: {text}.",
        [f"registry:relationship:{r['from']}>{r['to']}" for r in rels[:3]],
    )
