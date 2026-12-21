"""policy/6: context for the passive word rules (PV5-ISHA, from the first real cases).

Each fault seen on real development cases has a synthetic regression here, beside the
hostile variant that must still score: a for-sale page, a business that shares a
brand's words, a network block or error page, and an explicit "not official"
disclaimer. Pages are synthetic; no real page bytes are used.
"""

from tests.detection_support import score_html

FILLER = " ".join(
    f"Our engineers completed project {i} for a commercial client, on schedule and within"
    " the agreed budget, with a full report on materials used."
    for i in range(14)
)  # about 1700 characters of text about something else


def page(title: str, heading: str, body: str = "", extra: str = "") -> str:
    return (
        f"<html><head><title>{title}</title></head><body><h1>{heading}</h1>"
        f"<p>{body}</p>{extra}</body></html>"
    )


def rules(r) -> set[str]:
    return {x.rule for x in r.reasons}


LOGIN = (
    '<form action="/login" method="post"><label>Email</label><input name="email">'
    '<label>Password</label><input type="password" name="pw"><button>Sign in</button></form>'
)
SALE = "This premium domain is available for purchase. Make an offer today. Domain for sale."


# --- domain for sale -------------------------------------------------------------------


def test_for_sale_page_presenting_the_brand_is_parked_at_most_p3_not_impersonation():
    _, r = score_html(
        page("sadhguru-offers.test - Domain For Sale", "Sadhguru Offers", SALE + " Price $499."),
        "http://sadhguru-offers.test/",
    )
    assert r.category == "typosquat_parked" and r.priority == "P3", r.summary
    assert "parked_typosquat" in rules(r)
    assert not rules(r) & {"lookalike_domain_brand_content", "unauthorized_commerce"}
    assert r.abuse_indicators == [] and r.similarity == "strong"
    assert any("for-sale or parking page" in m for m in r.manual_review)


def test_for_sale_text_on_a_phishing_page_does_not_hide_it():
    # Hostile: sale text added to a brand login page. Any active signal cancels the
    # sale reading, so the lookalike and credential rules both still fire.
    _, r = score_html(
        page("Sadhguru Members", "Sadhguru Members Login", SALE, LOGIN),
        "http://sadhguru-offers.test/",
    )
    assert {"credential_form_brand", "lookalike_domain_brand_content"} <= rules(r)
    assert r.priority in ("P1", "P2") and r.category == "credential_phishing"


# --- a business that shares the brand's words -------------------------------------------


def test_rich_page_sharing_the_words_without_brand_context_is_shared_name_low():
    _, r = score_html(
        page("Inner Engineering | Insulation Manufacturers", "Inner Engineering", FILLER),
        "http://innerengineering-works.test/",
    )
    assert "lookalike_domain_brand_content" not in rules(r)
    assert "brand_words_without_brand_context" in rules(r)
    assert r.category == "shared_name" and r.priority == "P4", r.summary


def test_one_common_context_word_is_not_brand_context():
    _, r = score_html(
        page("Inner Engineering", "Inner Engineering", FILLER + " Since its foundation."),
        "http://innerengineering-works.test/",
    )
    assert r.category == "shared_name", r.summary


def test_rich_page_with_brand_context_is_still_impersonation():
    for extra in (" Learn meditation and yoga with us.", " Taught by Sadhguru."):
        _, r = score_html(
            page("Inner Engineering", "Inner Engineering", FILLER + extra),
            "http://innerengineering-works.test/",
        )
        assert "lookalike_domain_brand_content" in rules(r), (extra, r.summary)
        assert r.category == "impersonation" and r.priority == "P2"


def test_thin_lookalike_page_with_only_the_brand_name_is_still_impersonation():
    _, r = score_html(
        page("Inner Engineering Online", "Inner Engineering", "Join the program."),
        "http://innerengineering-works.test/",
    )
    assert r.category == "impersonation" and r.priority in ("P1", "P2"), r.summary


def test_padding_a_brand_login_with_unrelated_text_does_not_hide_it():
    _, r = score_html(
        page("Inner Engineering", "Inner Engineering", FILLER, LOGIN),
        "http://innerengineering-works.test/",
    )
    assert {"credential_form_brand", "lookalike_domain_brand_content"} <= rules(r)
    assert r.category == "credential_phishing"


# --- network block pages and error answers ----------------------------------------------

BLOCK = page(
    "Web Page Blocked",
    "Web Page Blocked",
    "The web page you are trying to visit has been blocked in accordance with company"
    " policy. URL: sadhguru-offers.test/ Category: parked",
)


def test_network_block_page_with_an_error_status_is_unknown_never_benign():
    _, r = score_html(BLOCK, "http://sadhguru-offers.test/", status=503)
    # P3 under config/policy.yaml (unobserved_content_on_lookalike 15); never benign.
    assert r.category == "insufficient_evidence" and r.priority in ("P3", "P4"), r.summary
    assert {"http_error_status", "network_block_page"} <= set(r.unknowns)
    assert "network_block_page" in r.labels and r.evidence == "not_observed"
    assert any("HTTP 503" in m for m in r.manual_review)


def test_network_block_page_with_status_200_is_still_not_observed():
    _, r = score_html(BLOCK, "http://sadhguru-offers.test/")
    assert r.category == "insufficient_evidence" and "network_block_page" in r.unknowns


def test_error_status_alone_is_not_observed():
    _, r = score_html(page("Not Found", "Not Found"), "http://sadhguru-offers.test/", status=404)
    assert r.category == "insufficient_evidence" and r.evidence == "not_observed"


def test_block_page_text_on_a_phishing_page_keeps_its_abuse_score():
    clean = page("Sadhguru Members", "Sadhguru Members Login", "", LOGIN)
    hostile = page("Sadhguru Members", "Sadhguru Members Login", "Web page blocked.", LOGIN)
    _, a = score_html(clean, "http://sadhguru-offers.test/")
    _, b = score_html(hostile, "http://sadhguru-offers.test/")
    # The text can only add "not observed" points, never remove abuse points.
    assert b.score >= a.score and (b.priority, b.category) == (a.priority, a.category)
    assert set(a.abuse_indicators) == set(b.abuse_indicators)


# --- explicit disclaimers -----------------------------------------------------------------


def test_not_official_disclaimer_is_context_with_its_words_and_never_lowers_the_score():
    body = "Quotes and articles by Sadhguru, with news from Isha Foundation."
    plain = page("Sadhguru Online", "Sadhguru Online", body)
    said = page(
        "Sadhguru Online", "Sadhguru Online", body + " Not an official site of Isha Foundation."
    )
    _, a = score_html(plain, "http://sadhguru-offers.test/")
    _, b = score_html(said, "http://sadhguru-offers.test/")
    assert (a.score, a.priority, a.category) == (b.score, b.priority, b.category)
    note = next(c for c in b.context if c.label == "disclaimer_present")
    assert "not an official site" in note.explanation.lower()
    assert any("declares itself unofficial" in m for m in b.manual_review)


# --- similarity, abuse and evidence are reported apart ------------------------------------


def test_similarity_abuse_and_evidence_are_reported_apart():
    _, r = score_html(
        page("Sadhguru Members", "Sadhguru Members Login", "", LOGIN),
        "http://sadhguru-offers.test/",
    )
    assert r.similarity == "strong" and "credential_form_brand" in r.abuse_indicators
    assert r.evidence in ("observed", "partial")


def test_a_donation_word_without_any_means_of_payment_is_not_an_active_signal():
    _, r = score_html(
        page("Inner Engineering", "Inner Engineering", FILLER + " See our product offerings."),
        "http://innerengineering-works.test/",
    )
    assert r.category == "shared_name", r.summary
