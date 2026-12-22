"""PV5-1 served dashboard: routes, security controls, HTMX partials, refresh and holder
concurrency. TestClient (no socket); the real listener is in the listener test."""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path

import pytest
from tests.detection_support import lab_registry
from tests.unit.dashboard.served.conftest import ORIGIN, PORT, login
from tests.unit.dashboard.snapshot_support import make_snapshot, refresh_digest, reseal, writable

from brandsentinel.dashboard import render as R

SAME = {"sec-fetch-site": "same-origin"}


def test_queue_and_case_are_served_after_sign_in(served):
    c = served["client"]
    assert c.get("/today").status_code == 303
    login(served)
    assert "Today" in c.get("/today").text
    r = c.get("/queue")
    assert r.status_code == 200 and "Queue" in r.text
    for case_id in served["ids"]:
        assert f'href="/cases/{case_id}"' in r.text
        page = c.get(f"/cases/{case_id}")
        assert page.status_code == 200 and f"Case #{case_id}" in page.text
    assert "Not scored yet" in c.get(f"/cases/{served['unscored']}").text
    assert c.get("/cases/999999").status_code == 404


def test_every_response_carries_the_security_headers(served):
    c = served["client"]
    login(served)
    for path, expect in [
        ("/", 200),
        ("/cases/999999", 404),
        ("/nope", 404),
        ("/login", 200),
        ("/healthz", 200),
        ("/readyz", 200),
        ("/static/htmx.min.js", 200),
    ]:
        r = c.get(path)
        assert r.status_code == expect, path
        h = r.headers
        assert h["content-security-policy"] == R.served_csp(), path
        assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff"
        referrer = "same-origin" if path == "/login" else "no-referrer"  # see the boundary test
        assert h["referrer-policy"] == referrer and h["x-frame-options"] == "DENY"
        assert "server" not in h
    csp = R.served_csp()
    assert "unsafe" not in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp


def test_wrong_host_is_refused_before_anything(served):
    c = served["client"]
    login(served)
    for host in (f"localhost:{PORT}", "127.0.0.1", "evil.test", "127.0.0.1:1", "rebind.example"):
        r = c.get("/", headers={"host": host})
        assert r.status_code == 421 and "Queue" not in r.text, host


def test_cross_site_and_cross_origin_requests_are_refused(served):
    c = served["client"]
    login(served)
    for site in ("same-site", "cross-site"):
        assert c.get("/", headers={"sec-fetch-site": site}).status_code == 403
    assert c.get("/", headers={"origin": "http://127.0.0.1:9999"}).status_code == 403
    assert c.get("/", headers={"origin": "null"}).status_code == 403
    assert c.get("/", headers=SAME).status_code == 200
    assert c.get("/", headers={"sec-fetch-site": "none"}).status_code == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def test_data_routes_accept_only_get_and_head(served, method):
    c = served["client"]
    login(served)
    for path in ("/", f"/cases/{served['ids'][0]}", "/partials/queue", "/static/htmx.min.js"):
        r = c.request(method, path, headers={"origin": ORIGIN})
        assert r.status_code == 405, (method, path)


def test_head_is_answered_without_a_body(served):
    c = served["client"]
    login(served)
    r = c.head("/today")
    assert r.status_code == 200 and r.content == b""
    assert r.headers["content-security-policy"]


def test_no_api_documentation_routes(served):
    c = served["client"]
    login(served)
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert c.get(path).status_code == 404


def test_static_files_are_an_exact_allowlist(served):
    c = served["client"]
    for path in (
        "/static/../app.py",
        "/static/fonts/../../app.py",
        "/static/dashboard.css",
        "/static/%2e%2e/app.py",
        "/static/fonts/LICENSE.txt",
    ):
        r = c.get(path)  # the client may normalize `..` away: then it is an unknown route
        assert r.status_code in (303, 404) and "import" not in r.text, path
    r = c.get("/static/htmx.min.js")
    import hashlib

    assert hashlib.sha256(r.content).hexdigest() == (
        "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"
    )


def test_invalid_query_parameters_are_refused_not_guessed(served):
    c = served["client"]
    login(served)
    for q in (
        "priority=P9",
        "category=%3Cscript%3E",
        "show=everything",
        "page=0",
        "page=-1",
        "page=abc",
        "page=99999999",
        "extra=1",
        "priority=P1&priority=P2",
    ):
        assert c.get(f"/queue?{q}").status_code == 400, q
    assert c.get("/queue?" + "a" * 600).status_code == 414


def test_filters_and_paging(served):
    c = served["client"]
    login(served)
    all_ = c.get("/queue").text
    p1 = c.get("/queue?priority=P1").text
    assert "matching cases" in p1
    rows_all = re.findall(r'href="/cases/(\d+)"', all_)
    rows_p1 = re.findall(r'href="/cases/(\d+)"', p1)
    assert set(rows_p1) < set(rows_all)
    unscored = c.get("/queue?show=unscored").text
    assert re.findall(r'href="/cases/(\d+)"', unscored) == [str(served["unscored"])]


def test_the_partial_needs_htmx_and_matches_the_page(served):
    c = served["client"]
    login(served)
    assert c.get("/partials/queue").status_code == 400
    sid = served["holder"].current.snapshot_id
    r = c.get(f"/partials/queue?priority=P1&snapshot={sid}", headers={"hx-request": "true", **SAME})
    assert r.status_code == 200 and "<html" not in r.text
    full = c.get("/queue?priority=P1").text
    assert re.findall(r'href="/cases/(\d+)"', r.text) == re.findall(
        r'href="/cases/(\d+)"', full.split('id="queue-results"', 1)[1]
    )


def test_unauthenticated_htmx_gets_401_not_a_redirect(served):
    r = served["client"].get("/partials/queue", headers={"hx-request": "true"})
    assert r.status_code == 401


def test_pages_load_htmx_from_this_origin_with_safe_config(served):
    c = served["client"]
    login(served)
    html = c.get("/queue").text
    assert '<script src="/static/htmx.min.js" defer></script>' in html
    config = json.loads(re.search(r"<meta name=\"htmx-config\" content='([^']+)'", html).group(1))
    assert config["selfRequestsOnly"] and not config["allowEval"]
    assert not config["allowScriptTags"] and config["historyCacheSize"] == 0
    assert "hx-on" not in html and "Content-Security-Policy" not in html  # header, not meta
    # Only same-origin script files, never an inline script: htmx and the feed indicator.
    assert re.findall(r"<script[^>]*>", html) == [
        '<script src="/static/htmx.min.js" defer>',
        '<script src="/static/feed.js" defer>',
    ]


# --- sign-in -----------------------------------------------------------------------------


def _post(served, token, **headers):
    h = {"origin": ORIGIN, **SAME, **headers}
    return served["client"].post("/login", data={"token": token}, headers=h)


def test_the_token_is_single_use_and_rotates(served):
    token = served["tokens"].path.read_text().strip()
    assert _post(served, token).status_code == 303
    assert _post(served, token).status_code == 403  # spent
    new = served["tokens"].path.read_text().strip()
    assert new != token and _post(served, new).status_code == 303
    assert (served["tokens"].path.stat().st_mode & 0o777) == 0o600


def test_concurrent_sign_in_with_one_token_yields_one_session(served):
    token = served["tokens"].path.read_text().strip()
    results = []
    barrier = threading.Barrier(8)

    def attempt():
        barrier.wait()
        results.append(served["tokens"].consume(token))

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


def test_sign_in_needs_origin_form_encoding_and_a_small_body(served):
    token = served["tokens"].path.read_text().strip()
    c = served["client"]
    assert c.post("/login", data={"token": token}).status_code == 403  # no Origin
    assert c.post("/login", data={"token": token},
                  headers={"origin": "http://127.0.0.1:1"}).status_code == 403  # fmt: skip
    assert c.post("/login", json={"token": token}, headers={"origin": ORIGIN}).status_code == 415
    assert (
        c.post("/login", data={"token": "x" * 2000}, headers={"origin": ORIGIN}).status_code == 413
    )
    assert _post(served, token, **{"sec-fetch-site": "same-site"}).status_code == 403
    assert _post(served, token).status_code == 303  # still valid: none of the above consumed it


def test_repeated_failures_lock_sign_in_and_replace_the_token(served):
    token = served["tokens"].path.read_text().strip()
    for _ in range(5):
        assert _post(served, "wrong").status_code == 403
    assert served["tokens"].path.read_text().strip() != token
    assert _post(served, served["tokens"].path.read_text().strip()).status_code == 403  # locked


def test_the_session_cookie_flags_and_expiry(served):
    token = served["tokens"].path.read_text().strip()
    r = _post(served, token)
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"bs_dashboard_{PORT}=")
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Path=/" in cookie
    sessions = served["sessions"]
    sid = cookie.split("=", 1)[1].split(";", 1)[0]
    assert sessions.valid(sid)
    sessions._live[sid] = 0  # expired
    assert served["client"].get("/today").status_code == 303
    assert not sessions.valid("x" * 65) and not sessions.valid(None)


def test_the_token_never_appears_in_responses_or_urls(served):
    token = served["tokens"].path.read_text().strip()
    r = _post(served, token)
    assert token not in r.text and token not in r.headers.get("location", "")
    assert token not in served["client"].get("/login").text


# --- snapshot lifecycle ------------------------------------------------------------------


def test_no_snapshot_gives_the_error_page_and_not_ready(served, tmp_path):
    from brandsentinel.dashboard.config import DashboardConfig
    from brandsentinel.dashboard.holder import SnapshotHolder

    holder = served["holder"]
    with holder.lock:
        holder.current = None
        holder.error = "snapshot_missing"
    c = served["client"]
    login(served)
    r = c.get("/today")
    assert r.status_code == 503 and "snapshot_missing" in r.text and "Scored" not in r.text
    assert c.get("/readyz").status_code == 503
    empty = SnapshotHolder(DashboardConfig(
        snapshot_root=str(tmp_path / "none"), publisher_uid=0, port=PORT,
        runtime_dir=str(tmp_path / "r"), development=True))  # fmt: skip
    assert not empty.refresh() and empty.current is None and empty.error == "snapshot_missing"


def test_refresh_swaps_in_a_new_snapshot(served):
    holder = served["holder"]
    old = holder.current.snapshot_id
    make_snapshot(served["store"].conn, served["root"])
    assert holder.refresh()
    assert holder.current.snapshot_id != old
    assert not holder.refresh()  # unchanged CURRENT: nothing to do


def test_an_invalid_replacement_keeps_the_last_valid_snapshot_with_a_banner(served):
    holder = served["holder"]
    old = holder.current.snapshot_id
    bad = make_snapshot(served["store"].conn, served["root"])
    writable(bad)
    (bad / "store.sqlite").write_bytes(b"corrupt" * 100)
    reseal(bad)
    assert not holder.refresh()
    assert holder.current.snapshot_id == old and holder.error == "snapshot_digest_mismatch"
    login(served)
    page = served["client"].get("/today").text
    assert "newest published snapshot was refused (snapshot_digest_mismatch)" in page
    assert old in page


def test_concurrent_requests_during_refreshes_never_fail_or_mix(served):
    c = served["client"]
    login(served)
    holder = served["holder"]
    errors, ids_seen = [], []
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            r = c.get("/today")
            if r.status_code != 200:
                errors.append(r.status_code)
                continue
            found = re.findall(r"Snapshot (\d{8}T\d{6}Z-[0-9a-f]{8}) ·", r.text)
            ids_seen.append(tuple(found))

    threads = [threading.Thread(target=reader) for _ in range(8)]
    for t in threads:
        t.start()
    for _ in range(10):
        make_snapshot(served["store"].conn, served["root"])
        assert holder.refresh()
    stop.set()
    for t in threads:
        t.join()
    assert not errors
    assert ids_seen and all(len(found) == 1 for found in ids_seen)  # one snapshot per page


def test_a_mismatched_current_row_isolates_only_that_case(served):
    snap_dir = served["snapshot_dir"]
    import sqlite3

    writable(snap_dir)
    con = sqlite3.connect(snap_dir / "store.sqlite", isolation_level=None)
    ids = served["ids"]
    con.execute("UPDATE cases SET score_id = NULL WHERE id = ?", (ids[0],))
    con.close()
    reseal(snap_dir)
    refresh_digest(snap_dir)
    holder = served["holder"]
    with holder.lock:
        holder.current = None
    assert holder.refresh()
    login(served)
    c = served["client"]
    queue = c.get("/queue").text
    assert "Cannot be read by this version" in queue
    for other in ids[1:]:
        assert c.get(f"/cases/{other}").status_code == 200
    assert "cannot be read by this version" in c.get(f"/cases/{ids[0]}").text.lower()


def test_the_refusal_banner_clears_when_current_names_the_snapshot_shown(served):
    """PV5-1 review L4: if CURRENT is rolled back to the snapshot being served, there is
    no refusal left to report."""
    holder, root = served["holder"], served["root"]
    shown = holder.current.snapshot_id
    bad = make_snapshot(served["store"].conn, root, created_at=1_800_000_200.0)
    writable(bad)
    (bad / "store.sqlite").write_bytes(b"not a database")
    assert not holder.refresh() and holder.error
    (root / "CURRENT").write_text(shown + "\n")
    holder.refresh()
    with holder.lock:
        assert holder.error is None and holder.attention() == ""
        assert holder.current.snapshot_id == shown


def test_the_overview_is_served_and_filters_by_a_registry_brand_only(served):
    c = served["client"]
    assert c.get("/overview").status_code == 303  # signed in only
    login(served)
    r = c.get("/overview")
    assert r.status_code == 200 and "Monitored brands" in r.text
    assert 'href="/overview" aria-current="page"' in r.text
    one = c.get("/overview?brand=lumina-foundation")
    assert one.status_code == 200
    assert '<option value="lumina-foundation" selected>' in one.text
    for q in ("brand=nobody", "brand=%3Cscript%3E", "brand=a&brand=b", "other=1"):
        assert c.get(f"/overview?{q}").status_code == 400, q


def test_the_overview_follows_the_published_snapshot(served):
    from tests.unit.dashboard.snapshot_support import make_snapshot

    from brandsentinel.discovery.submit import submit
    from brandsentinel.matching.matcher import Matcher

    login(served)
    before = served["holder"].current.overview.names_total
    submit(served["store"], Matcher(lab_registry()), "http://later-lumina.test/")
    make_snapshot(served["store"].conn, served["root"])
    assert served["holder"].refresh()
    assert f"{before + 1} candidate names stored" in served["client"].get("/overview").text
    assert "later-lumina" in served["client"].get("/lookup?q=later-lumina").text


def test_every_analyst_page_is_served_and_refuses_unknown_parameters(served):
    login(served)
    c = served["client"]
    for path, word in (
        ("/today", "Today"),
        ("/queue", "Queue"),
        ("/overview", "Overview"),
        ("/lookup", "Look up"),
        ("/watchlist", "Watchlist"),
        ("/health", "Coverage &amp; Health"),
        ("/knowledge", "Knowledge Center"),
    ):
        r = c.get(path)
        assert r.status_code == 200 and f"<h1>{word}</h1>" in r.text, path
        assert 'aria-current="page"' in r.text, path
    for path in ("/health?x=1", "/knowledge?x=1", "/today?x=1", "/?x=1", "/watchlist?brand=nope",
                 "/watchlist?kind=nope", "/lookup?q=a&q=b", "/queue?evidence=nope",
                 "/queue?brand=nope", "/cases/1?x=1"):  # fmt: skip
        r = c.get(path)
        assert r.status_code == 400 and "Nothing was guessed" in r.text, path
    r = c.get("/no-such-page")
    assert r.status_code == 404 and "There is no page at this address." in r.text
    assert "Content-Security-Policy" in r.headers


def test_look_up_answers_from_the_snapshot_and_refuses_hostile_input(served):
    login(served)
    c = served["client"]
    case_id = served["ids"][1]
    name = (
        served["store"]
        .conn.execute(
            "SELECT c.name FROM cases k JOIN candidates c ON c.id = k.candidate_id WHERE k.id = ?",
            (case_id,),
        )
        .fetchone()[0]
    )
    r = c.get("/lookup", params={"q": "hxxps://" + name.replace(".", "[.]") + "/x"})
    assert r.status_code == 200 and f'href="/cases/{case_id}"' in r.text
    r = c.get("/lookup", params={"q": "<b>nothing-here</b>.example"})
    assert r.status_code == 200 and "Not in our local index" in r.text
    assert "<b>nothing" not in r.text
    r = c.get("/lookup", params={"q": "a\u202eb"})
    assert r.status_code == 400 and "at most 253 characters" in r.text


def test_the_case_page_answers_first_and_marks_an_unreviewed_priority_provisional(served):
    login(served)
    c = served["client"]
    labelled, unlabelled = served["ids"][0], served["ids"][1]
    page = c.get(f"/cases/{unlabelled}").text
    assert "At a glance" in page and "Provisional" in page and "cases label" in page
    assert "Previous case" in page or "Next case" in page
    assert "pri-prov" not in c.get(f"/cases/{labelled}").text.split("At a glance")[1][:2000]


# --- the feed indicator (PV5-ISHA) -------------------------------------------------------


def test_feed_state_needs_a_session_and_holds_ids_times_and_codes_only(served):
    import time

    from brandsentinel.dashboard import feed as F

    c = served["client"]
    assert c.get("/feed").status_code == 303  # signed out: to the sign-in page
    login(served)
    assert c.get("/feed?x=1").status_code == 400
    answer = c.get("/feed").json()
    assert (
        answer["state"] == "manual"
        and answer["snapshot_id"] == served["holder"].current.snapshot_id
    )
    now = time.time()
    status = F.FeedStatus(format=F.FEED_FORMAT, interval=10.0, started_at=now, checked_at=now)
    F.write_status(Path(served["root"]), status)
    r = c.get("/feed")
    assert r.json()["state"] == "live" and r.headers["cache-control"] == "no-store"
    names = [n for (n,) in served["store"].conn.execute("SELECT name FROM candidates")]
    assert not any(n in r.text for n in names)
    # Served pages leave the state to the indicator: no fixed "Not live." beside it.
    page = c.get("/queue").text
    assert 'id="feed"' in page and "Not live." not in page


def test_feed_script_is_served_and_never_builds_html():
    from importlib import resources

    js = resources.files("brandsentinel.dashboard").joinpath("static/feed.js").read_text()
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "Function(",
                   "document.write", "localStorage", "http:", "https:"):  # fmt: skip
        assert banned not in js, banned
    assert 'fetch("/feed"' in js and "textContent" in js
