"""PV5-1 served boundary: hostile stored text on served pages (acceptance 7), the real
loopback listener (A3b: one test binds 127.0.0.1 for its own duration), and the serve
entry point refusing before it binds anything."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import threading
import time
from html.parser import HTMLParser

import pytest
from tests.unit.dashboard.served.conftest import ORIGIN, login
from tests.unit.dashboard.snapshot_support import make_snapshot
from tests.unit.dashboard.test_dashboard_render import LRI, NUL, PAYLOADS, RLO, ZWJ, _inject

from brandsentinel.dashboard import render as R

SERVED_HREF = re.compile(
    r"^(/|/overview(\?brand=[a-z0-9-]+)?|/cases/\d+|/login|#main|/queue(\?[A-Za-z0-9_=&%.-]*)?"
    r"|/today|/lookup(\?q=[A-Za-z0-9_%.-]*)?|/watchlist|/health|/knowledge(#h-[a-z-]+)?|#h-[a-z-]+)$"
)


def _sid(served) -> str:
    with served["holder"].lock:
        return served["holder"].current.snapshot_id


class Shape(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.shape: list[tuple] = []
        self.hrefs: list[str] = []
        self.scripts: list[dict] = []

    def handle_starttag(self, tag, attrs):
        # The snapshot id differs between two snapshots by design: not part of the shape.
        shaped = [(k, "<id>" if k == "data-snapshot" else v) for k, v in attrs]
        self.shape.append((tag, tuple(sorted(shaped))))
        a = dict(attrs)
        if "href" in a:
            self.hrefs.append(a["href"] or "")
        if tag == "script":
            self.scripts.append(a)
        for k, _ in attrs:
            assert not k.startswith("on") and k != "style" and not k.startswith("hx-on"), k

    def handle_endtag(self, tag):
        self.shape.append(("/", tag))


def _served_case(served, payload: str) -> str:
    store, case_id = served["store"], served["ids"][0]
    _inject(store.conn, case_id, payload)
    # A fixed time: the shape oracle includes the `datetime` attribute of the snapshot time.
    make_snapshot(store.conn, served["root"], created_at=1_800_000_000.0)
    assert served["holder"].refresh()
    r = served["client"].get(f"/cases/{case_id}")
    assert r.status_code == 200
    return r.text


@pytest.mark.parametrize("payload", PAYLOADS)
def test_hostile_stored_text_is_inert_on_served_pages(served, payload):
    login(served)
    html = _served_case(served, payload)
    hostile = Shape()
    hostile.feed(html)
    plain = Shape()
    plain.feed(_served_case(served, "x"))
    assert hostile.shape == plain.shape  # the page shape never depends on the payload
    assert hostile.scripts == [
        {"src": "/static/htmx.min.js", "defer": None},
        {"src": "/static/feed.js", "defer": None},
    ]
    assert all(SERVED_HREF.match(h) for h in hostile.hrefs), hostile.hrefs
    low = html.lower()
    assert "<img" not in low and "<svg" not in low and "<iframe" not in low
    assert RLO not in html and LRI not in html and ZWJ not in html and NUL not in html
    if "<" in payload:
        assert payload not in html


def test_the_served_queue_and_partial_keep_links_on_this_origin(served):
    login(served)
    c = served["client"]
    for html in (
        c.get("/today").text,
        c.get("/queue").text,
        c.get("/overview").text,
        c.get("/health").text,
        c.get("/watchlist").text,
        c.get("/lookup?q=lumina").text,
        c.get("/knowledge").text,
        c.get(f"/partials/queue?snapshot={_sid(served)}", headers={"hx-request": "true"}).text,
    ):
        s = Shape()
        s.feed(html)
        assert all(SERVED_HREF.match(h) for h in s.hrefs), s.hrefs
        assert "url(http" not in html


# --- the real listener (A3b) ---------------------------------------------------------------


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_the_listener_binds_loopback_only_and_answers_with_the_headers(published, tmp_path):
    import uvicorn

    from brandsentinel.dashboard.app import build_app
    from brandsentinel.dashboard.config import DashboardConfig
    from brandsentinel.dashboard.holder import SnapshotHolder
    from brandsentinel.dashboard.security import LoginTokens, Sessions
    from brandsentinel.dashboard.serve import uvicorn_settings

    *_, root, _ = published
    config = DashboardConfig(
        snapshot_root=str(root), publisher_uid=os.geteuid(), port=_free_loopback_port(),
        runtime_dir=str(tmp_path / "run"), development=True,
    )  # fmt: skip
    holder = SnapshotHolder(config)
    assert holder.refresh()
    app = build_app(config, holder, LoginTokens(config.runtime_dir), Sessions(60.0))
    server = uvicorn.Server(uvicorn.Config(app, **uvicorn_settings(config)))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline, "listener did not start"
            time.sleep(0.02)
        bound = {s.getsockname() for srv in server.servers for s in srv.sockets}
        assert bound == {("127.0.0.1", config.port)}
        conn = http.client.HTTPConnection("127.0.0.1", config.port, timeout=5)
        try:
            conn.request("GET", "/readyz", headers={"Host": config.host_header})
            r = conn.getresponse()
            body = r.read()
            assert (r.status, body) == (200, b"ready")
            assert r.getheader("content-security-policy") == R.served_csp()
            assert r.getheader("server") is None and r.getheader("cache-control") == "no-store"
            conn.request("GET", "/", headers={"Host": "evil.test"})
            r = conn.getresponse()
            assert r.status == 421 and b"Queue" not in r.read()
        finally:
            conn.close()
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        holder.stop()
    assert not thread.is_alive()


# --- the serve entry point refuses before binding -------------------------------------------


@pytest.fixture
def no_bind(monkeypatch):
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: calls.append((a, k)))
    return calls


def _config_file(tmp_path, **over):
    d = tmp_path / "cfg"
    d.mkdir(mode=0o700)
    values = {
        "snapshot_root": str(tmp_path / "snapshots"),
        "publisher_uid": os.geteuid(),
        "port": 18765,
        "runtime_dir": str(tmp_path / "run"),
        "development": True,
        **over,
    }
    path = d / "dashboard.json"
    path.write_text(json.dumps(values), encoding="utf-8")
    os.chmod(path, 0o644)
    return str(path)


REFUSED_HOSTS = ["0.0.0.0", "::", "::1", "192.0.2.1"]  # noqa: S104 - every one is refused


@pytest.mark.parametrize("host", REFUSED_HOSTS)
def test_serve_refuses_a_non_loopback_bind_before_binding(tmp_path, no_bind, host, capsys):
    from brandsentinel.dashboard import serve

    assert serve.main(["--config", _config_file(tmp_path, host=host)]) == 2
    assert no_bind == [] and "refused" in capsys.readouterr().err
    assert not (tmp_path / "run").exists()  # no token was written either


def test_serve_refuses_root(tmp_path, no_bind, monkeypatch):
    from brandsentinel.dashboard import serve

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert serve.main(["--config", _config_file(tmp_path)]) == 2
    assert no_bind == []


def test_serve_binds_only_the_configured_loopback_address(tmp_path, no_bind, capsys, monkeypatch):
    from brandsentinel.dashboard import security, serve

    issued = []
    real = security.secrets.token_urlsafe
    monkeypatch.setattr(
        security.secrets, "token_urlsafe", lambda n: issued.append(real(n)) or issued[-1]
    )

    assert serve.main(["--config", _config_file(tmp_path)]) == 0
    ((_, kwargs),) = no_bind
    assert kwargs["host"] == "127.0.0.1" and kwargs["port"] == 18765
    assert kwargs["access_log"] is False and kwargs["proxy_headers"] is False
    assert kwargs["server_header"] is False
    out = capsys.readouterr().out
    assert not (tmp_path / "run" / "login-token").exists()  # removed on exit
    assert issued and "login-token" in out
    assert not any(t in out for t in issued)  # the path, never the token


# --- sign-in from a real browser ------------------------------------------------------------


def _meta_referrer(html: str) -> str:
    return re.search(r'<meta name="referrer" content="([^"]+)">', html).group(1)


def test_the_sign_in_form_lets_the_browser_send_its_origin(served):
    """Browsers send `Origin: null` on a POST from a page whose referrer policy is
    `no-referrer` (Fetch, "append a request Origin header"), and sign-in requires the real
    origin. So the pages that hold the sign-in form use `same-origin` (nothing is sent to
    another origin, and the URL never holds the token); every other page keeps
    `no-referrer`. Found in the PV5-1 browser session: sign-in was impossible in Chrome."""
    c = served["client"]
    for r in (c.get("/login"), _post_wrong_token(served)):
        assert '<form method="post" action="/login">' in r.text
        assert r.headers["referrer-policy"] == "same-origin"
        assert _meta_referrer(r.text) == "same-origin"
    login(served)
    for path in ("/", f"/cases/{served['ids'][0]}", "/cases/999999", "/healthz"):
        r = c.get(path)
        assert r.headers["referrer-policy"] == "no-referrer", path
        if r.headers["content-type"].startswith("text/html"):
            assert _meta_referrer(r.text) == "no-referrer", path


def test_a_null_origin_sign_in_is_still_refused(served):
    token = served["tokens"].path.read_text().strip()
    r = served["client"].post(
        "/login", data={"token": token}, headers={"origin": "null", "sec-fetch-site": "same-origin"}
    )
    assert r.status_code == 403 and "set-cookie" not in r.headers
    assert served["tokens"].path.read_text().strip() == token  # not consumed


def _post_wrong_token(served):
    return served["client"].post(
        "/login",
        data={"token": "wrong"},
        headers={"origin": served["config"].origin, "sec-fetch-site": "same-origin"},
    )


def test_the_filter_pushes_the_queue_url_not_the_partial(served):
    """The filter form has `hx-push-url`; without `HX-Push-Url` from the server, htmx pushes
    the partial's own URL, and reloading it gives 400. Found in the PV5-1 browser session."""
    login(served)
    c = served["client"]
    hx = {"hx-request": "true"}
    for query, pushed in [
        ("priority=P1&category=&show=all", "/queue?priority=P1"),
        ("show=unscored", "/queue?show=unscored"),
        ("", "/queue"),
        ("priority=P1&page=1", "/queue?priority=P1"),
    ]:
        r = c.get(f"/partials/queue?{query}&snapshot={_sid(served)}", headers=hx)
        assert r.status_code == 200
        assert r.headers.get("hx-push-url") == pushed, query
        page = c.get(pushed)
        assert page.status_code == 200
        assert re.findall(r'href="/cases/(\d+)"', r.text) == re.findall(
            r'href="/cases/(\d+)"', page.text.split('id="queue-results"', 1)[1]
        )


def test_a_partial_for_another_snapshot_reloads_the_page_instead_of_mixing(served):
    """The PV5-1 review found that after a refresh, a filter change swapped in rows from the
    new snapshot under the old page's snapshot line and banner. The form now sends the
    page's snapshot id; a partial for any other id is refused with `HX-Refresh`."""
    login(served)
    c = served["client"]
    hx = {"hx-request": "true"}
    page = c.get("/queue").text
    old = re.search(r'name="snapshot" value="([^"]+)"', page).group(1)
    assert old == _sid(served)
    make_snapshot(served["store"].conn, served["root"], created_at=1_800_000_100.0)
    assert served["holder"].refresh() and _sid(served) != old
    for query in (f"snapshot={old}", "", f"snapshot={_sid(served)}&snapshot={old}"):
        r = c.get(f"/partials/queue?priority=P1&{query}", headers=hx)
        assert r.status_code in (200, 400) and 'href="/cases/' not in r.text, query
        if r.status_code == 200:
            assert r.headers["hx-refresh"] == "true" and r.text == ""
    r = c.get(f"/partials/queue?priority=P1&snapshot={_sid(served)}", headers=hx)
    assert r.status_code == 200 and "hx-refresh" not in r.headers and 'href="/cases/' in r.text
    # A full page ignores the parameter (the form also works without script), and the
    # pushed URL never carries it.
    assert c.get(f"/queue?priority=P1&snapshot={old}").status_code == 200
    assert r.headers["hx-push-url"] == "/queue?priority=P1"


def test_the_landing_page_is_public_and_shows_no_workspace_data(served):
    c = served["client"]
    r = c.get("/")  # no session
    assert r.status_code == 200
    html = r.text
    assert "See the impersonation." in html and "not live telemetry" in html
    token = served["tokens"].path.read_text().strip()
    snapshot_id = served["holder"].current.snapshot_id
    names = [n for (n,) in served["store"].conn.execute("SELECT name FROM candidates")]
    for secret in (token, snapshot_id, str(served["tokens"].path), served["config"].snapshot_root,
                   *names, *(n.replace(".", "[.]") for n in names)):  # fmt: skip
        assert secret not in html
    assert "<form" not in html and "<img" not in html
    # One script: the landing page's own motion, from this origin, never inline.
    assert re.findall(r"<script[^>]*>", html) == ['<script src="/static/home.js" defer>']
    assert "</script>" in html and html.count("<script") == 1
    js = c.get("/static/home.js")  # public like every static file, and without a session
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    for banned in ("innerHTML", "eval(", "fetch(", "XMLHttpRequest", "localStorage",
                   "sessionStorage", "document.cookie", "http://", "https://"):  # fmt: skip
        code = "\n".join(x for x in js.text.splitlines() if not x.lstrip().startswith("//"))
        assert banned not in code.replace("http://www.w3.org/2000/svg", ""), banned
    s = Shape()
    s.feed(html)
    assert set(s.hrefs) <= {"#main", "#how", "#safety", "#real", "/today", "/knowledge"}, s.hrefs
    # The one inline stylesheet is the landing page's, and the header allows it by hash.
    css = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    assert css == R.home_css(R.ServedLinks()) and f"'sha256-{digest}'" in r.headers[
        "content-security-policy"]  # fmt: skip
    assert "unsafe" not in r.headers["content-security-policy"]


def test_only_the_landing_page_is_public(served):
    c = served["client"]
    for path in ("/today", "/queue", "/overview", "/lookup?q=x", "/watchlist", "/health",
                 "/knowledge", "/cases/1", "/nope", "/index.html"):  # fmt: skip
        r = c.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login", path
    assert c.get("/partials/queue", headers={"hx-request": "true"}).status_code == 401
    assert c.get("/", headers={"host": "localhost:8765"}).status_code == 421
    assert c.get("/", headers={"sec-fetch-site": "same-site"}).status_code == 403
    assert c.post("/", headers={"origin": ORIGIN}).status_code == 405
