"""The served dashboard (PV5-1): Overview, Queue and case pages over the snapshot holder.

Read-only. Every route is GET/HEAD except `POST /login`, which changes only sign-in
state. A pure ASGI guard runs before any route and on every response: method allowlist,
the canonical Host, Fetch Metadata and Origin checks, the session check, request-size
limits and the security headers (also on errors). Routes never raise to the server: any
failure becomes a page that names an error code and shows no data. See `security.py`.
"""

from __future__ import annotations

import contextlib
import time
from http.cookies import SimpleCookie
from importlib import resources
from urllib.parse import parse_qs

from fastapi import FastAPI
from starlette.datastructures import QueryParams
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

from brandsentinel.dashboard import feed as F
from brandsentinel.dashboard import overview as O
from brandsentinel.dashboard import pages as PG
from brandsentinel.dashboard import render as R
from brandsentinel.dashboard.config import DashboardConfig
from brandsentinel.dashboard.holder import SnapshotHolder
from brandsentinel.dashboard.security import LoginTokens, Sessions
from brandsentinel.dashboard.views import FilterError, QueueFilter, case_view, filter_queue

LINKS = R.ServedLinks()
PUBLIC = ("/login", "/healthz", "/readyz", "/static/")
# Exact public paths: the landing page shows fixed text only, never snapshot data.
PUBLIC_EXACT = ("/",)
MAX_QUERY = 512
MAX_LOGIN_BODY = 1024
STATIC = {
    "fonts/Geist-Variable.woff2": ("static/fonts/Geist-Variable.woff2", "font/woff2"),
    "fonts/GeistMono-Variable.woff2": ("static/fonts/GeistMono-Variable.woff2", "font/woff2"),
    "htmx.min.js": ("static/htmx.min.js", "text/javascript; charset=utf-8"),
    "home.js": ("static/home.js", "text/javascript; charset=utf-8"),  # landing page only
    "feed.js": ("static/feed.js", "text/javascript; charset=utf-8"),  # signed-in pages
}


def _headers(csp: str) -> list[tuple[bytes, bytes]]:
    return [
        (b"content-security-policy", csp.encode()),
        (b"cache-control", b"no-store"),
        (b"referrer-policy", b"no-referrer"),
        (b"x-content-type-options", b"nosniff"),
        (b"cross-origin-opener-policy", b"same-origin"),
        (b"cross-origin-resource-policy", b"same-origin"),
        (b"x-frame-options", b"DENY"),
    ]


class Guard:
    """ASGI middleware: refuse before routing, and add the headers to every response."""

    def __init__(self, app, config: DashboardConfig, sessions: Sessions):
        self.app = app
        self.config = config
        self.sessions = sessions
        self.cookie = cookie_name(config)
        self.extra = _headers(R.served_csp())

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return  # no websockets

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                names = {k.lower() for k, _ in message.get("headers", [])}
                message["headers"] = [
                    *message.get("headers", []),
                    *(h for h in self.extra if h[0] not in names),
                ]
            await send(message)

        refusal = self._refusal(scope)
        if refusal is not None:
            status, text, extra_headers = refusal
            response = PlainTextResponse(text, status_code=status, headers=extra_headers)
            return await response(scope, receive, send_with_headers)
        try:
            await self.app(scope, receive, send_with_headers)
        except Exception:  # never a traceback, never data
            response = HTMLResponse(R.render_error("snapshot_open_failed", LINKS), 500)
            with contextlib.suppress(Exception):
                await response(scope, receive, send_with_headers)

    def _refusal(self, scope):
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        method, path = scope["method"], scope["path"]
        if headers.get("host") != self.config.host_header:
            return 421, "Misdirected request", None
        if method not in ("GET", "HEAD", "POST") or (method == "POST" and path != "/login"):
            return 405, "Method not allowed", {"allow": "GET, HEAD"}
        if len(scope.get("query_string", b"")) > MAX_QUERY:
            return 414, "Query too long", None
        site = headers.get("sec-fetch-site")
        if site is not None and site not in ("same-origin", "none"):
            return 403, "Cross-site request refused", None
        origin = headers.get("origin")
        if origin is not None and origin != self.config.origin:
            return 403, "Cross-origin request refused", None
        if method == "POST":
            if origin is None:
                return 403, "Origin required", None
            if headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
                return 415, "Unsupported content type", None
            length = headers.get("content-length", "")
            if not length.isdigit() or int(length) > MAX_LOGIN_BODY:
                return 413, "Request too large", None
        elif "content-length" in headers and headers["content-length"] != "0":
            return 413, "No request body is accepted", None
        if path in PUBLIC_EXACT or any(
            path == p or (p.endswith("/") and path.startswith(p)) for p in PUBLIC
        ):
            return None
        if not self.sessions.valid(_cookie(headers.get("cookie", ""), self.cookie)):
            if headers.get("hx-request"):
                return 401, "Sign in again", None
            return 303, "Sign in", {"location": "/login"}
        return None


def cookie_name(config: DashboardConfig) -> str:
    return f"bs_dashboard_{config.port}"


def _cookie(header: str, name: str) -> str | None:
    jar = SimpleCookie()
    with contextlib.suppress(Exception):
        jar.load(header)
    morsel = jar.get(name)
    return morsel.value if morsel else None


def build_app(
    config: DashboardConfig, holder: SnapshotHolder, tokens: LoginTokens, sessions: Sessions
):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_exception_handler(404, lambda request, exc: HTMLResponse(
        R.render_not_found(LINKS), status_code=404))  # fmt: skip

    def page(html: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(html, status_code=status)

    def no_snapshot() -> HTMLResponse:
        return page(R.render_error(holder.error or "snapshot_missing", LINKS), 503)

    def queue_parts(request: Request, *, partial: bool = False):
        """Build the Queue view under the lock. `snapshot` is the id of the snapshot the
        page was rendered from (the filter form sends it); a partial for any other
        snapshot is never returned, so one page never mixes two snapshots."""
        params = QueryParams(request.url.query)
        shown = params.getlist("snapshot")
        try:
            if len(shown) > 1:
                raise FilterError("unexpected parameter")
            f = QueueFilter.parse(
                QueryParams([(k, v) for k, v in params.multi_items() if k != "snapshot"])
            )
        except FilterError:
            return None, None, page(R.render_bad_request(LINKS), 400), ""
        with holder.lock:
            cur = holder.current
            if cur is None:
                return None, None, no_snapshot(), ""
            if partial and shown != [cur.snapshot_id]:
                stale = Response(status_code=200)
                stale.headers["hx-refresh"] = "true"  # reload the whole page on one snapshot
                return None, None, stale, ""
            known = {b.id: b.name for b in cur.overview.brands}
            if f.brand and f.brand not in known:
                return None, None, page(R.render_bad_request(LINKS), 400), ""
            view, filt = filter_queue(cur.queue, f, cur.facets, tuple(known.items()))
            x = {cid: i.x for cid, i in cur.pages.items.items()} if cur.pages else {}
            attention = holder.attention()
        return view, filt, None, (attention, x)

    async def queue(request: Request):
        view, filt, failure, extra = queue_parts(request)
        if failure:
            return failure
        attention, x = extra
        return page(R.render_queue(view, LINKS, filt, attention=attention, x=x))

    async def queue_partial(request: Request):
        if request.headers.get("hx-request") != "true":
            return PlainTextResponse("Partial requests come from the Queue page", 400)
        view, filt, failure, extra = queue_parts(request, partial=True)
        if failure:
            return failure
        response = page(R.render_queue_partial(view, filt, LINKS, x=extra[1]))
        # The form pushes a history entry: name the Queue page, not this partial, so that a
        # reload or Back shows the page. Built from the validated filter, never the raw query.
        response.headers["hx-push-url"] = LINKS.queue(
            **filt.params(filt.page if filt.page > 1 else None)
        )
        return response

    async def overview(request: Request):
        params = QueryParams(request.url.query)
        brand = params.get("brand", "")
        with holder.lock:
            cur = holder.current
            if cur is None:
                return no_snapshot()
            base, created = cur.overview, cur.snapshot.manifest.created_at
            attention = holder.attention()
        one = len(params.getlist("brand")) <= 1 and not set(params) - {"brand"}
        if not one or (brand and brand not in base.brand_ids):
            return page(R.render_bad_request(LINKS), 400)
        view = O.select(base, brand, created_at=created)
        return page(R.render_overview(view, LINKS, attention=attention))

    async def case(request: Request):
        case_id = request.path_params["case_id"]
        if not 0 < case_id < 2**53:
            return page(R.render_not_found(LINKS), 404)
        if request.url.query:
            return page(R.render_bad_request(LINKS), 400)
        with holder.lock:
            cur = holder.current
            if cur is None:
                return no_snapshot()
            view = case_view(cur.snapshot, case_id)
            info = cur.queue.info
            item = cur.pages.items.get(case_id) if cur.pages else None
            nav = PG.case_nav(cur.pages, case_id) if cur.pages else None
            attention = holder.attention()
        if view is None:
            return page(R.render_missing_case(case_id, info, LINKS), 404)
        return page(
            R.render_case(view, LINKS, attention=attention, x=item.x if item else None, nav=nav)
        )

    def simple(render, attr):
        """A page with no parameters, built from the snapshot's Pages."""

        async def handler(request: Request):
            if request.url.query:
                return page(R.render_bad_request(LINKS), 400)
            with holder.lock:
                cur = holder.current
                if cur is None:
                    return no_snapshot()
                model, info = getattr(cur.pages, attr), cur.queue.info
                attention = holder.attention()
            return page(render(model, info, LINKS, attention=attention))

        return handler

    async def lookup(request: Request):
        params = QueryParams(request.url.query)
        if set(params) - {"q"} or len(params.getlist("q")) > 1:
            return page(R.render_bad_request(LINKS), 400)
        raw = params.get("q", "")
        with holder.lock:
            cur = holder.current
            if cur is None:
                return no_snapshot()
            info, pages_ = cur.queue.info, cur.pages
            attention = holder.attention()
        message = ""
        try:
            found = PG.search(pages_, raw) if raw.strip() else None
        except PG.QueryError:
            found, message = None, "Enter a name, an address or a word of at most 253 characters."
        html = R.render_lookup(
            found, pages_.pivots, info, LINKS, attention=attention, message=message
        )
        return page(html, 400 if message else 200)

    async def watchlist(request: Request):
        params = QueryParams(request.url.query)
        if set(params) - {"brand", "kind"} or any(len(params.getlist(k)) > 1 for k in params):
            return page(R.render_bad_request(LINKS), 400)
        brand, kind = params.get("brand", ""), params.get("kind", "")
        with holder.lock:
            cur = holder.current
            if cur is None:
                return no_snapshot()
            watch, info = cur.pages.watch, cur.queue.info
            brands = tuple((b.id, b.name) for b in cur.overview.brands)
            attention = holder.attention()
        if (brand and brand not in dict(brands)) or (kind and kind not in watch.identity_kinds):
            return page(R.render_bad_request(LINKS), 400)
        sel = {"brand": brand, "kind": kind, "brands": brands}
        return page(R.render_watchlist(watch, info, LINKS, attention=attention, sel=sel))

    async def static(request: Request):
        entry = STATIC.get(request.path_params["name"])
        if entry is None:
            return PlainTextResponse("Not found", 404)
        data = resources.files("brandsentinel.dashboard").joinpath(entry[0]).read_bytes()
        return Response(data, media_type=entry[1])

    def login_form(message: str = "", status: int = 200) -> HTMLResponse:
        response = page(R.render_login(LINKS, message=message), status)
        response.headers["referrer-policy"] = R.LOGIN_REFERRER_POLICY  # see render.py
        return response

    async def login_page(request: Request):
        return login_form()

    async def login(request: Request):
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_LOGIN_BODY:
                return PlainTextResponse("Request too large", 413)
        values = parse_qs(body.decode("ascii", "replace"), max_num_fields=2)
        token = values.get("token", [""])
        if len(token) != 1 or not tokens.consume(token[0].strip()):
            return login_form("Sign-in failed. Use the current token.", 403)
        sid = sessions.create()
        response = RedirectResponse("/today", status_code=303)
        response.set_cookie(
            cookie_name(config), sid, max_age=int(config.session_seconds), path="/",
            httponly=True, samesite="strict", secure=False,
        )  # fmt: skip
        return response

    home_html = R.render_home(LINKS)  # fixed content: rendered once

    async def home(request: Request):
        if request.url.query:
            return page(R.render_bad_request(LINKS), 400)
        return page(home_html)

    async def healthz(request: Request):
        return PlainTextResponse("ok")

    async def feed(request: Request):
        """The feed's state for the signed-in pages' indicator (feed.js): ids, times and
        codes only. Behind the session check like every page."""
        if request.url.query:
            return PlainTextResponse("No parameters", 400)
        with holder.lock:
            cur = holder.current
            served = cur.snapshot_id if cur else None
            created = cur.snapshot.manifest.created_at if cur else None
            refused = holder.error
        status = F.read_status(
            config.snapshot_root,
            publisher_uid=config.publisher_uid,
            allow_same_owner=config.development,
        )
        answer = F.describe(
            status, served_id=served, created_at=created, refused=refused, now=time.time()
        )
        return JSONResponse(answer)

    async def readyz(request: Request):
        with holder.lock:
            ready = holder.current is not None
        return PlainTextResponse("ready" if ready else "no valid snapshot", 200 if ready else 503)

    # Starlette routes: GET also answers HEAD.
    app.add_route("/", home, methods=["GET"])
    app.add_route("/today", simple(R.render_today, "today"), methods=["GET"])
    app.add_route("/queue", queue, methods=["GET"])
    app.add_route("/overview", overview, methods=["GET"])
    app.add_route("/lookup", lookup, methods=["GET"])
    app.add_route("/watchlist", watchlist, methods=["GET"])
    app.add_route("/health", simple(R.render_health, "health"), methods=["GET"])
    app.add_route("/knowledge", simple(R.render_knowledge, "knowledge"), methods=["GET"])
    app.add_route("/partials/queue", queue_partial, methods=["GET"])
    app.add_route("/cases/{case_id:int}", case, methods=["GET"])
    app.add_route("/static/{name:path}", static, methods=["GET"])
    app.add_route("/login", login_page, methods=["GET"])
    app.add_route("/login", login, methods=["POST"])
    app.add_route("/feed", feed, methods=["GET"])
    app.add_route("/healthz", healthz, methods=["GET"])
    app.add_route("/readyz", readyz, methods=["GET"])
    return Guard(app, config, sessions)
