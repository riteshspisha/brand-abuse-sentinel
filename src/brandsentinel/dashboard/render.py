"""Server-side rendering for the dashboard: one autoescaping Jinja2 environment.

Two render modes share the same templates:

- `static` (PV5-0 preview): the stylesheet is inlined in one `<style>` element whose
  sha256 is in a CSP `<meta>`; links are `index.html` and `case-N.html`.
- `served` (PV5-1, development): the same hashed inline stylesheet, the CSP sent as a
  header (`served_csp`), htmx from this origin, links `/` and `/cases/N`.

Nothing from data is ever an attribute except `datetime` (strict ISO-8601, produced by
`iso()`) and classes taken from fixed tables. There is no image, frame or link to
anything outside the dashboard. The static preview has no script or form; served mode adds
only htmx from this origin and the sign-in form.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from importlib import resources
from urllib.parse import quote

from jinja2 import Environment, PackageLoader, StrictUndefined

from brandsentinel.dashboard import vocabulary as V
from brandsentinel.dashboard.insight import GAP_WORDS
from brandsentinel.dashboard.snapshot import ERRORS
from brandsentinel.dashboard.views import CaseView, QueueView, SnapshotInfo

FONT_FILES = ("Geist-Variable.woff2", "GeistMono-Variable.woff2")


@dataclass(frozen=True)
class StaticLinks:
    """Links for the static preview: flat files, no `..`."""

    font_base: str = "static/fonts/"

    def home(self) -> str:
        return "home.html"

    def today(self) -> str:
        return "today.html"

    def queue(self, **params) -> str:  # a flat file cannot filter
        return "index.html"

    def overview(self, **params) -> str:
        return "overview.html"

    def lookup(self, q: str = "") -> str:  # a flat file cannot search
        return "lookup.html"

    def watchlist(self, **params) -> str:
        return "watchlist.html"

    def health(self) -> str:
        return "health.html"

    def knowledge(self, anchor: str = "") -> str:
        return "knowledge.html" + (f"#{anchor}" if anchor else "")

    def case(self, case_id: int) -> str:
        return f"case-{int(case_id)}.html"


@dataclass(frozen=True)
class ServedLinks:
    """Links for the served dashboard (PV5-1): one canonical origin, absolute paths.
    `served` turns off the CSP meta tag (the policy is sent as a header) and loads htmx.
    Query values come only from validated filters (fixed codes and integers)."""

    font_base: str = "/static/fonts/"
    served: bool = True

    @staticmethod
    def _q(path: str, params: dict) -> str:
        query = "&".join(
            f"{k}={quote(str(v), safe='')}" for k, v in params.items() if v not in (None, "")
        )
        return path + (f"?{query}" if query else "")

    def home(self) -> str:
        return "/"

    def today(self) -> str:
        return "/today"

    def queue(self, **params) -> str:
        return self._q("/queue", params)

    def overview(self, **params) -> str:
        return self._q("/overview", params)

    def lookup(self, q: str = "") -> str:
        """`q` may be any recorded value; it is percent-encoded, never raw."""
        return self._q("/lookup", {"q": q})

    def watchlist(self, **params) -> str:
        return self._q("/watchlist", params)

    def health(self) -> str:
        return "/health"

    def knowledge(self, anchor: str = "") -> str:
        return "/knowledge" + (f"#{anchor}" if anchor else "")

    def queue_partial(self) -> str:
        return "/partials/queue"

    def case(self, case_id: int) -> str:
        return f"/cases/{int(case_id)}"


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("brandsentinel.dashboard", "templates"),
        autoescape=True,  # every template, whatever its extension
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


_ENV = _env()


def stylesheet(name: str = "dashboard.css") -> str:
    return (
        resources.files("brandsentinel.dashboard")
        .joinpath(f"static/{name}")
        .read_text(encoding="utf-8")
    )


def home_css(links: StaticLinks) -> str:
    """The landing page's own dark stylesheet, inlined and hashed like the workspace's."""
    return font_face(links) + stylesheet("home.css")


def _sha(css: str) -> str:
    return base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")


def font_face(links: StaticLinks) -> str:
    # Unquoted family names and URLs: the CSS never contains characters that HTML
    # escaping would change, so the inlined text equals the hashed text.
    return (
        f"@font-face {{ font-family: Geist; src: url({links.font_base}Geist-Variable.woff2);"
        " font-weight: 100 900; font-display: swap; }\n"
        "@font-face { font-family: GeistMono;"
        f" src: url({links.font_base}GeistMono-Variable.woff2);"
        " font-weight: 100 900; font-display: swap; }\n"
    )


def page_css(links: StaticLinks) -> str:
    return font_face(links) + stylesheet()


def csp_for(css: str) -> str:
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{digest}'; "
        "font-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'"
    )


def _render(template: str, links, **context) -> str:
    context.setdefault("attention", "")
    context.setdefault("referrer", "no-referrer")
    css = page_css(links)
    return _ENV.get_template(template).render(
        css=css,
        csp=csp_for(css),
        links=links,
        served=getattr(links, "served", False),
        V=_VOCAB,
        gap_words=GAP_WORDS,
        **context,
    )


def served_csp() -> str:
    """The header policy for the served dashboard: the hashed inline stylesheets (the
    workspace's and the landing page's; each page inlines exactly one of them), plus htmx
    from this origin and its same-origin requests."""
    work, home = _sha(page_css(ServedLinks())), _sha(home_css(ServedLinks()))
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{work}' 'sha256-{home}'; "
        "script-src 'self'; connect-src 'self'; font-src 'self'; img-src 'none'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )


def render_queue_partial(view, filt, links, x=None) -> str:
    return _ENV.get_template("partials/queue_results.html.j2").render(
        q=view, f=filt, links=links, served=True, V=_VOCAB, x=x or {}
    )


# A browser sends `Origin: null` on a POST from a page whose referrer policy is
# `no-referrer`, and sign-in requires the real origin. The sign-in page alone therefore
# uses `same-origin`: nothing goes to another origin and its URL never holds the token.
LOGIN_REFERRER_POLICY = "same-origin"


def render_login(links, *, message: str = "") -> str:
    return _render(
        "login.html.j2", links, info=None, message=message, referrer=LOGIN_REFERRER_POLICY
    )


@dataclass(frozen=True)
class _Vocab:
    not_live: str = V.NOT_LIVE
    label_history: str = V.LABEL_HISTORY_NOTE
    score_history: str = V.SCORE_HISTORY_NOTE
    context: str = V.CONTEXT_NOTE
    captured: str = V.CAPTURED_NOTE
    recorded: str = V.RECORDED_NOTE
    engine_value: str = V.ENGINE_VALUE
    not_built: tuple[str, ...] = V.NOT_BUILT
    contract: str = V.CONTRACT
    provisional: V.State = V.PROVISIONAL
    priority_class: tuple = tuple(V.PRIORITY_CLASS.items())


_VOCAB = _Vocab()


def render_queue(view: QueueView, links=None, filt=None, attention: str = "", x=None) -> str:
    return _render(
        "queue.html.j2", links or StaticLinks(), q=view, info=view.info, f=filt,
        attention=attention, x=x or {},
    )  # fmt: skip


def render_home(links=None) -> str:
    """The public landing page: fixed text and a synthetic illustration, no snapshot data."""
    links = links or StaticLinks()
    css = home_css(links)
    return _ENV.get_template("home.html.j2").render(
        css=css, csp=csp_for(css), links=links, served=getattr(links, "served", False)
    )


def render_today(today, info, links=None, attention: str = "") -> str:
    return _render("today.html.j2", links or StaticLinks(), t=today, info=info,
                   attention=attention)  # fmt: skip


def render_health(health, info, links=None, attention: str = "") -> str:
    return _render("health.html.j2", links or StaticLinks(), h=health, info=info,
                   attention=attention)  # fmt: skip


def render_watchlist(watch, info, links=None, attention: str = "", sel=None) -> str:
    return _render("watchlist.html.j2", links or StaticLinks(), w=watch, info=info,
                   attention=attention, sel=sel)  # fmt: skip


def render_lookup(found, pivots, info, links=None, attention: str = "", message: str = "") -> str:
    return _render("lookup.html.j2", links or StaticLinks(), r=found, pivots=pivots, info=info,
                   attention=attention, message=message)  # fmt: skip


def render_knowledge(knowledge, info, links=None, attention: str = "") -> str:
    return _render("knowledge.html.j2", links or StaticLinks(), k=knowledge, info=info,
                   attention=attention)  # fmt: skip


def render_not_found(links=None, info=None) -> str:
    return _render("error.html.j2", links or StaticLinks(), info=info, code="not_found",
                   message="There is no page at this address.", exit_code=None)  # fmt: skip


def render_bad_request(links=None, info=None) -> str:
    return _render(
        "error.html.j2", links or StaticLinks(), info=info, code="request_invalid",
        message="A parameter is outside its fixed set of values. Nothing was guessed.",
        exit_code=None,
    )  # fmt: skip


def render_overview(view, links=None, attention: str = "") -> str:
    return _render(
        "overview.html.j2", links or StaticLinks(), o=view, info=view.info, attention=attention
    )


def render_case(view: CaseView, links=None, attention: str = "", x=None, nav=None) -> str:
    return _render(
        "case.html.j2", links or StaticLinks(), c=view, info=view.info, attention=attention,
        x=x, nav=nav,
    )  # fmt: skip


def render_missing_case(case_id: int, info: SnapshotInfo, links=None) -> str:
    return _render(
        "error.html.j2",
        links or StaticLinks(),
        info=info,
        code="case_not_found",
        message=f"Case #{int(case_id)} is not in this snapshot.",
        exit_code=None,
    )


def render_error(code: str, links=None) -> str:
    """The page shown instead of any data when the snapshot is refused."""
    return _render(
        "error.html.j2",
        links or StaticLinks(),
        info=None,
        code=code if code in ERRORS else "snapshot_open_failed",
        message=_ERROR_TEXT.get(code, "The snapshot could not be opened."),
        exit_code=ERRORS.get(code),
    )


_ERROR_TEXT = {
    "snapshot_live_path": "The snapshot root is inside a production path or a store.",
    "snapshot_linked": "A link or a replaceable directory was found on the snapshot path.",
    "snapshot_missing": (
        "There is no published snapshot. Nothing is shown: this is not an empty queue."
    ),
    "snapshot_vanished": "The published snapshot disappeared while it was being opened.",
    "snapshot_is_store": "The snapshot directory holds a store marker.",
    "snapshot_writable": "The snapshot can be changed by this account or others.",
    "snapshot_not_single_file": "The snapshot is not a finished single-file database.",
    "manifest_invalid": "The snapshot manifest is missing or invalid.",
    "snapshot_digest_mismatch": "The database does not match its manifest.",
    "snapshot_open_failed": "The database could not be opened read-only.",
    "snapshot_schema_unsupported": "The snapshot's schema version is not supported.",
    "snapshot_structure_unexpected": "The snapshot's structure differs from schema v5.",
    "snapshot_integrity_failed": "The snapshot failed its integrity check.",
    "snapshot_unreadable_row": "A stored row could not be read.",
    "snapshot_changed": "The database file changed while it was being read.",
    "snapshot_unexpected_file": "The snapshot directory holds unexpected files.",
}

# Every class a template may emit. A test checks the rendered pages against it.
KNOWN_CLASSES = frozenset(
    {
        *V.MARKS.values(),
        *V.PRIORITY_CLASS.values(),
        "mark",
        "feed-state",  # the feed indicator; feed.js also sets feed-live/-warn/-off
        "bar",
        "day",
        "tile",
        "tiles",
        "tall",
        "trend",
        "state",
        "banner",
        "banner-dev",
        "eyebrow",
        "rail",
        "rail-group",
        "rail-planned",
        "page",
        "page-head",
        "page-sub",
        "panel",
        "grid",
        "num",
        "mono",
        "v",
        "chips",
        "chip",
        "name",
        "name-alt",
        "idn",
        "muted",
        "captured",
        "region",
        "tree",
        "note",
        "disclaimer",
        "prov",
        "skip",
        "error",
        "pri",
        "kv",
        "group-title",
        "footer",
        "here",
        "filters",
        "pager",
        "attention",
        "login",
        "topbar",
        "wordmark",
        "tag",
        "quick",
        "asof",
        "sr",
        "lede",
        "crumbs",
        "case-name",
        "rail-note",
        "pri-prov",
        "prov-word",
        "seen",
        "cautions",
        "why",
        "case-list",
        "case-line",
        "attn-list",
        "events",
        "next",
        "tile-note",
        "board",
        "wide",
        "tile-head",
        "tile-word",
        "two",
        "glance",
        "care",
        "gaps",
        "cmd",
        "where",
        "step",
        "prose",
        "toc",
        "queue",
        "solo",
        *(
            f"seen-{c}"
            for c in (
                "unscored",
                "not_fetched",
                "redirect",
                "failed",
                "error",
                "script",
                "empty",
                "read",
            )
        ),
    }
)
