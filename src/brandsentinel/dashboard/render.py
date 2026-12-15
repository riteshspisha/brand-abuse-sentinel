"""Server-side rendering for the dashboard: one autoescaping Jinja2 environment.

Two render modes share the same templates:

- `static` (PV5-0 preview): the stylesheet is inlined in one `<style>` element whose
  sha256 is in a CSP `<meta>`; links are `index.html` and `case-N.html`.
- `served` (PV5-1, not built): an external stylesheet, the CSP sent as a header with
  `style-src 'self'`, links `/` and `/cases/N`.

Nothing from data is ever an attribute except `datetime` (strict ISO-8601, produced by
`iso()`) and classes taken from fixed tables. There is no script, image, form, frame or
link to anything outside the preview.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from importlib import resources

from jinja2 import Environment, PackageLoader, StrictUndefined

from brandsentinel.dashboard import vocabulary as V
from brandsentinel.dashboard.snapshot import ERRORS
from brandsentinel.dashboard.views import CaseView, QueueView, SnapshotInfo

FONT_FILES = ("Geist-Variable.woff2", "GeistMono-Variable.woff2")


@dataclass(frozen=True)
class StaticLinks:
    """Links for the static preview: flat files, no `..`."""

    font_base: str = "static/fonts/"

    def queue(self) -> str:
        return "index.html"

    def case(self, case_id: int) -> str:
        return f"case-{int(case_id)}.html"


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("brandsentinel.dashboard", "templates"),
        autoescape=True,  # every template, whatever its extension
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


_ENV = _env()


def stylesheet() -> str:
    return (
        resources.files("brandsentinel.dashboard")
        .joinpath("static/dashboard.css")
        .read_text(encoding="utf-8")
    )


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


def _render(template: str, links: StaticLinks, **context) -> str:
    css = page_css(links)
    return _ENV.get_template(template).render(
        css=css, csp=csp_for(css), links=links, V=_VOCAB, **context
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


_VOCAB = _Vocab()


def render_queue(view: QueueView, links: StaticLinks | None = None) -> str:
    return _render("queue.html.j2", links or StaticLinks(), q=view, info=view.info)


def render_case(view: CaseView, links: StaticLinks | None = None) -> str:
    return _render("case.html.j2", links or StaticLinks(), c=view, info=view.info)


def render_missing_case(case_id: int, info: SnapshotInfo, links: StaticLinks | None = None) -> str:
    return _render(
        "error.html.j2",
        links or StaticLinks(),
        info=info,
        code="case_not_found",
        message=f"Case #{int(case_id)} is not in this snapshot.",
        exit_code=None,
    )


def render_error(code: str, links: StaticLinks | None = None) -> str:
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
    }
)
