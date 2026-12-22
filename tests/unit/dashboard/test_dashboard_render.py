"""PV5-0 rendering: hostile stored data stays inert text, the pages make no outbound
request, the CSP holds, the wording rules hold, and the package carries its files."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from html.parser import HTMLParser
from importlib import resources
from pathlib import Path

import pytest
from markupsafe import escape
from tests.unit.dashboard.snapshot_support import make_snapshot

from brandsentinel.dashboard import overview as O
from brandsentinel.dashboard import render as R
from brandsentinel.dashboard.snapshot import ERRORS, open_snapshot
from brandsentinel.dashboard.views import case_ids, case_view, queue_view

DASHBOARD = Path(R.__file__).parent
RLO, LRI, ZWJ, NUL = chr(0x202E), chr(0x2066), chr(0x200D), chr(0)

ELEMENTS = {
    "html",
    "head",
    "meta",
    "title",
    "style",
    "body",
    "a",
    "header",
    "nav",
    "main",
    "footer",
    "p",
    "ul",
    "li",
    "section",
    "h1",
    "h2",
    "h3",
    "span",
    "bdi",
    "table",
    "caption",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "dl",
    "dt",
    "dd",
    "div",
    "br",
    "time",
    "ol",
    "code",
    "details",
    "summary",
}
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")
HREF = re.compile(
    r"^(index|overview|home|today|lookup|watchlist|health)\.html$|^knowledge\.html(#h-[a-z-]+)?$"
    r"|^case-\d+\.html$|^#(main|h-[a-z-]+)$"
)
ID = re.compile(r"^(main|queue-results|feed|h-[a-z0-9-]+)$")
SNAPSHOT = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")


ATTRIBUTE_RULES = {
    "class": lambda tag, v: all(t in R.KNOWN_CLASSES for t in v.split()),
    "href": lambda tag, v: tag == "a" and bool(HREF.match(v)),
    "id": lambda tag, v: bool(ID.match(v)),
    "datetime": lambda tag, v: tag == "time" and bool(ISO.match(v)),
    "lang": lambda tag, v: v in ("en", ""),
    "charset": lambda tag, v: v == "utf-8",
    "http-equiv": lambda tag, v: v == "Content-Security-Policy",
    "name": lambda tag, v: v in ("referrer", "viewport"),
    "content": lambda tag, v: tag == "meta",
    "role": lambda tag, v: v in ("region", "status", "search", "alert"),
    "tabindex": lambda tag, v: v in ("0", "-1"),
    "aria-hidden": lambda tag, v: v == "true",
    "aria-current": lambda tag, v: v == "page",
    "aria-label": lambda tag, v: "<" not in v and len(v) < 80,
    "aria-labelledby": lambda tag, v: bool(ID.match(v)),
    "scope": lambda tag, v: v in ("col", "row"),
    # The feed indicator names the snapshot the page was built from (feed.js compares it).
    "data-snapshot": lambda tag, v: tag == "p" and bool(SNAPSHOT.match(v)),
}


class Checker(HTMLParser):
    """Strict structure check: allowlisted elements and attributes, nothing else."""

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.shape: list[tuple] = []
        self.problems: list[str] = []
        self.in_style = False

    def handle_starttag(self, tag, attrs):
        # The snapshot id differs between two snapshots by design: not part of the shape.
        shaped = [(k, "<id>" if k == "data-snapshot" else v) for k, v in attrs]
        self.shape.append((tag, tuple(sorted(shaped))))
        if tag not in ELEMENTS:
            self.problems.append(f"element {tag}")
        for k, v in attrs:
            v = v or ""
            rule = ATTRIBUTE_RULES.get(k)
            if rule is None or not rule(tag, v):
                self.problems.append(f"attribute {k}={v[:40]!r} on {tag}")
        if tag == "style":
            self.in_style = True

    def handle_endtag(self, tag):
        self.shape.append(("/", tag))
        if tag == "style":
            self.in_style = False

    def handle_comment(self, data):
        self.problems.append("comment")

    def handle_decl(self, decl):
        if decl.lower() != "doctype html":
            self.problems.append(f"declaration {decl[:20]}")

    def handle_pi(self, data):
        self.problems.append("processing instruction")

    def unknown_decl(self, data):
        self.problems.append("unknown declaration")


def check(html: str) -> Checker:
    c = Checker()
    c.feed(html)
    c.close()
    assert not c.problems, c.problems[:10]
    return c


def opened(root):
    return open_snapshot(str(root), allow_same_owner=True)


def pages(root) -> dict[str, str]:
    with opened(root) as snap:
        q = queue_view(snap)
        over = O.select(O.build(snap, q), "", created_at=snap.manifest.created_at)
        out = {"index.html": R.render_queue(q), "overview.html": R.render_overview(over)}
        for i in case_ids(q):
            out[f"case-{i}.html"] = R.render_case(case_view(snap, i))
    return out


# --- hostile stored data --------------------------------------------------------------------

PAYLOADS = [
    "<script>alert(1)</script>",
    "</textarea><img src=x onerror=alert(1)>",
    '"><svg onload=alert(1)>',
    "<!-- x --><![CDATA[ y ]]>",
    "javascript:alert(document.domain)",
    "data:text/html;base64,PHNjcmlwdD4=",
    "{{ 7*7 }}{% raw %}",
    "</style><style>body{display:none}</style>",
    f"gnp{RLO}exe.{LRI}x{ZWJ}y{NUL}z",
    "http://evil.example.test/a?b=<x>&c='d'",
]


def _inject(store_conn, case_id: int, payload: str) -> None:
    """Write `payload` into every untrusted field of the case's stored decision, as
    hostile stored data would arrive (validated by the engine's own model)."""
    from brandsentinel.evidence.bundle import EvidenceBundle

    row = store_conn.execute(
        "SELECT id, bundle_json FROM scores WHERE case_id = ? ORDER BY id DESC LIMIT 1", (case_id,)
    ).fetchone()
    b = json.loads(row[1])
    b["subject"]["unicode_host"] = payload
    b["subject"]["subject_url"] = payload
    b["page"]["title"] = payload
    b["page"]["headings"] = [payload]
    b["page"]["meta_description"] = payload
    b["page"]["text_excerpt"] = payload
    b["http"]["final_url"] = payload
    b["http"]["redirect_chain"] = [{"url": payload, "status": 302}]
    b["http"]["error"] = {"kind": payload, "message": payload, "url": payload}
    b["cloaking"] = {payload: payload, "nested": {"deeper": [payload]}}
    EvidenceBundle.model_validate(b)
    store_conn.execute("UPDATE scores SET bundle_json = ? WHERE id = ?", (json.dumps(b), row[0]))


def _case_page(seeded, snap_root, payload: str) -> str:
    store, ids, *_ = seeded
    _inject(store.conn, ids[0], payload)
    make_snapshot(store.conn, snap_root, created_at=1_800_000_000.0)
    with opened(snap_root) as snap:
        return R.render_case(case_view(snap, ids[0]))


@pytest.mark.parametrize("payload", PAYLOADS)
def test_hostile_stored_text_renders_as_escaped_visible_text_only(seeded, snap_root, payload):
    html = _case_page(seeded, snap_root, payload)
    check(html)
    low = html.lower()
    assert "<script" not in low and "<img" not in low and "<svg" not in low and "<iframe" not in low
    if "{{" in payload:
        assert "{{ 7*7 }}" in html  # shown as text, never evaluated
    if payload.startswith("javascript:"):
        assert "javascript[:]alert" in html  # the subject URL field; page text stays text
    assert not re.search(r'href="(?![a-z]+\.html|case-\d+\.html|#)', html)
    assert RLO not in html and LRI not in html and ZWJ not in html and NUL not in html
    if "<" in payload:
        assert payload not in html  # never raw
    for ch in (RLO, LRI, ZWJ):
        if ch in payload:
            assert f"⟨U+{ord(ch):04X}⟩" in html


@pytest.mark.parametrize("payload", PAYLOADS)
def test_the_page_shape_does_not_depend_on_the_payload(seeded, snap_root, tmp_path, payload):
    """Differential oracle: the element and attribute sequence for a hostile value equals
    the sequence for the plain value x in the same fields."""
    hostile = check(_case_page(seeded, snap_root, payload)).shape
    store, ids, *_ = seeded
    _inject(store.conn, ids[0], "x")
    root2 = tmp_path / "plain"
    make_snapshot(store.conn, root2, created_at=1_800_000_000.0)
    with opened(root2) as snap:
        plain = check(R.render_case(case_view(snap, ids[0]))).shape
    assert hostile == plain


def test_only_the_error_class_of_fetch_and_enrichment_errors_is_shown(seeded, snap_root):
    from brandsentinel.evidence.bundle import EvidenceBundle

    store, ids, *_ = seeded
    row = store.conn.execute(
        "SELECT id, bundle_json FROM scores WHERE case_id = ?", (ids[0],)
    ).fetchone()
    b = json.loads(row[1])
    b["http"]["error"] = {"kind": "connect_error", "message": "MSG-SECRET", "url": "URL-SECRET"}
    b["infrastructure"]["errors"] = [
        {"source": "rdap", "kind": "timeout", "message": "MSG-SECRET-2"}
    ]
    EvidenceBundle.model_validate(b)
    store.conn.execute("UPDATE scores SET bundle_json = ? WHERE id = ?", (json.dumps(b), row[0]))
    make_snapshot(store.conn, snap_root)
    with opened(snap_root) as snap:
        html = R.render_case(case_view(snap, ids[0]))
    assert "connect_error" in html and "timeout" in html
    assert "MSG-SECRET" not in html and "URL-SECRET" not in html


def test_a_deep_dict_and_long_lists_are_bounded(seeded, snap_root):
    from brandsentinel.evidence.bundle import EvidenceBundle

    store, ids, *_ = seeded
    row = store.conn.execute(
        "SELECT id, bundle_json FROM scores WHERE case_id = ?", (ids[0],)
    ).fetchone()
    b = json.loads(row[1])
    deep: dict = {}
    cur = deep
    for _ in range(50):
        cur["k"] = {}
        cur = cur["k"]
    b["cloaking"] = {"deep": deep, "many": list(range(5000))}
    b["page"]["headings"] = [f"h{i}" for i in range(10_000)]
    b["page"]["title"] = "T" * 1_000_000
    EvidenceBundle.model_validate(b)
    store.conn.execute("UPDATE scores SET bundle_json = ? WHERE id = ?", (json.dumps(b), row[0]))
    make_snapshot(store.conn, snap_root)
    with opened(snap_root) as snap:
        html = R.render_case(case_view(snap, ids[0]))
    check(html)
    assert "nested value not shown (depth limit)" in html
    assert "4800 more not shown" in html and "9800 more headings not shown" in html
    assert "more characters not shown" in html and len(html) < 400_000


# --- outbound requests, CSP, source bans ----------------------------------------------------


def test_every_page_passes_the_allowlist_and_links_only_inside_the_preview(published):
    *_, root, _ = published
    for name, html in pages(root).items():
        check(html)
        assert "<script" not in html.lower() and "url(http" not in html, name


def test_the_csp_hashes_the_exact_inlined_stylesheet(published):
    *_, root, _ = published
    html = pages(root)["index.html"]
    css = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode()
    csp = R.csp_for(css)
    assert f"style-src 'sha256-{digest}'" in csp
    assert f'content="{escape(csp)}"' in html
    for part in ("default-src 'none'", "img-src 'none'", "base-uri 'none'", "form-action 'none'"):
        assert part in csp
    assert "unsafe-inline" not in csp and "script-src" not in csp
    # charset first, then the CSP, then the one style element.
    head = html.split("<style>", 1)[0]
    assert head.index('charset="utf-8"') < head.index("Content-Security-Policy")
    assert html.count("<style>") == 1


def test_the_stylesheet_is_unchanged_by_html_escaping_and_has_no_remote_url():
    css = R.page_css(R.StaticLinks())
    assert str(escape(css)) == css
    assert re.findall(r"url\(([^)]*)\)", css) == [
        "static/fonts/Geist-Variable.woff2",
        "static/fonts/GeistMono-Variable.woff2",
    ]
    assert "@import" not in css
    assert not re.search(r"\b(animation|transition)(-[a-z-]+)?\s*:", css)


def test_dashboard_sources_never_turn_off_escaping():
    banned = re.compile(
        r"\|\s*safe\b|Markup|markupsafe|__html__|autoescape\s*=\s*False|select_autoescape"
        r"|\{%-?\s*autoescape|from_string|style=|<script|<img|<form|<iframe|hx-on"
    )
    # PV5-1 served mode needs exactly: the sign-in form, the Queue filter form, the
    # Overview brand form (GET, inside `{% if served %}`), and one
    # same-origin htmx <script> in the base template (inside `{% if served %}`).
    allowed = {
        "login.html.j2": {"<form"},
        "queue_filters.html.j2": {"<form"},
        "overview.html.j2": {"<form"},
        "lookup.html.j2": {"<form"},
        "watchlist.html.j2": {"<form"},
        "_base.html.j2": {"<script", "<form"},  # htmx and feed.js, both from /static/
        "home.html.j2": {"<script"},  # /static/home.js, the landing page's motion
    }
    for path in [*DASHBOARD.rglob("*.py"), *DASHBOARD.rglob("*.j2")]:
        text = path.read_text(encoding="utf-8")
        hits = {m.group(0) for m in banned.finditer(text)} - allowed.get(path.name, set())
        assert not hits, (path.name, hits)
    base = (DASHBOARD / "templates" / "_base.html.j2").read_text(encoding="utf-8")
    assert base.count("<script") == 2
    served_only = base.split("{% if not served %}")[1].split("{% endif %}")[0]
    assert '<script src="/static/htmx.min.js" defer></script>' in served_only
    assert '<script src="/static/feed.js" defer></script>' in served_only


def test_the_static_preview_still_has_no_form_or_script(published):
    *_, root, _ = published
    for name, html in pages(root).items():
        low = html.lower()
        assert "<form" not in low and "<script" not in low and "htmx" not in low, name


def test_every_error_has_a_page_with_its_code_and_no_data():
    for code, exit_code in ERRORS.items():
        html = R.render_error(code)
        check(html)
        assert code in html and f"Exit code {exit_code}" in html
        assert "<table" not in html


# --- wording --------------------------------------------------------------------------------

BANNED_WORDS = re.compile(
    r"(?<!not )\bcomplete\b|\banalysis complete\b|\bsafe\b|\bhealthy\b|\bnot observed\b|%",
    re.I,
)


def _template_text(html: str) -> str:
    html = re.sub(r"<style>.*?</style>", "", html, flags=re.S)
    html = re.sub(r'<bdi class="v[^"]*">.*?</bdi>', "", html, flags=re.S)
    html = re.sub(r'<p class="prov mono">.*?</p>', "", html, flags=re.S)
    return re.sub(r"<[^>]+>", " ", html)


def test_template_authored_text_makes_no_forbidden_claim(published):
    *_, root, _ = published
    for name, html in pages(root).items():
        text = _template_text(html)
        assert not BANNED_WORDS.search(text), (name, BANNED_WORDS.search(text).group(0))
        assert "Development snapshot, read from a development store" in text


def test_vocabulary_constants_make_no_forbidden_claim():
    from brandsentinel.dashboard import vocabulary as V

    texts = [
        V.NOT_LIVE,
        V.LABEL_HISTORY_NOTE,
        V.SCORE_HISTORY_NOTE,
        V.CONTEXT_NOTE,
        V.CAPTURED_NOTE,
        V.RECORDED_NOTE,
        *V.MODE_BANNERS.values(),
        V.UNREADABLE.word,
        V.UNREADABLE.means,
    ]
    for group in (V.DECISION, V.GAPS, V.TRACE):
        for s in group.values():
            texts += [s.word, s.means]
    for t in texts:
        assert not BANNED_WORDS.search(t), t


def test_an_engine_value_complete_is_shown_as_a_labelled_code(seeded, snap_root):
    from brandsentinel.evidence.bundle import EvidenceBundle

    store, ids, *_ = seeded
    row = store.conn.execute(
        "SELECT id, bundle_json FROM scores WHERE case_id = ?", (ids[0],)
    ).fetchone()
    b = json.loads(row[1])
    b["render"]["status"] = "complete" if "status" in b["render"] else b["render"].get("status")
    b["cloaking"] = {"status": "complete"}
    EvidenceBundle.model_validate(b)
    store.conn.execute("UPDATE scores SET bundle_json = ? WHERE id = ?", (json.dumps(b), row[0]))
    make_snapshot(store.conn, snap_root)
    with opened(snap_root) as snap:
        html = R.render_case(case_view(snap, ids[0]))
    assert '<bdi class="v mono">complete</bdi>' in html
    assert "Codes are engine values" in html
    assert not BANNED_WORDS.search(_template_text(html))


# --- packaging ------------------------------------------------------------------------------


def test_templates_css_and_fonts_are_package_resources():
    pkg = resources.files("brandsentinel.dashboard")
    for name in (
        "_base.html.j2",
        "_macros.html.j2",
        "queue.html.j2",
        "case.html.j2",
        "error.html.j2",
    ):
        assert pkg.joinpath("templates", name).read_text(encoding="utf-8")
    assert pkg.joinpath("static", "dashboard.css").read_text(encoding="utf-8")
    sums = dict(
        reversed(line.split())
        for line in pkg.joinpath("static", "fonts", "SOURCE.txt")
        .read_text(encoding="utf-8")
        .splitlines()
        if re.match(r"^[0-9a-f]{64}  ", line)
    )
    for name in (*R.FONT_FILES, "LICENSE.txt"):
        data = pkg.joinpath("static", "fonts", name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == sums[name], name


def test_no_dashboard_resource_is_ignored_by_git_or_excluded_by_hatch():
    """hatch builds the wheel from `packages = ["src/brandsentinel"]` and skips files that
    git ignores. A real wheel build needs the build backend, which this offline
    environment does not have, so this checks both inputs instead."""
    import subprocess
    import tomllib

    root = DASHBOARD.parents[2]
    hatch = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"]
    wheel = hatch["build"]["targets"]["wheel"]
    assert wheel == {"packages": ["src/brandsentinel"]}, wheel  # no include/exclude rules
    files = [
        p.relative_to(root).as_posix()
        for p in DASHBOARD.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    ]
    r = subprocess.run(  # noqa: S603 - fixed argv, repository paths only
        ["git", "-C", str(root), "check-ignore", "--no-index", "--verbose", *files],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1 and not r.stdout, r.stdout  # 1 = nothing is ignored


def test_sqlite_version_supports_the_connection_hardening():
    c = sqlite3.connect(":memory:")
    c.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    assert c.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE)
    c.close()


# --- added after the implementation review (30b) ------------------------------------------

from brandsentinel.dashboard.names import _IPV4_IN_TEXT, _NAME_IN_TEXT  # noqa: E402


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        self._skip = tag in ("style", "title")

    def handle_endtag(self, tag):
        self._skip = False

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def visible(html: str) -> str:
    t = _Text()
    t.feed(html)
    return " ".join(t.parts)


def test_no_page_shows_a_live_dns_name_or_url(published):
    *_, root, _ = published
    for name, html in pages(root).items():
        text = visible(html)
        raw = _NAME_IN_TEXT.findall(text) + _IPV4_IN_TEXT.findall(text)
        assert not raw, (name, raw[:5])
        assert "http://" not in text and "https://" not in text, name


def test_hostile_text_in_rules_hits_labels_and_error_fields_is_inert(seeded, snap_root):
    from brandsentinel.evidence.bundle import EvidenceBundle
    from brandsentinel.policy.scorer import PolicyResult
    from brandsentinel.triage import record_label

    store, ids, *_ = seeded
    hostile = f"<b>x</b> evil.example.test {RLO} http://a.test/ MSG-SECRET"
    row = store.conn.execute(
        "SELECT id, bundle_json, result_json FROM scores WHERE case_id = ?", (ids[0],)
    ).fetchone()
    b, r = json.loads(row[1]), json.loads(row[2])
    b["discovery"]["hits"] = [{"type": "official_lookalike", "keyword": "luminafoundation.test"}]
    b["extractor_errors"] = [{"extractor": "page", "version": "1", "error": "MSG-SECRET"}]
    b["render"]["reason"] = "Traceback MSG-SECRET at /x"
    r["reasons"][0]["explanation"] = hostile
    r["summary"] = hostile
    EvidenceBundle.model_validate(b)
    PolicyResult.model_validate(r)
    store.conn.execute(
        "UPDATE scores SET bundle_json = ?, result_json = ? WHERE id = ?",
        (json.dumps(b), json.dumps(r), row[0]),
    )
    record_label(store.conn, ids[0], "overall", "suspicious", labelled_by=hostile)
    make_snapshot(store.conn, snap_root)
    with opened(snap_root) as snap:
        html = R.render_case(case_view(snap, ids[0]))
        queue = R.render_queue(queue_view(snap))
    for page in (html, queue):
        check(page)
        assert "<b>x</b>" not in page and RLO not in page
    text = visible(html)
    assert "MSG-SECRET" not in text.split("Other recorded evidence")[1]
    assert "evil.example[.]test" in text and "hxxp://a[.]test/" in text
    assert "luminafoundation[.]test" in text and "luminafoundation.test" not in text
    assert "detail not shown (free text)" in html


@pytest.mark.parametrize("cp", [0x2028, 0x00AD, 0xFEFF, 0xE0041, 0x3164, 0x034F, 0x180B])
def test_invisible_characters_are_markers_end_to_end(seeded, snap_root, cp):
    html = _case_page(seeded, snap_root, f"a{chr(cp)}b")
    assert chr(cp) not in html and f"a⟨U+{cp:04X}⟩b" in html


def test_the_queue_fallback_keeps_the_engine_order(published):
    import sqlite3 as sq

    from tests.unit.dashboard.snapshot_support import refresh_digest, reseal, writable

    from brandsentinel.triage import list_cases

    store, ids, _unscored, root, snapshot_dir = published
    engine = [c.case_id for c in list_cases(store.conn) if c.case_id != ids[1]]
    writable(snapshot_dir)
    c = sq.connect(snapshot_dir / "store.sqlite", isolation_level=None)
    c.execute("UPDATE scores SET result_json = '{bad' WHERE case_id = ?", (ids[1],))
    c.close()
    reseal(snapshot_dir)
    refresh_digest(snapshot_dir)
    with opened(root) as snap:
        q = queue_view(snap)
    assert [r.case_id for r in (*q.scored, *q.unscored)] == engine


def test_the_disclaimer_is_on_every_case_page_including_unscored(published):
    *_, root, _ = published
    from brandsentinel.triage.report import DISCLAIMER

    for name, html in pages(root).items():
        assert str(escape(DISCLAIMER)) in html, name


def test_a_capped_decision_and_a_pending_render_request_are_shown(seeded, snap_root):
    from brandsentinel.policy.scorer import PolicyResult
    from brandsentinel.store.records import add_fact

    store, ids, *_ = seeded
    row = store.conn.execute(
        "SELECT id, result_json FROM scores WHERE case_id = ?", (ids[2],)
    ).fetchone()
    r = json.loads(row[1])
    r["capped"] = True
    PolicyResult.model_validate(r)
    store.conn.execute("UPDATE scores SET result_json = ? WHERE id = ?", (json.dumps(r), row[0]))
    add_fact(
        store.conn,
        ids[2],
        source="analyst",
        name="render_request",
        value={"analysis_round": 5},
        collector_version="test",
    )
    make_snapshot(store.conn, snap_root)
    with opened(snap_root) as snap:
        html = R.render_case(case_view(snap, ids[2]))
    assert "Held at P3" in html and "no abuse evidence observed yet" in html
    assert "Analyst render requested for round 5, not decided yet." in html


def test_error_pages_and_all_template_constants_make_no_forbidden_claim():
    from brandsentinel.dashboard import vocabulary as V

    for code in ERRORS:
        assert not BANNED_WORDS.search(_template_text(R.render_error(code))), code
    for t in [*R._ERROR_TEXT.values(), *V.PV5_ADDITIONS.values(), V.ENGINE_VALUE, *V.NOT_BUILT]:
        assert not BANNED_WORDS.search(t), t


def test_redirect_addresses_and_unicode_names_are_defanged_on_the_page(seeded, snap_root):
    from brandsentinel.evidence.bundle import EvidenceBundle
    from brandsentinel.policy.scorer import PolicyResult

    store, ids, *_ = seeded
    row = store.conn.execute(
        "SELECT id, bundle_json, result_json FROM scores WHERE case_id = ?", (ids[0],)
    ).fetchone()
    b, r = json.loads(row[1]), json.loads(row[2])
    b["http"]["redirect_chain"] = [
        {"url": "http://a.test/", "status": 301, "address": "192.0.2.10"}
    ]
    r["reasons"][0]["explanation"] = (
        "posts to lum" + chr(0x0456) + "nafoundation.test from 198.51.100.9"
    )
    EvidenceBundle.model_validate(b)
    PolicyResult.model_validate(r)
    store.conn.execute(
        "UPDATE scores SET bundle_json = ?, result_json = ? WHERE id = ?",
        (json.dumps(b), json.dumps(r), row[0]),
    )
    make_snapshot(store.conn, snap_root)
    with opened(snap_root) as snap:
        text = visible(R.render_case(case_view(snap, ids[0])))
    assert "192.0.2.10" not in text and "address 192[.]0[.]2[.]10" in text
    assert "198[.]51[.]100[.]9" in text
    assert "lum" + chr(0x0456) + "nafoundation[.]test" in text
