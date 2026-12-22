"""PV5-0 accessibility checks that need no browser. They are implementation-time checks,
not an accessibility review: the human review, screen readers, participant testing and
timed comprehension remain outstanding (DP-2 closure addendum 1 and 2)."""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from markupsafe import escape

from brandsentinel.dashboard import overview as O
from brandsentinel.dashboard import render as R
from brandsentinel.dashboard.snapshot import open_snapshot
from brandsentinel.dashboard.views import case_ids, case_view, queue_view


class Outline(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack: list[tuple[str, dict]] = []
        self.headings: list[int] = []
        self.landmarks: set[str] = set()
        self.html_lang = None
        self.tables = 0
        self.captions = 0
        self.th_without_scope = 0
        self.marks_without_word = 0
        self.regions_bad = 0
        self.times_bad = 0
        self._last_mark = False
        self.skip_link = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "html":
            self.html_lang = a.get("lang")
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if tag in ("header", "nav", "main", "footer"):
            self.landmarks.add(tag)
        if tag == "table":
            self.tables += 1
        if tag == "caption":
            self.captions += 1
        if tag == "th" and a.get("scope") not in ("col", "row"):
            self.th_without_scope += 1
        if tag == "a" and a.get("href") == "#main":
            self.skip_link = True
        cls = (a.get("class") or "").split()
        if "mark" in cls:
            if a.get("aria-hidden") != "true":
                self.marks_without_word += 1
            self._last_mark = True
        if a.get("role") == "region" and not (a.get("aria-label") and a.get("tabindex") == "0"):
            self.regions_bad += 1
        if tag == "time" and not a.get("datetime"):
            self.times_bad += 1

    def handle_data(self, data):
        if self._last_mark and data.strip():
            self._last_mark = False

    def handle_endtag(self, tag):
        pass


def _pages(published):
    *_, root, _ = published
    with open_snapshot(str(root), allow_same_owner=True) as snap:
        q = queue_view(snap)
        yield "index.html", R.render_queue(q)
        over = O.select(O.build(snap, q), "", created_at=snap.manifest.created_at)
        yield "overview.html", R.render_overview(over)
        for i in case_ids(q):
            yield f"case-{i}.html", R.render_case(case_view(snap, i))
    yield "error.html", R.render_error("snapshot_missing")


def test_structure_landmarks_headings_tables_and_marks(published):
    for name, html in _pages(published):
        o = Outline()
        o.feed(html)
        assert o.html_lang == "en", name
        assert o.headings.count(1) == 1, name
        assert all(b - a <= 1 for a, b in zip(o.headings, o.headings[1:], strict=False)), (
            name,
            o.headings,
        )
        assert {"header", "nav", "main"} <= o.landmarks, name
        assert o.skip_link, name
        assert o.tables == o.captions, name
        assert o.th_without_scope == 0, name
        assert o.marks_without_word == 0, name
        assert o.regions_bad == 0, name
        assert o.times_bad == 0, name


def test_every_mark_has_its_state_word_beside_it(published):
    for name, html in _pages(published):
        for m in re.finditer(r'<span class="mark [^"]+" aria-hidden="true"></span>(.{0,80})', html):
            assert re.match(r"\s*\w", m.group(1)), (name, m.group(1)[:40])


def _hex(c: str) -> tuple[float, float, float]:
    c = c.lstrip("#")
    return tuple(int(c[i : i + 2], 16) / 255 for i in (0, 2, 4))


def _lum(c: str) -> float:
    def ch(v):
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

    r, g, b = (ch(v) for v in _hex(c))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _themes() -> list[dict[str, str]]:
    css = R.stylesheet()
    dark_block = css.split("@media (prefers-color-scheme: light)")[0]
    light_block = css.split("@media (prefers-color-scheme: light)")[1].split("}\n}")[0]

    def tokens(block):
        return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-f]{6})", block))

    dark, light_only = tokens(dark_block), tokens(light_block)
    assert set(light_only) == set(dark) - set(), "the light theme must redefine every colour"
    assert light_only["bg"] != dark["bg"]
    return [dark, light_only]


TEXT_PAIRS = [
    ("text", "bg"),
    ("text", "surface"),
    ("text", "surface-2"),
    ("text-2", "bg"),
    ("text-2", "surface"),
    ("text-2", "surface-2"),
    ("text-3", "bg"),
    ("accent-text", "bg"),
    ("accent-text", "surface"),
    ("attn", "bg"),
    ("attn", "surface"),
]
NONTEXT_PAIRS = [
    ("border-strong", "surface"),
    ("border-strong", "surface-2"),
    ("focus", "bg"),
    ("focus", "surface"),
    ("unknown", "surface"),
    ("unknown", "surface-2"),
    ("text", "surface"),
]


@pytest.mark.parametrize("theme", [0, 1], ids=["dark", "mist-light"])
def test_token_contrast_in_both_themes(theme):
    t = _themes()[theme]
    for fg, bg in TEXT_PAIRS:
        assert contrast(t[fg], t[bg]) >= 4.5, (fg, bg, round(contrast(t[fg], t[bg]), 2))
    for fg, bg in NONTEXT_PAIRS:
        assert contrast(t[fg], t[bg]) >= 3.0, (fg, bg, round(contrast(t[fg], t[bg]), 2))


def test_focus_rule_reflow_and_no_motion_in_the_stylesheet():
    css = R.stylesheet()
    assert "outline: 2px solid var(--focus)" in css and "outline-offset: 3px" in css
    assert not re.search(r"\b(animation|transition)(-[a-z-]+)?\s*:", css)
    # No fixed width wider than 320 px anywhere (wide tables scroll inside named regions).
    rules = re.sub(r"@media \([^)]*\)", "", css)  # breakpoints are not widths
    for value, unit in re.findall(r"(?<![-\w])(?:min-|max-)?width:\s*([0-9.]+)(px|rem)", rules):
        px = float(value) * (16 if unit == "rem" else 1)
        assert px <= 320, (value, unit)
    assert "@media (forced-colors: active)" in css


def test_the_landing_stylesheet_follows_the_same_inline_rules():
    css = R.home_css(R.StaticLinks())
    assert str(escape(css)) == css  # inlined and hashed: escaping must not change it
    assert not re.search(r"\b(animation|transition)(-[a-z-]+)?\s*:", css)
    assert ":focus-visible" in css
    rules = re.sub(r"@media \([^)]*\)", "", css)
    for value, unit in re.findall(r"(?<![-\w])(?:min-|max-)?width:\s*([0-9.]+)(px|rem)", rules):
        assert float(value) * (16 if unit == "rem" else 1) <= 320, (value, unit)


def test_the_landing_page_has_one_h1_landmarks_and_labels_its_illustration():
    html = R.render_home()
    assert html.count("<h1") == 1 and "<main" in html and 'aria-label="On this page"' in html
    assert "Illustration · synthetic · not live telemetry" in html
    assert 'href="today.html"' in html  # the static preview links into its own pages
    # The static file has no script (its CSP allows none); served, it loads home.js.
    assert "<script" not in html and "Content-Security-Policy" in html
    served = R.render_home(R.ServedLinks())
    assert served.count('<script src="/static/home.js" defer></script>') == 1
    # Motion controls stay hidden until the script runs; without it the picture is still.
    assert 'data-motion="" hidden>Play motion<' in served
    assert 'data-story="" data-name="donate-lumina[.]test" hidden' in served
    assert "Synthetic name · not a recorded case · not live" in served
