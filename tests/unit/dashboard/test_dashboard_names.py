"""PV5-0 text and name safety: visible markers, length caps, defanging."""

import pytest

from brandsentinel.dashboard.names import (
    defang_host,
    defang_in_text,
    defang_url,
    display_forms,
    is_idn,
    visible_text,
)

# Built from code points, never written literally (ruff PLE2502, Trojan Source).
INVISIBLES = [
    0x202E,
    0x202A,
    0x2066,
    0x2069,
    0x200E,
    0x200F,
    0x061C,
    0x200B,
    0x200D,
    0x00AD,
    0x2060,
    0xFEFF,
    0x180E,
    0xE0041,
    0x3164,
    0x115F,
    0x1160,
    0xFE0F,
    0x2028,
    0x2029,
    0x0000,
    0x001B,
    0x0007,
    0x0085,
    0x00A0,
    0x3000,
    0xD800,
    0xE000,
]


@pytest.mark.parametrize("cp", INVISIBLES)
def test_every_invisible_or_control_character_becomes_a_visible_marker(cp):
    out = visible_text(f"a{chr(cp)}b")
    assert out == f"a⟨U+{cp:04X}⟩b"
    out.encode("utf-8")  # lone surrogates are gone, so the text always encodes


def test_ordinary_text_including_non_latin_scripts_is_unchanged():
    cyrillic = "\u0421\u043e\u0445\u0440\u0430\u043d\u0438\u043c"
    devanagari = "\u0928\u0926\u0940"
    s = f"Lumina Foundation \u00b7 {cyrillic} \u00b7 {devanagari} \u00b7 12 \u20b9"
    assert visible_text(s) == s


def test_length_is_capped_by_source_characters_without_splitting_a_marker():
    s = "x" * 9 + chr(0x202E) + "y" * 100
    out = visible_text(s, limit=10)
    assert out.startswith("x" * 9 + "⟨U+202E⟩")
    assert out.endswith("… 100 more characters not shown")


def test_a_megabyte_is_capped():
    assert len(visible_text("a" * 1_000_000, limit=2000)) < 2100


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("luminafoundation.test", "luminafoundation[.]test"),
        ("www.luminafoundation.test", "www.luminafoundation[.]test"),
        ("a.b.example.co.uk", "a.b.example[.]co[.]uk"),
        ("192.0.2.1", "192[.]0[.]2[.]1"),
        ("localhost", "localhost"),
        ("", ""),
    ],
)
def test_defang_host(host, expected):
    assert defang_host(host) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://login.luminafoundation.test/a?b=1",
            "hxxps://login.luminafoundation[.]test/a?b=1",
        ),
        ("http://user@evil.test:8080/x", "hxxp://user@evil[.]test:8080/x"),
        ("javascript:alert(1)", "javascript[:]alert(1)"),
        ("data:text/html,<b>", "data[:]text/html,<b>"),
    ],
)
def test_defang_url(url, expected):
    assert defang_url(url) == expected


def test_urls_inside_free_text_are_defanged():
    assert defang_in_text("see https://a.evil.test/x now") == "see hxxps://a.evil[.]test/x now"


def test_display_forms_show_the_ascii_form_and_mark_idn():
    cyr_i = chr(0x0456)
    f = display_forms("xn--lumnafoundation-92m.test", f"lum{cyr_i}nafoundation.test")
    assert f.idn and f.ascii == "xn--lumnafoundation-92m[.]test"
    assert f.unicode == f"lum{cyr_i}nafoundation[.]test"
    assert is_idn("a.xn--p1ai") and not is_idn("plain.test")


# --- D-25 defanging of IP literals and non-ASCII names in free text (final validation) -----

CYR_I = chr(0x0456)  # Cyrillic i, built from its code point


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("address 192.0.2.10", "address 192[.]0[.]2[.]10"),
        ("via 203.0.113.7:443", "via 203[.]0[.]113[.]7:443"),
        (f"lum{CYR_I}nafoundation.test", f"lum{CYR_I}nafoundation[.]test"),
        ("donate.\u0928\u0926\u0940.test", "donate.\u0928\u0926\u0940[.]test"),
        ("lumina\u3002test", "lumina[.]test"),
        ("evil\uff0eexample\uff0etest", "evil[.]example[.]test"),
        ("www.luminafoundation[.]test", "www.luminafoundation[.]test"),  # idempotent
    ],
)
def test_ip_literals_and_names_in_any_script_are_defanged_in_free_text(text, expected):
    assert defang_in_text(text) == expected


@pytest.mark.parametrize(
    "text",
    ["policy/5", "bundle/4", "Python 3.12.14", "threshold 0.8", "score 120"],
)
def test_versions_and_numbers_are_left_alone(text):
    assert defang_in_text(text) == text


# --- F7: bounded, non-recursive defanging (PV5-1) ---------------------------------------

import sys  # noqa: E402
import time  # noqa: E402

from brandsentinel.dashboard.names import MAX_DEFANG_INPUT  # noqa: E402


def _nested(n: int) -> str:
    return "".join(f"http://a{i}.example.test/?u=" for i in range(n))


@pytest.mark.parametrize("size", [4096, 64 * 1024, 1024 * 1024])
def test_deeply_nested_urls_never_recurse(size):
    text = _nested(size // 25 + 1)[:size]
    assert sys.getrecursionlimit() == 1000  # the default; no test raises it
    out = defang_in_text(text)
    assert "http://" not in out and "hxxp://" in out
    out2 = defang_url(text)
    assert "http://" not in out2


def test_input_is_capped_before_processing():
    text = "x " * (MAX_DEFANG_INPUT)
    assert len(defang_in_text(text)) <= MAX_DEFANG_INPUT


def _time(fn, arg) -> float:
    best = 1e9
    for _ in range(3):
        t = time.perf_counter()
        fn(arg)
        best = min(best, time.perf_counter() - t)
    return best


@pytest.mark.parametrize(
    "make",
    [
        lambda n: _nested(n // 25 + 1)[:n],
        lambda n: ("a." * n)[:n] + "_",
        lambda n: "." * n,
        lambda n: ("1." * n)[:n],
        lambda n: ("a:" * n)[:n],
        lambda n: ("1:" * n)[:n] + "g",
        lambda n: ("a:" * n)[:n] + "_",
    ],
    ids=[
        "nested-urls", "label-run", "dot-run", "digit-dots", "colon-run",
        "colon-run-word-suffix", "colon-run-underscore-suffix",
    ],
)  # fmt: skip
def test_processing_time_grows_linearly(make):
    small, large = make(1024), make(16 * 1024)  # 16x the input, within the input cap
    ratio = _time(defang_in_text, large) / max(_time(defang_in_text, small), 1e-6)
    assert ratio < 16 * 4, ratio  # linear with generous noise; quadratic would be ~256


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("from 2001:db8::1 now", "from 2001[:]db8[:][:]1 now"),
        ("fe80::1", "fe80[:][:]1"),
        ("at 08:53:20 UTC", "at 08:53:20 UTC"),
        ("fact:12 artifact:ab12", "fact:12 artifact:ab12"),
        ("reach ::1.", "reach [:][:]1."),
        ("2001:db8::1g", "2001:db8::1g"),
        ("x2001:db8::1", "x2001:db8::1"),
    ],
)
def test_ipv6_literals_are_defanged_and_clock_times_are_not(text, expected):
    assert defang_in_text(text) == expected


@pytest.mark.parametrize("text", ["1:" * 2048 + "g", "a:" * 2048 + "_", "f:" * 2048 + "z"])
def test_a_colon_run_with_a_failing_suffix_does_not_backtrack(text):
    """Hostile page data (a 2 KiB Location header, a title) reaches the IPv6 pass. The
    PV5-1 review found cubic backtracking there: 4 KiB took seconds, holding the GIL."""
    t = time.perf_counter()
    assert defang_in_text(text) == text
    assert time.perf_counter() - t < 0.5


def test_the_not_shown_count_refers_to_capped_source_characters():
    from brandsentinel.dashboard.views import _v

    out = _v("a.example.test " + "x" * 100, limit=20)
    assert out.startswith("a.example[.]test")
    assert out.endswith("… 95 more characters not shown")
