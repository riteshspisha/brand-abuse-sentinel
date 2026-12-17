"""Untrusted text and names, made safe to show (before HTML escaping, never instead of it).

- `visible_text` turns every invisible, control, bidi, separator or filler character into
  a visible `⟨U+XXXX⟩` marker and caps the length. It returns a plain `str`; the templates
  still autoescape it. Typography is not a homograph control: the markers, the defanged
  ASCII/punycode form and the IDN marker are.
- `defang_host` / `defang_url` produce the recorded D-25 defang form: every dot from the
  registrable domain onward becomes `[.]`, and `http`/`https` become `hxxp`/`hxxps`.
  Names are never link targets.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass

from brandsentinel.matching.normalize import registrable_domain

# Categories replaced by a marker: controls, format (bidi, zero-width, tags), surrogates,
# line and paragraph separators. Non-ASCII spaces (Zs) are replaced too.
_MARKED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp", "Co", "Cn"})
_FILLERS = frozenset({0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x034F, 0x17B4, 0x17B5})


def _marked(cp: int, cat: str) -> bool:
    if cat in _MARKED_CATEGORIES:
        return True
    if cat == "Zs" and cp != 0x20:
        return True
    if cp in _FILLERS:
        return True
    # Variation selectors change how a character looks (Mongolian U+180B-180F included).
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or 0x180B <= cp <= 0x180F


def visible_text(value: object, limit: int = 2000) -> str:
    """Return `value` as text with invisible characters shown as markers, at most `limit`
    source characters long (markers never split)."""
    text = value if isinstance(value, str) else str(value)
    out: list[str] = []
    for i, ch in enumerate(text):
        if i >= limit:
            out.append(f" … {len(text) - limit} more characters not shown")
            break
        cp = ord(ch)
        out.append(f"⟨U+{cp:04X}⟩" if _marked(cp, unicodedata.category(ch)) else ch)
    return "".join(out)


def is_idn(host: str) -> bool:
    return any(label.startswith("xn--") for label in host.lower().split("."))


def defang_host(host: str) -> str:
    """`www.example.test` -> `www.example[.]test`; `a.co.uk` -> `a[.]co[.]uk`. A name with
    no registrable domain (an IP literal, a single label) has every dot defanged."""
    try:
        rd = registrable_domain(host) if host else ""
    except Exception:  # any parsing failure: defang every dot
        rd = ""
    if rd and host.lower().endswith(rd.lower()) and len(rd) <= len(host):
        prefix = host[: len(host) - len(rd)]
        return prefix + host[len(prefix) :].replace(".", "[.]")
    return host.replace(".", "[.]")


_URL = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(//)?([^/?#]*)(.*)$", re.S)
_SCHEMELESS = re.compile(r"^(//)?([^/?#\s]*)(.*)$", re.S)


def _defang_authority(authority: str) -> str:
    userinfo, at, hostport = authority.rpartition("@")
    host, colon, port = hostport, "", ""
    if not hostport.startswith("[") and hostport.count(":") == 1:
        host, colon, port = hostport.partition(":")
    return (userinfo.replace(".", "[.]") + at if at else "") + defang_host(host) + colon + port


# Processing bound (F7): defanging never sees more than this many characters of one value.
# Engine values are capped well below it (facts 4096 characters, bundle fields 200-1000);
# callers cap to their display limit first, and this is the backstop.
MAX_DEFANG_INPUT = 16384


def defang_url(url: str) -> str:
    """`https://a.example.test/x` -> `hxxps://a.example[.]test/x`. Other schemes keep
    their name with the colon bracketed (`javascript[:]…`); a value with no scheme has
    its authority defanged. The rest, including any nested URLs, is handled by flat
    regular-expression passes: no recursion, linear in the (capped) input."""
    url = url[:MAX_DEFANG_INPUT]
    m = _URL.match(url)
    if m and (m.group(2) or "." not in m.group(1)):
        scheme, slashes, authority, rest = m.groups()
        low = scheme.lower()
        if low in ("http", "https"):
            head = ("hxxp" if low == "http" else "hxxps") + ":" + (slashes or "")
        else:
            head = scheme + "[:]" + (slashes or "")
        return head + _defang_authority(authority) + _defang_flat(rest)
    m = _SCHEMELESS.match(url)
    slashes, authority, rest = m.groups()
    return (slashes or "") + _defang_authority(authority) + _defang_flat(rest)


_URL_IN_TEXT = re.compile(r"\bhttps?://[^\s<>\"']+", re.I)
_SCHEME_IN_TEXT = re.compile(r"\b(h)tt(ps?)(://)", re.I)
# A DNS name: labels of letters (any script), digits and hyphens, ending in a label that
# starts with a letter, so version numbers and decimals are left alone. IDNA also treats
# U+3002, U+FF0E and U+FF61 as label separators. Over-defanging is harmless.
_SEP = "[.\u3002\uff0e\uff61]"


def _mark_ranges() -> str:
    """Combining marks (Mn, Mc, Me) as a character-class body: scripts such as Devanagari
    write labels with them, and `\\w` does not include them."""
    out, start, prev = [], None, None
    for cp in range(0x300, 0x10000):
        if unicodedata.category(chr(cp)) in ("Mn", "Mc", "Me"):
            if start is None:
                start = cp
            prev = cp
        elif start is not None:
            out.append(f"\\u{start:04x}-\\u{prev:04x}")
            start = None
    return "".join(out)


_LABEL_CHAR = rf"[\w{_mark_ranges()}-]"
_NAME_IN_TEXT = re.compile(
    rf"(?<![\w.\u3002\uff0e\uff61-])(?:[^\W_]{_LABEL_CHAR}{{0,62}}{_SEP})+"
    rf"(?:xn--[A-Za-z0-9-]+|[^\W\d_]{_LABEL_CHAR}*)(?![\w\[-])"
)
# A dotted IPv4 literal (an indicator like a name, D-25).
_IPV4_IN_TEXT = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.\[])")
_OTHER_SEPS = re.compile("[\u3002\uff0e\uff61]")


def _defang_name(name: str) -> str:
    if _OTHER_SEPS.search(name):  # a lookalike separator: defang every label boundary
        return _OTHER_SEPS.sub(".", name).replace(".", "[.]")
    return defang_host(name)


# An IPv6 literal candidate: one maximal run of hex digits, colons and dots, matched
# possessively (`++`), so a run followed by a word character fails at once instead of
# backtracking (the earlier three-star pattern was cubic on hostile input). The run is then
# validated with `ipaddress`, so clock times (08:53:20) and engine references (fact:12) are
# left alone. Trailing dots (end of a sentence) are not part of the address.
_IPV6_CANDIDATE = re.compile(r"(?<![\w:.\[])[0-9A-Fa-f:.]++(?![\w\[])")


def _ipv6(m: re.Match) -> str:
    run = m.group(0)
    text = run.rstrip(".")
    if text.count(":") < 2:
        return run
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return run
    return text.replace(":", "[:]") + run[len(text) :]


def _defang_flat(text: str) -> str:
    """Names, IPv4 and IPv6 literals and nested http(s) schemes, each in one pass."""
    text = _SCHEME_IN_TEXT.sub(lambda m: m.group(1) + "xx" + m.group(2) + m.group(3), text)
    text = _NAME_IN_TEXT.sub(lambda m: _defang_name(m.group(0)), text)
    text = _IPV4_IN_TEXT.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    return _IPV6_CANDIDATE.sub(_ipv6, text)


def defang_names(text: str) -> str:
    """Defang every http(s) URL, DNS name (any script), IPv4 and IPv6 literal in free
    text, without recursion and within `MAX_DEFANG_INPUT` characters. This stops
    accidental navigation; HTML escaping and the absence of links are separate controls."""
    text = text[:MAX_DEFANG_INPUT]
    text = _URL_IN_TEXT.sub(lambda m: defang_url(m.group(0)), text)
    return _defang_flat(text)


defang_in_text = defang_names  # earlier name


@dataclass(frozen=True)
class NameForms:
    ascii: str  # the stored ASCII/punycode name, defanged and made visible
    unicode: str | None  # the displayed form when it differs, defanged and made visible
    idn: bool


def display_forms(host: str, unicode_host: str | None = None) -> NameForms:
    ascii_form = visible_text(defang_host(host), 300)
    uni = None
    if unicode_host and unicode_host != host:
        uni = visible_text(defang_host(unicode_host), 300)
    return NameForms(ascii=ascii_form, unicode=uni, idn=is_idn(host))
