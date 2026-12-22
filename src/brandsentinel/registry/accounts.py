"""Social account URLs: one canonical `(platform, handle, url)` form per account.

A link on a page is untrusted text. It becomes an account only when its host is a known
platform and its path has that platform's account shape; share buttons, posts and search
links do not. The stored URL is rebuilt from a fixed template, never copied.
"""

import re
import unicodedata
from typing import Literal, NamedTuple, get_args
from urllib.parse import parse_qs, quote, unquote, urlsplit

Platform = Literal[
    "facebook", "instagram", "linkedin", "pinterest", "telegram", "threads", "tiktok", "whatsapp",
    "x", "youtube",
]  # fmt: skip
PLATFORMS: tuple[str, ...] = get_args(Platform)

_HANDLE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_-])?$|^[_A-Za-z0-9]{1,100}$")
_NUMERIC_ID = re.compile(r"^[0-9]{5,20}$")
# Views of an Instagram account; any other second segment is not the account.
_INSTAGRAM_TABS = {"reels", "tagged"}


class AccountRef(NamedTuple):
    platform: str
    handle: str  # lowercase, except identifiers the platform treats as case-sensitive
    url: str


_HOSTS = {
    "facebook.com": "facebook",
    "instagram.com": "instagram",
    "linkedin.com": "linkedin",
    "pinterest.com": "pinterest",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "threads.com": "threads",
    "threads.net": "threads",
    "tiktok.com": "tiktok",
    "twitter.com": "x",
    "whatsapp.com": "whatsapp",
    "x.com": "x",
    "youtube.com": "youtube",
}
_SUBDOMAINS = ("www.", "m.", "mobile.", "in.", "web.")
# First path segments that are features of the platform, not accounts.
_RESERVED = {
    "facebook": {
        "dialog", "events", "groups", "hashtag", "help", "login", "login.php", "pages", "people",
        "permalink.php", "photo", "photo.php", "plugins", "policies", "privacy", "profile.php",
        "share", "share.php", "sharer", "sharer.php", "story.php", "tr", "video", "watch",
    },
    "instagram": {"about", "accounts", "explore", "p", "reel", "reels", "stories", "tv"},
    "pinterest": {"pin", "search"},
    "telegram": {"addstickers", "iv", "joinchat", "share"},
    "x": {"hashtag", "home", "i", "intent", "login", "search", "share", "tos", "privacy"},
}  # fmt: skip


def is_platform_host(host: str | None) -> bool:
    return _platform_host((host or "").lower()) in _HOSTS


def _platform_host(host: str) -> str:
    for prefix in _SUBDOMAINS:
        if host.removeprefix(prefix) in _HOSTS:
            return host.removeprefix(prefix)
    return host


def parse_account(url: str | None) -> AccountRef | None:
    """The account an http(s) URL names, or None."""
    try:
        parts = urlsplit((url or "").strip())
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or port not in (None, 80, 443):
        return None
    if parts.username is not None or parts.password is not None:
        return None
    platform = _HOSTS.get(_platform_host(host))
    path = [p for p in parts.path.split("/") if p]
    if platform is None or not path:
        return None

    if platform == "youtube":
        if path[0].startswith("@"):
            return _youtube_handle(path[0][1:])
        if path[0] in ("channel", "c", "user") and len(path) > 1:
            keep = path[0] == "channel"  # channel ids are case-sensitive
            return _ref(platform, path[1], f"https://www.youtube.com/{path[0]}/{{}}", keep, path[0])
        return None
    if platform == "linkedin":
        if path[0] in ("company", "school", "showcase", "in") and len(path) > 1:
            return _ref(
                platform, path[1], f"https://www.linkedin.com/{path[0]}/{{}}", False, path[0]
            )
        return None
    if platform == "whatsapp":
        if path[0] == "channel" and len(path) > 1:
            return _ref(platform, path[1], "https://www.whatsapp.com/channel/{}", True, "channel")
        return None
    if platform == "facebook" and (number := _facebook_id(path, parts.query)):
        url = f"https://www.facebook.com/profile.php?id={number}"
        return AccountRef(platform, f"id/{number}", url)
    if platform in ("threads", "tiktok"):
        if not path[0].startswith("@"):
            return None
        path[0] = path[0][1:]
    if platform == "telegram" and path[0] == "s" and len(path) > 1:
        path = path[1:]  # the web preview of a public channel
    if path[0].lower() in _RESERVED.get(platform, ()):
        return None
    if platform == "instagram" and len(path) == 2 and path[1].lower() in _INSTAGRAM_TABS:
        path = path[:1]
    if len(path) > 1:  # a post, photo or tab; the link does not present the account itself
        return None
    template = {
        "facebook": "https://www.facebook.com/{}",
        "instagram": "https://www.instagram.com/{}",
        "pinterest": "https://www.pinterest.com/{}",
        "telegram": "https://t.me/{}",
        "threads": "https://www.threads.com/@{}",
        "tiktok": "https://www.tiktok.com/@{}",
        "x": "https://x.com/{}",
    }[platform]
    return _ref(platform, path[0], template)


def _facebook_id(path: list[str], query: str) -> str | None:
    """The number of an account without a name: `profile.php?id=N` or `people/<name>/N`."""
    if path == ["profile.php"]:
        ids = parse_qs(query, max_num_fields=50).get("id", []) if query.count("&") < 50 else []
        number = ids[0] if len(ids) == 1 else ""
    elif path[0] == "people" and len(path) == 3:
        number = path[2]
    else:
        return None
    return number if _NUMERIC_ID.match(number) else None


def _youtube_handle(raw: str) -> AccountRef | None:
    """YouTube handles may be in any script. Letters, marks and digits only, so no
    invisible or direction-changing character can get into the registry."""
    try:
        handle = unicodedata.normalize("NFC", unquote(raw, errors="strict").lower())
    except UnicodeDecodeError:
        return None
    if handle.isascii():
        return _ref("youtube", handle, "https://www.youtube.com/@{}")
    if len(handle) > 100 or unicodedata.category(handle[0])[0] not in "LN":
        return None
    if not all(c in "._-" or unicodedata.category(c)[0] in "LMN" for c in handle):
        return None
    return AccountRef("youtube", handle, f"https://www.youtube.com/@{quote(handle, safe='')}")


def _ref(
    platform: str, handle: str, template: str, keep_case: bool = False, kind: str = ""
) -> AccountRef | None:
    if not _HANDLE.match(handle):
        return None
    handle = handle if keep_case else handle.lower()
    return AccountRef(platform, f"{kind}/{handle}" if kind else handle, template.format(handle))
