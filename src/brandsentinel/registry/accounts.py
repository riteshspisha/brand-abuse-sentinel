"""Social account URLs: one canonical `(platform, handle, url)` form per account.

A link on a page is untrusted text. It becomes an account only when its host is a known
platform and its path has that platform's account shape; share buttons, posts and search
links do not. The stored URL is rebuilt from a fixed template, never copied.
"""

import re
from typing import Literal, NamedTuple, get_args
from urllib.parse import urlsplit

Platform = Literal[
    "facebook", "instagram", "linkedin", "pinterest", "telegram", "threads", "whatsapp", "x",
    "youtube",
]  # fmt: skip
PLATFORMS: tuple[str, ...] = get_args(Platform)

_HANDLE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_-])?$|^[_A-Za-z0-9]{1,100}$")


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
    "threads": set(),
    "x": {"hashtag", "home", "i", "intent", "login", "search", "share", "tos", "privacy"},
}  # fmt: skip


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
    for prefix in _SUBDOMAINS:
        if host.removeprefix(prefix) in _HOSTS:
            host = host.removeprefix(prefix)
            break
    platform = _HOSTS.get(host)
    path = [p for p in parts.path.split("/") if p]
    if platform is None or not path:
        return None

    if platform == "youtube":
        if path[0].startswith("@"):
            return _ref(platform, path[0][1:], "https://www.youtube.com/@{}")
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
    if platform == "threads":
        if not path[0].startswith("@"):
            return None
        path[0] = path[0][1:]
    if platform == "telegram" and path[0] == "s" and len(path) > 1:
        path = path[1:]  # the web preview of a public channel
    if path[0].lower() in _RESERVED[platform]:
        return None
    if len(path) > 1:  # a post, photo or tab; the link does not present the account itself
        return None
    template = {
        "facebook": "https://www.facebook.com/{}",
        "instagram": "https://www.instagram.com/{}",
        "pinterest": "https://www.pinterest.com/{}",
        "telegram": "https://t.me/{}",
        "threads": "https://www.threads.com/@{}",
        "x": "https://x.com/{}",
    }[platform]
    return _ref(platform, path[0], template)


def _ref(
    platform: str, handle: str, template: str, keep_case: bool = False, kind: str = ""
) -> AccountRef | None:
    if not _HANDLE.match(handle):
        return None
    handle = handle if keep_case else handle.lower()
    return AccountRef(platform, f"{kind}/{handle}" if kind else handle, template.format(handle))
