"""A small `robots.txt` matcher (RFC 9309).

The standard library's parser ignores `*` and `$` in paths and takes the first matching
rule instead of the longest, so it can allow a path the site refuses. Matching here is
linear in the path length for each rule.
"""

from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

MAX_RULES = 5000
_SAFE = "/%:@!$&'()*+,;=~-._?"


@dataclass
class Robots:
    rules: list[tuple[bool, str]] = field(default_factory=list)  # (allow, pattern)
    crawl_delay: float | None = None

    def allows(self, url: str) -> bool:
        """The longest matching rule decides; `allow` wins a tie; no match allows."""
        parts = urlsplit(url)
        path = quote(parts.path or "/", safe=_SAFE)
        if parts.query:
            path += "?" + quote(parts.query, safe=_SAFE)
        best = (-1, True)
        for allow, pattern in self.rules:
            if _matches(pattern, path):
                best = max(best, (len(pattern), allow))
        return best[1]


def _matches(pattern: str, path: str) -> bool:
    anchored = pattern.endswith("$")
    first, *rest = (pattern[:-1] if anchored else pattern).split("*")
    if not path.startswith(first):
        return False
    pos = len(first)
    if not rest:
        return not anchored or pos == len(path)
    last = rest.pop() if anchored else None
    for piece in rest:  # greedy leftmost: no backtracking is needed for `*`
        found = path.find(piece, pos)
        if found < 0:
            return False
        pos = found + len(piece)
    return last is None or (len(path) - pos >= len(last) and path.endswith(last))


def parse_robots(text: str, product: str) -> Robots:
    """Rules for `product` (a user-agent product token), else for `*`."""
    product = product.lower()
    groups: dict[str, Robots] = {}
    agents: list[str] = []
    in_rules = False
    total = 0
    for raw in text.lstrip("\ufeff").splitlines():
        key, sep, value = raw.split("#", 1)[0].partition(":")
        key, value = key.strip().lower(), value.strip()
        if not sep:
            continue
        if key == "user-agent":
            if in_rules:
                agents, in_rules = [], False
            agents.append(value.split("/", 1)[0].strip().lower())
            groups.setdefault(agents[-1], Robots())
        elif key in ("allow", "disallow") and agents:
            in_rules = True
            total += 1
            if total > MAX_RULES:
                # Rules that were not read could refuse anything: refuse everything.
                return Robots([(False, "/")])
            if value:
                for a in agents:
                    groups[a].rules.append((key == "allow", quote(value, safe=_SAFE)))
        elif key == "crawl-delay" and agents:
            in_rules = True
            try:
                delay = float(value)
            except ValueError:
                continue
            if delay >= 0:  # also refuses nan
                for a in agents:
                    groups[a].crawl_delay = delay
    return groups.get(product) or groups.get("*") or Robots()
