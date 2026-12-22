"""A bounded lookalike sweep, approved by name before anything is queried (PV5-ISHA I3).

`dnstwist_runner` permutes a domain and resolves whatever comes out. That suits a running
service, but nobody can approve "whatever comes out", and dnstwist reports a name whose
lookup timed out as if it did not exist. This module splits the work in two:

1. `python -m brandsentinel.discovery.sweep_plan` writes a plan: every name that may be
   queried, how it was derived, and the limits. It is offline and deterministic.
2. `brandsentinel sweep --plan FILE --plan-sha256 HEX` queries exactly those names.

The names come from dnstwist's own typo rules plus brand words, TLD swaps and a small set
of homographs. A name is kept only if the matcher ties it to a brand by itself, and never
if it is on a registry domain.

Execution is sequential and paced: one query at a time, `interval_seconds` apart. Each name
gets an NS query; only a delegated name also gets A and AAAA. Control lookups come first. The
official domains must resolve, and an invented name under every suffix must not, otherwise
the resolver or the suffix answers for everything and nothing is recorded. A name is:

- `registered`: delegated in DNS. It exists. That says nothing about abuse.
- `absent`: NXDOMAIN. Not in DNS, though it may still be registered without a delegation.
- `unresolved`: any other answer. Unknown, listed as such, never counted as absent.

Over `max_registered`, no case is opened: the follow-up requests would exceed what was
approved, so a person decides.
"""

import argparse
import asyncio
import hashlib
import json
import sys
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from brandsentinel.matching.matcher import Matcher
from brandsentinel.matching.normalize import InvalidName, canonical_host, registrable_domain
from brandsentinel.registry.loader import RegistryError, load_registry
from brandsentinel.registry.model import Registry

FORMAT = "sweep-plan/1"
MAX_NAMES = 1500
MAX_PLAN_BYTES = 1024 * 1024
MAX_CONSECUTIVE_FAILURES = 10
DEFAULT_DICTIONARY = Path("registry/dictionaries/brand-words.dict")
# Suffixes for the bare brand name: the common ones, India, and those that suit the brand.
SWAP_SUFFIXES = (
    "com", "net", "org", "in", "co.in", "org.in", "info", "online", "site", "shop", "store",
    "xyz", "top", "live", "life", "app", "co", "us", "uk", "co.uk", "foundation", "yoga",
)  # fmt: skip
WORD_SUFFIXES = ("com", "org", "in")
TYPO_FUZZERS = ("omission", "transposition", "repetition", "vowel-swap", "hyphenation")
ACCENTS = ("\u0301", "\u0323")  # acute and dot below: one letter changed, easy to miss

Lookup = Callable[[str, str], Awaitable[dict]]


class PlanError(Exception):
    pass


class _Plan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PlannedName(_Plan):
    name: str = Field(min_length=1, max_length=253)
    technique: str = Field(pattern=r"^[a-z-]{1,40}$")


class Seed(_Plan):
    target: str = Field(min_length=1, max_length=253)  # the registry domain imitated
    names: list[PlannedName] = Field(min_length=1)


class SweepPlan(_Plan):
    format: Literal["sweep-plan/1"]
    generator: str = Field(max_length=100)
    registry_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    interval_seconds: Annotated[float, Field(ge=0.1, le=60)]
    max_registered: Annotated[int, Field(ge=1, le=500)]
    controls: list[str] = Field(min_length=1)  # invented names that must not exist
    seeds: list[Seed] = Field(min_length=1)

    @model_validator(mode="after")
    def _names(self):
        names = [n.name for s in self.seeds for n in s.names]
        everything = [*names, *self.controls, *(s.target for s in self.seeds)]
        if len(names) > MAX_NAMES:
            raise ValueError(f"{len(names)} names, more than {MAX_NAMES}")
        if len(set(everything)) != len(everything):
            raise ValueError("a name appears twice")
        for name in everything:
            try:
                host, wildcard = canonical_host(name)
            except InvalidName as e:
                raise ValueError(f"{name!r}: {e}") from e
            if host != name or wildcard or registrable_domain(name) != name:
                raise ValueError(f"{name!r} is not a canonical registrable domain")
        missing = {_suffix(n) for n in names} - {_suffix(c) for c in self.controls}
        if missing:
            raise ValueError(f"no control name for {', '.join(sorted(missing))}")
        return self

    @property
    def count(self) -> int:
        return sum(len(s.names) for s in self.seeds)

    @property
    def max_queries(self) -> int:
        """Most logical DNS queries: an NS query for every name, and two more for each
        delegated one. The resolver may retransmit a query that gets no answer."""
        return len(self.controls) + len(self.seeds) + 3 * self.count


def _suffix(name: str) -> str:
    return name.partition(".")[2]


# --- generation (offline) -----------------------------------------------------------------


def _variants(label: str, suffix: str, words: list[str]) -> list[tuple[str, str]]:
    """(technique, name) pairs, the most telling technique first: the first one wins."""
    import dnstwist  # sets a process-wide socket timeout, so only the generator loads it

    out = [("tld-swap", f"{label}.{s}") for s in SWAP_SUFFIXES]
    out += [
        ("brand-word", f"{label}{sep}{w}.{s}")
        for w in words
        for sep in ("", "-")
        for s in WORD_SUFFIXES
    ]
    near = tuple(dict.fromkeys(("com", suffix)))
    fuzzer = dnstwist.Fuzzer(f"{label}.com")
    for name in TYPO_FUZZERS:
        for variant in sorted(set(getattr(fuzzer, "_" + name.replace("-", "_"))())):
            out += [(name, f"{variant}.{s}") for s in near]
    for i, c in enumerate(label):
        for glyph in sorted(fuzzer.glyphs_ascii.get(c, [])):
            out += [("homoglyph", f"{label[:i]}{glyph}{label[i + 1 :]}.{s}") for s in near]
        for mark in ACCENTS:
            accented = unicodedata.normalize("NFC", c + mark)
            if len(accented) == 1:
                out.append(("idn-homograph", f"{label[:i]}{accented}{label[i + 1 :]}.com"))
    out += [("idn-homograph", f"{v}.com") for v in fuzzer._cyrillic()]
    return out


def _words(path: Path) -> list[str]:
    return sorted(
        {w for w in path.read_text(encoding="utf-8").split() if w.isascii() and w.isalnum()}
    )


def generate(
    registry_path: Path,
    targets: list[str],
    *,
    words: list[str],
    interval_seconds: float = 0.25,
    max_registered: int = 60,
) -> SweepPlan:
    registry, _ = load_registry(registry_path)
    allowed = {d.name for d in registry.dnstwist_targets()}
    matcher = Matcher(registry)
    seen: set[str] = set(targets)
    seeds = []
    for target in targets:
        if target not in allowed:
            raise PlanError(f"{target} is not a sweep target in the registry")
        label, _, suffix = target.partition(".")
        names = []
        for technique, raw in _variants(label, suffix, words):
            try:
                name, _ = canonical_host(raw)
            except InvalidName:  # for example a label starting with a hyphen
                continue
            if name in seen or not _is_lookalike(matcher, registry, name):
                continue
            seen.add(name)
            names.append(PlannedName(name=name, technique=technique))
        seeds.append(Seed(target=target, names=names))
    digest = hashlib.sha256("\n".join(sorted(seen)).encode()).hexdigest()[:20]
    suffixes = sorted({_suffix(n.name) for s in seeds for n in s.names})
    from importlib.metadata import version

    return SweepPlan(
        format=FORMAT,
        generator=f"sweep_plan/1 dnstwist/{version('dnstwist')}",
        registry_sha256=hashlib.sha256(registry_path.read_bytes()).hexdigest(),
        interval_seconds=interval_seconds,
        max_registered=max_registered,
        controls=[f"c{digest}.{s}" for s in suffixes],
        seeds=seeds,
    )


def _is_lookalike(matcher: Matcher, registry: Registry, name: str) -> bool:
    """The name alone must tie to a brand, and must not be on a registry domain."""
    if any(name == d.name or name.endswith("." + d.name) for d in registry.domains):
        return False
    return matcher.match(name).candidate


# --- execution ----------------------------------------------------------------------------


def load_plan(path: Path, sha256: str) -> SweepPlan:
    """The plan, only if its bytes are the approved ones."""
    try:
        with path.open("rb") as f:
            data = f.read(MAX_PLAN_BYTES + 1)
    except OSError as e:
        raise PlanError(f"cannot read the plan: {type(e).__name__}") from e
    if len(data) > MAX_PLAN_BYTES:
        raise PlanError("the plan is too large")
    if hashlib.sha256(data).hexdigest() != sha256:
        raise PlanError("the plan is not the approved one (sha256 differs)")
    try:
        return SweepPlan.model_validate_json(data)
    except ValidationError as e:
        raise PlanError(f"invalid plan: {e.errors()[0]['msg']}") from e


def check_registry(plan: SweepPlan, registry_path: Path, registry: Registry) -> None:
    """The plan was made from this registry, and still holds under the current rules."""
    if hashlib.sha256(registry_path.read_bytes()).hexdigest() != plan.registry_sha256:
        raise PlanError("the plan was made from a different registry")
    allowed = {d.name for d in registry.dnstwist_targets()}
    matcher = Matcher(registry)
    for seed in plan.seeds:
        if seed.target not in allowed:
            raise PlanError(f"{seed.target} is not a sweep target in the registry")
        for n in seed.names:
            if not _is_lookalike(matcher, registry, n.name):
                raise PlanError(f"{n.name} is not a lookalike under this registry")


@dataclass
class SeedResult:
    target: str
    records: list[dict] = field(default_factory=list)  # registered names, dnstwist's shape
    absent: int = 0
    unresolved: dict[str, str] = field(default_factory=dict)  # name -> why
    not_checked: int = 0


@dataclass
class Resolution:
    seeds: list[SeedResult]
    queries: int = 0
    stopped: str | None = None  # why it ended early

    @property
    def registered(self) -> int:
        return sum(len(s.records) for s in self.seeds)


async def resolve_plan(
    plan: SweepPlan, lookup: Lookup, *, sleep: Callable[[float], Awaitable] = asyncio.sleep
) -> Resolution:
    """Query the plan's names, one query at a time. Raises PlanError if a control fails."""
    out = Resolution([SeedResult(s.target) for s in plan.seeds])

    async def ask(name: str, rdtype: str) -> dict:
        if out.queries:
            await sleep(plan.interval_seconds)
        out.queries += 1
        return await lookup(name, rdtype)

    for seed in plan.seeds:
        r = await ask(seed.target, "NS")
        if not _delegated(r):
            raise PlanError(
                f"control failed: {seed.target} did not resolve ({r['status']}), so a missing"
                " answer would prove nothing"
            )
    for name in plan.controls:
        r = await ask(name, "NS")
        if r["status"] != "nxdomain":
            raise PlanError(
                f"control failed: the invented name {name} got {r['status']}, not nxdomain"
            )
    failures = 0
    for seed, result in zip(plan.seeds, out.seeds, strict=True):
        for n in seed.names:
            if out.stopped:
                result.not_checked += 1
                continue
            ns = await ask(n.name, "NS")
            if ns["status"] == "nxdomain":
                result.absent += 1
                failures = 0
            elif _delegated(ns):
                failures = 0
                record = {"domain": n.name, "fuzzer": n.technique, "dns_ns": ns["values"]}
                for key, rdtype in (("dns_a", "A"), ("dns_aaaa", "AAAA")):
                    r = await ask(n.name, rdtype)
                    if r["status"] in ("ok", "no_answer"):  # else unknown: left out, not empty
                        record[key] = r["values"]
                result.records.append(record)
            else:
                result.unresolved[n.name] = ns["status"]
                # An answer without a delegation still shows that the resolver works.
                failures = failures + 1 if ns["status"] not in ("ok", "no_answer") else 0
                if failures >= MAX_CONSECUTIVE_FAILURES:
                    out.stopped = f"{failures} lookups in a row failed"
    return out


def _delegated(r: dict) -> bool:
    return r["status"] == "ok" and bool(r["values"])


# --- command line (generation only) -------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m brandsentinel.discovery.sweep_plan",
        description="Write the exact list of names one sweep may query. Offline.",
    )
    p.add_argument("--registry", type=Path, required=True)
    p.add_argument("--seed", action="append", required=True, help="a registry sweep target")
    p.add_argument("--words", type=Path, default=DEFAULT_DICTIONARY)
    p.add_argument("--max-registered", type=int, default=60)
    p.add_argument("--out", type=Path, required=True, help="a new file")
    a = p.parse_args(argv)
    try:
        plan = generate(a.registry, a.seed, words=_words(a.words), max_registered=a.max_registered)
        data = (json.dumps(plan.model_dump(), indent=1, ensure_ascii=True) + "\n").encode()
        with a.out.open("xb") as f:
            f.write(data)
    except (PlanError, RegistryError, OSError, ValidationError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for s in plan.seeds:
        counts: dict[str, int] = {}
        for n in s.names:
            counts[n.technique] = counts.get(n.technique, 0) + 1
        print(f"{s.target}: {len(s.names)} names", counts)
    print(f"{plan.count} names, at most {plan.max_queries} DNS queries")
    print(f"sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
