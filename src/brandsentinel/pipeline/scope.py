"""One enrichment run limited to names a person approved (PV5-ISHA I3, step B).

`run` works through everything in the queue. `run --scope FILE --scope-sha256 HEX` runs only
the approved cases, once, and stops. The scope is enforced where it matters, twice over:

- **Jobs.** Only jobs of the approved cases are claimed, and each handler checks the stored
  name again before it starts. Other jobs stay pending and untouched.
- **Requests.** Every hop, redirects included, is checked against the exact names *before*
  its host is resolved. A redirect to any other host, `www.` included, is recorded and not
  followed. RDAP requests must be for an approved name, or the IANA bootstrap file.
- **DNS.** Only approved names, and the RDAP servers of requests already admitted.
- **Budgets.** Requests, TLS handshakes and DNS queries are counted before they are made and
  refused at the limit. Running out is recorded as a refusal, never as a clean result.

A `registration_only` name gets DNS and RDAP, and no fetch job is ever created for it.

The certificate facts come from the page request's own handshake, so there is no separate
TLS connection. Private addresses, ports, DNS pinning and timeouts are netguard's and the
fetcher's, unchanged: this module only narrows them.
"""

import asyncio
import hashlib
import json
import logging
import sqlite3
import ssl
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal

import dns.exception
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from brandsentinel.config import Config
from brandsentinel.enrich import official_sans
from brandsentinel.enrich.rdap import RdapClient
from brandsentinel.enrich.tls import COLLECTOR_VERSION as TLS_VERSION
from brandsentinel.enrich.tls import parse_certificate
from brandsentinel.matching.normalize import InvalidName, canonical_host, registrable_domain
from brandsentinel.net.fetcher import Fetcher, FetchResult, unverified_context, verified_context
from brandsentinel.net.netguard import (
    DnsResolver,
    NetGuard,
    PolicyViolation,
    Target,
    Validated,
    make_dns_resolver,
)
from brandsentinel.pipeline.orchestrator import Orchestrator, Stage
from brandsentinel.pipeline.stages import ENRICH, FETCH, AnalysisStages
from brandsentinel.registry.model import Registry
from brandsentinel.store import Store
from brandsentinel.store.jobs import Job

log = logging.getLogger(__name__)

MAX_SCOPE_BYTES = 64 * 1024
WORKERS = 2
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ScopeError(Exception):
    pass


class _BudgetSpent(dns.exception.DNSException):
    """A DNS query the scope refuses. A DNSException, so callers record a failed lookup."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Limits(_Model):
    """The upper bounds are what was ever approved; a scope can only lower them."""

    site_requests: Annotated[int, Field(ge=1, le=96)]
    site_requests_each: Annotated[int, Field(ge=1, le=8)]
    tls_handshakes: Annotated[int, Field(ge=1, le=24)]
    tls_handshakes_each: Annotated[int, Field(ge=1, le=2)]
    rdap_requests: Annotated[int, Field(ge=1, le=64)]
    dns_queries: Annotated[int, Field(ge=1, le=480)]


class Scope(_Model):
    format: Literal["enrich-scope/1"]
    sites: list[str] = Field(min_length=1)
    registration_only: list[str] = []
    limits: Limits
    config_sha256: Digest
    registry_sha256: Digest
    policy_sha256: Digest

    @model_validator(mode="after")
    def _names(self):
        names = [*self.sites, *self.registration_only]
        if len(names) > 15:
            raise ValueError(f"{len(names)} names, more than 15")
        if len(set(names)) != len(names):
            raise ValueError("a name appears twice")
        for name in names:
            try:
                host, wildcard = canonical_host(name)
            except InvalidName as e:
                raise ValueError(f"{name!r}: {e}") from e
            if host != name or wildcard or registrable_domain(name) != name:
                raise ValueError(f"{name!r} is not a canonical registrable domain")
        return self

    @property
    def names(self) -> frozenset[str]:
        return frozenset((*self.sites, *self.registration_only))


def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as e:
        raise ScopeError(f"cannot read {path.name}: {type(e).__name__}") from e


def load_scope(path: Path, sha256: str, config: Config, config_path: Path) -> Scope:
    """The scope, only if it and the files it names are the approved bytes, and the
    configuration adds no work beyond it."""
    try:
        with path.open("rb") as f:
            data = f.read(MAX_SCOPE_BYTES + 1)
    except OSError as e:
        raise ScopeError(f"cannot read the scope: {type(e).__name__}") from e
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ScopeError("the scope is not the approved one (sha256 differs)")
    try:
        scope = Scope.model_validate_json(data)
    except ValidationError as e:
        raise ScopeError(f"invalid scope: {e.errors()[0]['msg']}") from e
    for what, file, want in (
        ("configuration", config_path, scope.config_sha256),
        ("registry", config.registry_path, scope.registry_sha256),
        ("policy", config.analysis.policy, scope.policy_sha256),
    ):
        if _sha256(file) != want:
            raise ScopeError(f"the {what} file is not the approved one (sha256 differs)")
    check_config(config)
    return scope


def check_config(config: Config) -> None:
    extra = {
        "net.lab": config.net.lab.enabled,
        "sandbox": config.sandbox.enabled,
        "media": config.media.enabled,
        "browser": config.browser.enabled,
        "rechecks": bool(config.scheduling.recheck_after_days),
        "retries": config.jobs.max_attempts != 1,
        "a second address per host": config.fetch.max_addresses_tried != 1,
        "enrich or fetch off": not (config.enrich.enabled and config.fetch.enabled),
    }
    if on := [k for k, v in extra.items() if v]:
        raise ScopeError(f"the configuration does not fit a scoped run: {', '.join(on)}")


@dataclass
class Gate:
    """Admits or refuses each request, handshake and query, and counts what it admitted."""

    scope: Scope
    used: Counter = field(default_factory=Counter)
    refused: Counter = field(default_factory=Counter)
    rdap_hosts: set[str] = field(default_factory=set)
    certificates: dict[str, bytes] = field(default_factory=dict)  # host -> leaf (DER)
    bootstrap_url: str = ""

    def _take(self, kind: str, limit: int, name: str = "", each: int | None = None) -> bool:
        if self.used[kind] >= limit or (each is not None and self.used[kind, name] >= each):
            self.refused[f"{kind} budget"] += 1
            return False
        self.used[kind] += 1
        self.used[kind, name] += 1
        return True

    def site(self, t: Target) -> None:
        limits = self.scope.limits
        if t.ip_literal or t.host not in self.scope.sites:
            self.refused["site out of scope"] += 1
            raise PolicyViolation("out_of_scope", {"host": t.host})
        if t.scheme == "https" and (
            self.used["tls"] >= limits.tls_handshakes
            or self.used["tls", t.host] >= limits.tls_handshakes_each
        ):
            self.refused["tls budget"] += 1
            raise PolicyViolation("scope_budget_spent", {"budget": "tls_handshakes"})
        if not self._take("site", limits.site_requests, t.host, limits.site_requests_each):
            raise PolicyViolation("scope_budget_spent", {"budget": "site_requests"})

    def rdap(self, t: Target) -> None:
        # A redirect must still ask about the same approved name.
        asks = t.target.rsplit("/", 2)
        about = len(asks) == 3 and asks[1] == "domain" and asks[2] in self.scope.names
        if (
            t.scheme != "https"
            or t.ip_literal
            or registrable_domain(t.host) in self.scope.names
            or not (about or t.url == self.bootstrap_url)
        ):
            self.refused["rdap out of scope"] += 1
            raise PolicyViolation("out_of_scope", {"host": t.host})
        if not self._take("rdap", self.scope.limits.rdap_requests):
            raise PolicyViolation("scope_budget_spent", {"budget": "rdap_requests"})
        self.rdap_hosts.add(t.host)

    def query(self, name: str) -> None:
        if name not in self.scope.names and name not in self.rdap_hosts:
            self.refused["dns out of scope"] += 1
            raise _BudgetSpent("name out of scope")
        if not self._take("dns", self.scope.limits.dns_queries):
            raise _BudgetSpent("DNS query budget spent")

    def handshake(self, host: str) -> None:
        limits = self.scope.limits
        if not self._take("tls", limits.tls_handshakes, host, limits.tls_handshakes_each):
            raise ssl.SSLError("scope: TLS handshake budget spent")

    def totals(self) -> dict[str, int]:
        return {k: self.used[k] for k in ("site", "tls", "rdap", "dns")}


class ScopedResolver:
    """The part of dnspython's resolver the pipeline uses, behind the gate."""

    def __init__(self, inner, gate: Gate) -> None:
        self._inner = inner
        self._gate = gate

    async def resolve(self, host: str, rdtype: str, *, search: bool = False):
        self._gate.query(host)
        return await self._inner.resolve(host, rdtype, search=False)


class ScopedGuard(NetGuard):
    """netguard, with a check that runs before the host is resolved."""

    def __init__(self, *args, admit: Callable[[Target], None], **kw) -> None:
        super().__init__(*args, **kw)
        self._admit = admit

    async def validate(self, url: str, *, lab_only: bool = False) -> Validated:
        self._admit(self.parse(url))
        return await super().validate(url, lab_only=lab_only)


def _metered(ctx: ssl.SSLContext, gate: Gate) -> ssl.SSLContext:
    """Count each handshake made with `ctx` before it starts, and keep the leaf."""

    class Metered(ssl.SSLObject):
        _counted = False

        def do_handshake(self) -> None:
            if not self._counted:  # called again whenever more bytes arrive
                gate.handshake(self.server_hostname or "")
                self._counted = True
            super().do_handshake()
            if der := self.getpeercert(binary_form=True):
                gate.certificates[self.server_hostname or ""] = der

    ctx.sslobject_class = Metered
    return ctx


class ScopedFetcher(Fetcher):
    """The page fetcher. A hop the scope refused is our limit, not the site's doing, so it
    is not reported as a redirect toward a blocked (internal) address."""

    def __init__(self, settings, guard, gate: Gate, *, verify_context=None) -> None:
        super().__init__(
            settings, guard, verify_context=_metered(verify_context or verified_context(), gate)
        )
        self._unverified_ctx = _metered(unverified_context(), gate)

    async def fetch(self, url: str, **kw) -> FetchResult:
        r = await super().fetch(url, **kw)
        if r.outcome == "blocked_redirect" and (r.error or {}).get("kind") in (
            "out_of_scope",
            "scope_budget_spent",
        ):
            r.outcome = "redirect_limit"
        return r


class ScopedStages(AnalysisStages):
    """Enrichment and fetch for approved names only."""

    def __init__(self, store: Store, registry: Registry, scope: Scope, gate: Gate, **kw) -> None:
        super().__init__(store, registry, **kw)
        self.scope = scope
        self.gate = gate
        # No separate TLS collector: the certificate comes from the page request.
        self.sources = ["dns", "rdap", "similarity"]

    def _check(self, job: Job, names) -> None:
        case = self._case(int(job.payload["case_id"]))
        if case is None or case.host not in names or job.payload.get("name") != case.host:
            raise ScopeError("job is out of scope")
        if int(job.payload.get("round", 0)) != 0:
            raise ScopeError("only the first round is in scope")

    async def enrich(self, job: Job) -> None:
        self._check(job, self.scope.names)
        await super().enrich(job)
        if job.payload["name"] in self.scope.registration_only:
            self.score(int(job.payload["case_id"]))  # no fetch will do it

    async def fetch(self, job: Job) -> None:
        self._check(job, self.scope.sites)
        await super().fetch(job)

    def _schedule(self, case, stage, rnd, *, not_before=None):
        if stage == FETCH and case.host in self.scope.sites:
            return super()._schedule(case, stage, rnd, not_before=not_before)
        return None

    def _record_fetch(self, case, job, results, final, extracted, rnd) -> None:
        super()._record_fetch(case, job, results, final, extracted, rnd)
        der = self.gate.certificates.get(case.host)
        if der is None:
            return
        try:
            cert = parse_certificate(der)
        except ValueError:
            return
        hops = [h for r in results for h in r.hops if h.host == case.host and h.tls]
        last = hops[-1] if hops else None
        self._fact(
            case.case_id,
            "tls",
            "tls_certificate",
            {
                "host": case.host,
                "address": last.address if last else None,
                "port": 443,
                "tls_version": last.tls.version if last else None,
                "cipher": last.tls.cipher if last else None,
                "certificate": cert,
                "verification_passes": last.tls.mode == "verified" if last else None,
                "verification_error": last.tls.verification_error if last else None,
                "collected_from": "page_request",
            },
            TLS_VERSION,
            rnd,
        )
        if official := official_sans(cert["san_dns"], self.registry):
            self._fact(
                case.case_id,
                "tls",
                "tls_official_san",
                {"certificate_sha256": cert["sha256"], "matches": official},
                TLS_VERSION,
                rnd,
            )


def build(store: Store, registry: Registry, scope: Scope, *, resolver=None, **test) -> ScopedStages:
    """The stages with every network path behind one gate. `resolver` and `test`
    (`guard`, `verify_context`, `bootstrap`) are for tests against the local harness."""
    config = store.config
    gate = Gate(scope, bootstrap_url=config.enrich.rdap_bootstrap_url)
    resolver = ScopedResolver(resolver or make_dns_resolver(config.net.dns), gate)

    def guard(admit) -> ScopedGuard:
        return ScopedGuard(config.net, DnsResolver(resolver), admit=admit, **test.get("guard", {}))

    site, verify = guard(gate.site), test.get("verify_context")
    rdap = RdapClient(
        Fetcher(config.fetch, guard(gate.rdap), verify_context=verify),
        config.enrich,
        config.cache_dir,
        bootstrap=test.get("bootstrap"),
    )
    fetcher = ScopedFetcher(
        config.fetch, site, gate, verify_context=test["site_context"] if test else None
    )
    return ScopedStages(
        store, registry, scope, gate, guard=site, fetcher=fetcher, resolver=resolver, rdap=rdap
    )


def select_cases(conn: sqlite3.Connection, scope: Scope) -> dict[str, int]:
    """The one open case of each approved name, with exactly its unattempted first job."""
    cases = {}
    for name in sorted(scope.names):
        rows = conn.execute(
            "SELECT c.id, c.subject_url FROM cases c JOIN candidates k ON k.id = c.candidate_id"
            " WHERE k.name = ? AND c.status = 'open'",
            (name,),
        ).fetchall()
        if len(rows) != 1:
            raise ScopeError(f"{name} has {len(rows)} open cases, not 1")
        jobs = conn.execute(
            "SELECT stage, status, attempts, max_attempts FROM jobs"
            " WHERE json_extract(payload_json, '$.case_id') = ?",
            (rows[0][0],),
        ).fetchall()
        if [tuple(j) for j in jobs] != [(ENRICH, "pending", 0, 1)]:
            raise ScopeError(f"{name} is not waiting for its first and only attempt")
        cases[name] = rows[0][0]
    return cases


async def run_scope(store: Store, stages: ScopedStages) -> dict[str, int]:
    """Enrich, then fetch, the approved cases. Each job is attempted once."""
    cases = select_cases(store.conn, stages.scope)
    only = frozenset(cases.values())
    orch = Orchestrator(store)
    for name, handler in ((ENRICH, stages.enrich), (FETCH, stages.fetch)):
        lease = store.config.jobs.lease_for(name)
        stage = Stage(name, handler, concurrency=WORKERS, lease_seconds=lease)

        async def worker(stage=stage) -> None:
            while job := store.jobs.claim(
                stage.name, f"{orch.owner}/scope", stage.lease_seconds, case_ids=only
            ):
                await orch.run_job(stage, job)

        async with asyncio.TaskGroup() as group:
            for _ in range(WORKERS):
                group.create_task(worker())
    log.info("scoped run done", extra={"fields": {"cases": len(cases), **stages.gate.totals()}})
    return cases


def summary(stages: ScopedStages) -> str:
    return json.dumps(
        {"admitted": stages.gate.totals(), "refused": dict(stages.gate.refused)}, sort_keys=True
    )
