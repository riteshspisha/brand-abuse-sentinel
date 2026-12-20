"""Analysis stages: passive enrichment, the hardened static fetch, and scoring.

`enrich` runs every registered enrichment source for a case's host, writes the
observations as facts, then schedules the case's static fetch. With enrichment
disabled (lab mode) the stage still runs, with only the offline similarity
source, so cases reach the fetch. `fetch` retrieves the case's page through the
hardened fetcher in evidence mode, stores an accepted body in the blob store,
writes the fetch and extractor results (with the registry's brand lexicon and
the payment provider catalog), and records an analysis fingerprint. On a
recheck round the fingerprint is compared with the previous round's and a
`material_change` fact says which of DNS answers, HTTP status, final URL, title
or body hash changed (AE19). After every final fetch result (success or
failure) the case is re-scored by the deterministic policy (M5), so a recheck
that sees new content re-scores the case.

Each (case, stage, round) finishes exactly once: its facts and a `stage_runs`
marker are written in one transaction, so a redelivered job is a no-op. A fetch
whose outcome is transient (connection refused, timeout, protocol error) records
the attempt and is retried by the queue; after the last attempt the failure is
recorded as the result. Facts carry `analysis_round` (0 first analysis, then 1
and 2 for the rechecks).
"""

import asyncio
import json
import logging
import sqlite3
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from brandsentinel.analysis import AnalysisContext, ExtractorResult, run_extractors
from brandsentinel.analysis.association import BrandLexicon
from brandsentinel.analysis.payment import ProviderCatalog
from brandsentinel.config import Config
from brandsentinel.enrich import Cache, EnrichContext, Observation, run_sources
from brandsentinel.enrich.rdap import RdapClient
from brandsentinel.logging import exception_fields
from brandsentinel.matching.normalize import InvalidName, canonical_host
from brandsentinel.net.fetcher import COLLECTOR_VERSION as FETCH_VERSION
from brandsentinel.net.fetcher import Fetcher, FetchResult
from brandsentinel.net.netguard import DnsResolver, NetGuard, make_dns_resolver
from brandsentinel.pipeline import scheduling
from brandsentinel.pipeline.orchestrator import Orchestrator, Stage
from brandsentinel.policy.scorer import CaseScorer, Policy
from brandsentinel.registry.model import Registry
from brandsentinel.store import Store
from brandsentinel.store.blobs import QuotaExceeded
from brandsentinel.store.db import transaction
from brandsentinel.store.jobs import Job
from brandsentinel.store.records import add_fact, add_feature, sanitize_value

log = logging.getLogger(__name__)

ENRICH = "enrich"
FETCH = "fetch"
MEDIA = "media"
RENDER = "render"
MEDIA_DECISION_VERSION = "media_decision/1"
FINGERPRINT_FIELDS = ("addresses", "status", "final_url", "title", "body_sha256")
# A failed https attempt for these reasons is followed by a plain-http attempt.
HTTP_FALLBACK = frozenset({"connect_error", "tls_error", "timeout", "protocol_error"})
# Enrichment sources that need no network, run even when enrichment is disabled.
OFFLINE_SOURCES = ["similarity"]


class TransientFetchFailure(Exception):
    """Raised to let the job queue retry a fetch that may succeed later. The
    message (which can hold the URL) is stored with the job; logs get only the
    class and `outcome`, the fetcher's outcome name."""

    def __init__(self, outcome: str, error: str | None) -> None:
        super().__init__(f"{outcome}: {error}")
        self.outcome = outcome


@dataclass
class CaseRow:
    case_id: int
    status: str
    subject_url: str | None
    host: str
    registrable_domain: str | None
    match_strength: str
    escalated: int = 0

    @property
    def group_key(self) -> str:
        return scheduling.group_key_for(self.registrable_domain, self.host)


class StoreCache(Cache):
    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], float]) -> None:
        self._conn = conn
        self._clock = clock

    def get(self, source: str, key: str, max_age: float) -> tuple[dict, float] | None:
        row = self._conn.execute(
            "SELECT value_json, observed_at FROM enrichment_cache WHERE source = ? AND key = ?",
            (source, key),
        ).fetchone()
        if row is None or self._clock() - row[1] > max_age:
            return None
        return json.loads(row[0]), row[1]

    def put(self, source: str, key: str, value: dict) -> None:
        with transaction(self._conn):
            self._conn.execute(
                "INSERT INTO enrichment_cache (source, key, value_json, observed_at)"
                " VALUES (?, ?, ?, ?) ON CONFLICT (source, key) DO UPDATE"
                " SET value_json = excluded.value_json, observed_at = excluded.observed_at",
                (source, key, json.dumps(value, sort_keys=True), self._clock()),
            )


def build_network(
    config: Config,
    *,
    guard: NetGuard | None = None,
    verify_context: ssl.SSLContext | None = None,
) -> tuple[NetGuard, Fetcher]:
    guard = guard or NetGuard(config.net, DnsResolver(make_dns_resolver(config.net.dns)))
    lab_proxy = config.sandbox.lab_proxy_url if config.net.lab.enabled else None
    return guard, Fetcher(config.fetch, guard, verify_context=verify_context, lab_proxy=lab_proxy)


def write_features(
    conn: sqlite3.Connection,
    case_id: int,
    results: list[ExtractorResult],
    *,
    fact_id: int,
    rnd: int,
    now: float,
) -> str | None:
    """Store one feature per extractor result, referencing the fetch fact.
    Returns the page title (for the analysis fingerprint)."""
    title = None
    for res in results:
        value = res.value if res.value is not None else {"error": res.error}
        add_feature(
            conn,
            case_id,
            name=res.extractor.name,
            value={**value, "analysis_round": rnd},
            extractor_version=res.extractor.version,
            fact_refs=[fact_id],
            now=now,
        )
        if res.extractor.name == "page_basics" and res.value:
            title = res.value.get("title")
    return title


def reextract(store: Store, case_id: int, context: AnalysisContext, *, now: float) -> bool:
    """Re-run the extractors over the stored page of a case's latest final fetch
    (offline: the blob store, never the network), adding features that reference
    the same fetch fact. Returns False when no stored page exists."""
    row = store.conn.execute(
        "SELECT id, value_json, artifact_refs FROM facts WHERE case_id = ? AND name = 'http_fetch'"
        " AND json_extract(value_json, '$.final') AND artifact_refs != '[]' ORDER BY id DESC"
        " LIMIT 1",
        (case_id,),
    ).fetchone()
    if row is None:
        return False
    value, refs = json.loads(row[1]), json.loads(row[2])
    body = value.get("body") or {}
    if not value.get("final_url") or body.get("sha256") not in refs:
        return False
    try:
        data = store.blobs.read(body["sha256"])
    except OSError:
        return False
    results = run_extractors(
        data, body.get("content_type"), body.get("charset"), value["final_url"], context
    )
    with transaction(store.conn):
        write_features(
            store.conn,
            case_id,
            results,
            fact_id=row[0],
            rnd=int(value.get("analysis_round", 0)),
            now=now,
        )
    return True


class AnalysisStages:
    def __init__(
        self,
        store: Store,
        registry: Registry,
        *,
        guard: NetGuard,
        fetcher: Fetcher,
        resolver=None,
        rdap: RdapClient | None = None,
        verify_context: ssl.SSLContext | None = None,
        tls_port: int = 443,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """`verify_context` and `tls_port` are for tests against the local harness."""
        self.store = store
        self.config = store.config
        self.registry = registry
        self.guard = guard
        self.fetcher = fetcher
        self.resolver = resolver or make_dns_resolver(self.config.net.dns)
        self.rdap = rdap or RdapClient(
            fetcher, self.config.enrich, self.config.cache_dir, clock=clock
        )
        self.verify_context = verify_context
        self.tls_port = tls_port
        self.clock = clock
        self.cache = StoreCache(store.conn, clock)
        analysis = self.config.analysis
        self.analysis_context = AnalysisContext(
            lexicon=BrandLexicon.from_registry(registry),
            providers=ProviderCatalog.load(analysis.payment_providers),
        )
        self.scorer = CaseScorer(store.conn, registry, Policy.load(analysis.policy), clock=clock)
        self.offline_enrich = not self.config.enrich.enabled
        # Enrichment sources to run (None: every registered one); pipeline.scope narrows it.
        self.sources: list[str] | None = None
        # Whether media analysis may run at all (M6); run_service narrows it to
        # the effective sandbox setting. Decisions are recorded either way.
        self.media_enabled = self.config.media.enabled and self.config.sandbox.enabled
        # Whether the browser may run at all (M7); narrowed the same way.
        self.render_enabled = self.config.browser.enabled and self.config.sandbox.enabled

    def register(self, orch: Orchestrator, *, enrich: bool = True, fetch: bool = True) -> None:
        c = self.config
        # Without enrichment the stage still runs offline sources and schedules the
        # fetch; otherwise intake's enrich jobs would never be claimed.
        self.offline_enrich = not enrich
        if enrich or fetch:
            orch.register_stage(
                Stage(
                    ENRICH,
                    self.enrich,
                    concurrency=c.stages.enrich,
                    per_group_limit=c.stages.per_domain_enrich,
                    lease_seconds=c.jobs.lease_for(ENRICH),
                )
            )
        if fetch:
            orch.register_stage(
                Stage(
                    FETCH,
                    self.fetch,
                    concurrency=c.stages.fetch,
                    per_domain=True,
                    per_group_limit=c.stages.per_domain_fetch,
                    lease_seconds=c.jobs.lease_for(FETCH),
                    retry_delay_seconds=c.fetch.retry_delay_seconds,
                )
            )

    # --- helpers -------------------------------------------------------------------

    def _case(self, case_id: int) -> CaseRow | None:
        row = self.store.conn.execute(
            "SELECT c.id, c.status, c.subject_url, k.name, k.registrable_domain,"
            " k.match_strength, c.escalated FROM cases c JOIN candidates k ON k.id = c.candidate_id"
            " WHERE c.id = ?",
            (case_id,),
        ).fetchone()
        return CaseRow(*row) if row else None

    def _done(self, case_id: int, stage: str, rnd: int) -> bool:
        return (
            self.store.conn.execute(
                "SELECT 1 FROM stage_runs WHERE case_id = ? AND stage = ? AND round = ?",
                (case_id, stage, rnd),
            ).fetchone()
            is not None
        )

    def _fact(
        self, case_id: int, source: str, name: str, value: dict, version: str, rnd: int, refs=()
    ) -> int:
        t = self.config.text
        return add_fact(
            self.store.conn,
            case_id,
            source=source,
            name=name,
            value={**value, "analysis_round": rnd},
            collector_version=version,
            artifact_refs=refs,
            max_chars=t.max_fact_chars,
            max_bytes=t.max_fact_bytes,
            now=self.clock(),
        )

    def _schedule(self, case: CaseRow, stage: str, rnd: int, *, not_before: float | None = None):
        return scheduling.schedule(
            self.store.conn,
            self.store.jobs,
            self.config.scheduling,
            stage=stage,
            payload={
                "case_id": case.case_id,
                "name": case.host,
                "registrable_domain": case.registrable_domain,
                "round": rnd,
            },
            group_key=case.group_key,
            queue_class=case.match_strength,
            dedupe_key=f"{stage}:case:{case.case_id}:r{rnd}",
            now=self.clock(),
            not_before=not_before,
            case_id=case.case_id,
            escalated=bool(case.escalated),  # manual cases bypass domain allowances
        )

    def _finish(self, case_id: int, stage: str, rnd: int, outcome: str) -> None:
        now = self.clock()
        self.store.conn.execute(
            "INSERT INTO stage_runs (case_id, stage, round, outcome, finished_at)"
            " VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (case_id, stage, rnd, outcome, now),
        )
        self.store.conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))

    # --- enrich ----------------------------------------------------------------------

    def context(self, host: str, registrable_domain: str) -> EnrichContext:
        return EnrichContext(
            host=host,
            registrable_domain=registrable_domain,
            guard=self.guard,
            resolver=self.resolver,
            rdap=self.rdap,
            registry=self.registry,
            settings=self.config.enrich,
            cache=self.cache,
            verify_context=self.verify_context,
            clock=self.clock,
            tls_port=self.tls_port,
        )

    async def enrich(self, job: Job) -> None:
        case_id, rnd = int(job.payload["case_id"]), int(job.payload.get("round", 0))
        case = self._case(case_id)
        if case is None or case.status != "open" or self._done(case_id, ENRICH, rnd):
            return
        sources = OFFLINE_SOURCES if self.offline_enrich else self.sources
        ctx = self.context(case.host, case.registrable_domain or "")
        observations = await run_sources(ctx, sources)
        errors = sorted(o.source for o in observations if o.name.endswith("_error"))
        with transaction(self.store.conn):
            if self._done(case_id, ENRICH, rnd):  # a redelivery finished first
                return
            ids = {o.name: self._write(case_id, o, rnd) for o in observations}
            self._derive_age(case_id, observations, ids)
            outcome = "partial" if errors else ("offline" if self.offline_enrich else "ok")
            self._finish(case_id, ENRICH, rnd, outcome)
            self._schedule(case, FETCH, rnd)
            if rnd == 0:
                now = self.clock()
                for i, days in enumerate(self.config.scheduling.recheck_after_days, start=1):
                    self._schedule(case, ENRICH, i, not_before=now + days * 86400)

    def _write(self, case_id: int, o: Observation, rnd: int) -> int:
        return self._fact(case_id, o.source, o.name, o.value, o.collector_version, rnd)

    def _derive_age(self, case_id: int, observations: list[Observation], ids: dict) -> None:
        for o in observations:
            if o.name == "rdap_registration" and o.value.get("domain_age_days") is not None:
                # Context for the policy layer, not a maliciousness indicator alone.
                add_feature(
                    self.store.conn,
                    case_id,
                    name="domain_age_days",
                    value=o.value["domain_age_days"],
                    extractor_version="domain_age/1",
                    fact_refs=[ids[o.name]],
                    now=self.clock(),
                )

    # --- fetch -----------------------------------------------------------------------

    def urls_for(self, case: CaseRow) -> list[str]:
        """The manual submission's URL when its host is the candidate host,
        otherwise the site root over https, then http."""
        if case.subject_url:
            try:
                parts = urlsplit(case.subject_url)
                host, _ = canonical_host(parts.hostname or "")
            except (ValueError, InvalidName):
                host = None
            if host == case.host and parts.scheme in ("http", "https"):
                return [case.subject_url]
        return [f"https://{case.host}/", f"http://{case.host}/"]

    async def fetch(self, job: Job) -> None:
        case_id, rnd = int(job.payload["case_id"]), int(job.payload.get("round", 0))
        case = self._case(case_id)
        if case is None or case.status != "open":
            return
        if self._done(case_id, FETCH, rnd):
            # Redelivered after the fetch was recorded: make sure the media and
            # render decisions and the score exist (a crash may have come in between).
            self.decide_media(case, rnd)
            self.decide_render(case, rnd)
            self.score(case_id)
            return
        results: list[FetchResult] = []
        for url in self.urls_for(case):
            # Never read more than the blob store would accept for one artifact.
            r = await self.fetcher.fetch(
                url, mode="evidence", max_bytes=self.config.artifacts.max_blob_bytes
            )
            results.append(r)
            if r.outcome not in HTTP_FALLBACK:
                break
        final = results[-1]
        last_attempt = job.attempts >= job.max_attempts
        if final.transient and not last_attempt:
            with transaction(self.store.conn):
                for r in results:
                    self._fact(
                        case_id,
                        "fetcher",
                        "http_fetch_attempt",
                        {**r.to_fact(), "attempt": job.attempts},
                        FETCH_VERSION,
                        rnd,
                    )
            raise TransientFetchFailure(final.outcome, final.error)

        # Parsing hostile HTML is CPU-bound: run the (pure) extractors in a worker
        # thread so CertStream pings and lease renewal keep running.
        extracted = await self._extract(final)
        # One transaction for the blob reference, facts, features and the marker:
        # a crash leaves either all of them or none (an orphan file is swept).
        with transaction(self.store.conn):
            if not self._done(case_id, FETCH, rnd):  # else a redelivery finished first
                self._record_fetch(case, job, results, final, extracted, rnd)
        self.decide_media(case, rnd)
        self.decide_render(case, rnd)
        self.score(case_id)

    # --- media decision (M6) ----------------------------------------------------------

    def _final_fetch(self, case_id: int) -> tuple[int, int | None] | None:
        """(fact id, analysis round) of the case's latest final static fetch."""
        row = self.store.conn.execute(
            "SELECT id, json_extract(value_json, '$.analysis_round') FROM facts"
            " WHERE case_id = ? AND name = 'http_fetch' AND json_extract(value_json, '$.final')"
            " ORDER BY id DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        return (row[0], row[1]) if row else None

    def _images_feature(self, case_id: int, fact_id: int) -> dict | None:
        row = self.store.conn.execute(
            "SELECT value_json FROM features f WHERE case_id = ? AND name = 'images'"
            " AND EXISTS (SELECT 1 FROM json_each(f.fact_refs) WHERE value = ?)"
            " ORDER BY id DESC LIMIT 1",
            (case_id, fact_id),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def _carriable(self, case_id: int, prev: dict) -> bool:
        """An earlier round's media result may stand for unchanged content only
        when it was not needed, or ran (enabled) and completed. A pending,
        failed, partial or disabled result is decided again."""
        if not prev.get("triggered"):
            return True
        if not prev.get("media_enabled"):
            return False
        source = prev.get("carried_from_round", prev["analysis_round"])
        analysis = self._round_fact(case_id, "media_analysis", source)
        return bool(analysis) and analysis.get("status") == "complete"

    def decide_media(self, case: CaseRow, rnd: int) -> None:
        """Record once per round whether the case's images are analyzed, and
        queue the media job when they are. A recheck whose content did not change
        carries the previous round's decision and result instead."""
        from brandsentinel.pipeline.media import decide

        if self._round_fact(case.case_id, "media_decision", rnd) is not None:
            return
        final = self._final_fetch(case.case_id)
        if final is None or final[1] != rnd:  # a later round already decides
            return
        decision = None
        change = self._round_fact(case.case_id, "material_change", rnd)
        if (
            rnd > 0
            and change
            and not change.get("changed")
            and "body_sha256" not in (change.get("unknown_fields") or [])
        ):
            prev = self._round_fact(case.case_id, "media_decision", int(change["previous_round"]))
            if prev is not None and self._carriable(case.case_id, prev):
                decision = {
                    **prev,
                    "carried_from_round": prev.get("carried_from_round", prev["analysis_round"]),
                }
        if decision is None:
            try:
                bundle = self.scorer.bundle(case.case_id)
            except Exception as e:
                log.error(
                    "media decision failed",
                    extra={"fields": {"case_id": case.case_id, **exception_fields(e)}},
                )
                return
            if bundle is None:
                return
            decision = decide(
                bundle,
                self._images_feature(case.case_id, final[0]),
                enabled=self.media_enabled,
                cap=self.config.media.max_images_per_case,
            )
        with transaction(self.store.conn):
            if self._round_fact(case.case_id, "media_decision", rnd) is not None:
                return
            self._fact(
                case.case_id, "pipeline", "media_decision", decision, MEDIA_DECISION_VERSION, rnd
            )
            fresh = "carried_from_round" not in decision
            if decision.get("triggered") and decision.get("media_enabled") and fresh:
                self._schedule(case, MEDIA, rnd)

    # --- render decision (M7) ---------------------------------------------------------

    def analyst_renders(self, now: float) -> int:
        """Renders the analyst budget paid for in the 24 hours before `now`.
        Requests are written only by `submit`, which escalates the case in the
        same transaction, so only escalated cases are searched (this keeps the
        count on the facts index instead of a scan of every fact)."""
        return self.store.conn.execute(
            "SELECT COUNT(*) FROM cases c JOIN facts f ON f.case_id = c.id"
            " WHERE c.escalated = 1 AND f.name = 'render_decision' AND f.observed_at > ?"
            " AND json_extract(f.value_json, '$.analyst_budget_spent')",
            (now - 86400,),
        ).fetchone()[0]

    def decide_render(self, case: CaseRow, rnd: int) -> None:
        """Record once per round whether the case is rendered in the browser and
        why (`render_decision` fact), and queue the render job when it is.

        An analyst's `render_request` for this round, the budget count and the
        decision are read and written in one BEGIN IMMEDIATE transaction. Writers
        (fetch workers, other processes, `submit --render`) serialize on it, so a
        request is seen by exactly the decision of its round (or `submit` sees
        the decision and binds the request to the next round), and concurrent
        decisions cannot overspend the budget. A crash before the commit leaves
        neither the decision nor the render job; the redelivered fetch decides."""
        from brandsentinel.sandbox import triggers

        if self._round_fact(case.case_id, "render_decision", rnd) is not None:
            return
        final = self._final_fetch(case.case_id)
        if final is None or final[1] != rnd:  # a later round already decides
            return
        try:
            bundle = self.scorer.bundle(case.case_id)
        except Exception as e:
            log.error(
                "render decision failed",
                extra={"fields": {"case_id": case.case_id, **exception_fields(e)}},
            )
            return
        if bundle is None:
            return
        b = self.config.browser
        images = self._images_feature(case.case_id, final[0])
        with transaction(self.store.conn):
            if self._round_fact(case.case_id, "render_decision", rnd) is not None:
                return
            requested = self._round_fact(case.case_id, "render_request", rnd) is not None
            budget_left = (
                requested and self.analyst_renders(self.clock()) < b.analyst_renders_per_day
            )
            decision = triggers.decide(
                bundle,
                images,
                strength=case.match_strength,
                sample_rate=b.sample_rate,
                little_text_chars=b.little_text_chars,
                enabled=self.render_enabled,
                analyst_request=requested,
                budget_left=budget_left,
                analyst_renders_per_day=b.analyst_renders_per_day,
            )
            self._fact(case.case_id, "pipeline", "render_decision", decision, triggers.VERSION, rnd)
            if decision["triggered"] and decision["browser_enabled"]:
                self._schedule(case, RENDER, rnd)

    def _record_fetch(
        self,
        case: CaseRow,
        job: Job,
        results: list[FetchResult],
        final: FetchResult,
        extracted: list[ExtractorResult],
        rnd: int,
    ) -> None:
        """Blob reference, fetch facts, features, fingerprint and the stage marker
        (called inside the fetch transaction)."""
        case_id = case.case_id
        blob = self._store_body(case, final)
        fact_ids = []
        for r in results:
            refs = [blob] if r is final and blob else []
            value = {**r.to_fact(), "attempt": job.attempts, "final": r is final}
            fact_ids.append(
                self._fact(case_id, "fetcher", "http_fetch", value, FETCH_VERSION, rnd, refs)
            )
        title = write_features(
            self.store.conn, case_id, extracted, fact_id=fact_ids[-1], rnd=rnd, now=self.clock()
        )
        self._fingerprint(case_id, final, title, fact_ids[-1], rnd)
        self._finish(case_id, FETCH, rnd, final.outcome)

    def score(self, case_id: int) -> None:
        """Re-score from stored evidence. A scoring failure is logged, never fatal
        to the fetch already recorded; `brandsentinel cases rescore` repeats it."""
        try:
            out = self.scorer.score(case_id)
        except Exception as e:
            log.error(
                "scoring failed", extra={"fields": {"case_id": case_id, **exception_fields(e)}}
            )
            return
        if out is not None and out.changed:
            log.info(
                "case scored",
                extra={
                    "fields": {
                        "case_id": case_id,
                        "priority": out.result.priority,
                        "category": out.result.category,
                        "score": out.result.score,
                    }
                },
            )

    def _store_body(self, case: CaseRow, r: FetchResult) -> str | None:
        if r.body is None or not r.body.data:
            return None
        try:
            sha = self.store.blobs.put(
                r.body.data,
                case_id=case.case_id,
                registrable_domain=case.group_key,
                content_type=r.body.content_type,
                role="page",
                privileged=case.match_strength == "strong",
            )
        except QuotaExceeded:
            return None  # recorded as an artifact_quota_exceeded fact by the store
        r.body_stored = True
        return sha

    async def _extract(self, r: FetchResult) -> list[ExtractorResult]:
        if r.body is None or not r.body.data or r.final_url is None:
            return []
        return await asyncio.to_thread(
            run_extractors,
            r.body.data,
            r.body.content_type,
            r.body.charset,
            r.final_url,
            self.analysis_context,
        )

    def _round_fact(self, case_id: int, name: str, rnd: int) -> dict | None:
        row = self.store.conn.execute(
            "SELECT value_json FROM facts WHERE case_id = ? AND name = ?"
            " AND json_extract(value_json, '$.analysis_round') = ? ORDER BY id DESC LIMIT 1",
            (case_id, name, rnd),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def _fingerprint(self, case_id: int, r: FetchResult, title, fact_id: int, rnd: int) -> None:
        dns_fact = self._round_fact(case_id, "dns_records", rnd) or {}
        records = dns_fact.get("records", {})
        addresses = None  # unknown unless both address lookups gave a definite answer
        if all(records.get(t, {}).get("status") in ("ok", "no_answer") for t in ("A", "AAAA")):
            addresses = sorted(records["A"]["values"] + records["AAAA"]["values"])
        # Sanitized now, as the stored copy will be, so comparisons are like for like.
        fp = sanitize_value(
            {
                "addresses": addresses,
                "status": r.status,
                "final_url": r.final_url,
                "title": title,
                "body_sha256": r.body.sha256 if r.body else None,
                "fetch_outcome": r.outcome,
            },
            self.config.text.max_fact_chars,
        )
        self._fact(case_id, "pipeline", "analysis_fingerprint", fp, "fingerprint/1", rnd, ())
        if rnd == 0:
            return
        previous = None
        for prev in range(rnd - 1, -1, -1):
            previous = self._round_fact(case_id, "analysis_fingerprint", prev)
            if previous:
                break
        if previous is None:
            return
        # A field missing on either side (failed lookup or fetch) is "unknown", not
        # a change, so an outage does not look like new content.
        unknown = [f for f in FINGERPRINT_FIELDS if previous.get(f) is None or fp.get(f) is None]
        changed = [
            f for f in FINGERPRINT_FIELDS if f not in unknown and previous.get(f) != fp.get(f)
        ]
        self._fact(
            case_id,
            "pipeline",
            "material_change",
            {
                "previous_round": previous["analysis_round"],
                "changed": bool(changed),
                "fields": changed,
                "unknown_fields": unknown,
            },
            "fingerprint/1",
            rnd,
        )
