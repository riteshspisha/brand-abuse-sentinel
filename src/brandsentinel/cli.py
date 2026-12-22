"""Command-line entry point.

Commands that later milestones implement are registered now as stubs, so the
command surface is stable and `--help` documents where each one lands.
"""

import asyncio
import json
import os
import signal
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from brandsentinel import __version__
from brandsentinel.config import (
    Config,
    ConfigError,
    has_blank_data_dir,
    has_explicit_source,
    load_config,
    load_config_once,
)
from brandsentinel.discovery.dnstwist_runner import DnstwistRunner
from brandsentinel.discovery.events import replay as replay_events
from brandsentinel.discovery.submit import SubmissionError
from brandsentinel.discovery.submit import submit as submit_name
from brandsentinel.logging import configure_logging
from brandsentinel.matching.matcher import Matcher
from brandsentinel.matching.normalize import InvalidName
from brandsentinel.pipeline import health, scheduling
from brandsentinel.pipeline.orchestrator import run_service
from brandsentinel.registry.legacy_import import LegacyImportError, missing_legacy, read_legacy
from brandsentinel.registry.loader import RegistryError, ValidationReport, load_registry
from brandsentinel.registry.model import Registry
from brandsentinel.store import open_store
from brandsentinel.store.db import schema_version
from brandsentinel.store.identity import StoreRefused
from brandsentinel.textsafe import escape_terminal

app = typer.Typer(
    name="brandsentinel",
    help="Local-first brand-abuse detection and triage.",
    no_args_is_help=True,
    add_completion=False,
)

# Command -> milestone that implements it.
_PLANNED = {
    "eval": ("M8", "Run the model evaluation."),
}


registry_app = typer.Typer(help="Validate and inspect the Brand Registry.", no_args_is_help=True)
app.add_typer(registry_app, name="registry")
sandbox_app = typer.Typer(help="Sandbox runtime checks and maintenance.", no_args_is_help=True)
app.add_typer(sandbox_app, name="sandbox")
cases_app = typer.Typer(help="List, inspect, label and re-score cases.", no_args_is_help=True)
app.add_typer(cases_app, name="cases")
export_app = typer.Typer(help="Export cases.", no_args_is_help=True)
app.add_typer(export_app, name="export")
store_app = typer.Typer(help="Check a store without opening it.", no_args_is_help=True)
app.add_typer(store_app, name="store")


@app.callback()
def main(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Config YAML (default: $BRANDSENTINEL_CONFIG)."),
    ] = None,
) -> None:
    ctx.obj = {"config_path": config}


_REFUSE_ROOT = (
    "refusing to open a store as root: run as the service account in production,"
    " or as yourself in development"
)
_REFUSE_BLANK_DATA_DIR = (
    "refusing to open a store with a blank $BRANDSENTINEL_DATA_DIR: unset it or name a directory"
)
_REFUSE_STORE = "refusing to open a store"
_REFUSE_NO_SOURCE = (
    "refusing to open a store without a configuration: the default would create ./data"
    " here; pass -c FILE (or set $BRANDSENTINEL_CONFIG or $BRANDSENTINEL_DATA_DIR)"
)


def _refuse_root() -> None:
    """For commands that act on a Docker daemon or open a listener (B3 R12, O2-D):
    root's daemon is not the account's, and a listener as root is never needed. Real
    or effective UID 0, before configuration or Docker is touched. No override."""
    if os.geteuid() == 0 or os.getuid() == 0:
        typer.echo(_REFUSE_ROOT, err=True)
        raise typer.Exit(2)


def _load(ctx: typer.Context) -> Config:
    try:
        return load_config(ctx.obj.get("config_path"))
    except ConfigError as e:
        typer.echo(escape_terminal(str(e)), err=True)
        raise typer.Exit(2) from e


def _load_for_store(ctx: typer.Context) -> Config:
    """The configuration for a command that opens a store, or exit 2.

    Opening a store writes to it, and with no configuration creates `./data`. Both
    refusals come before the configuration is read, so they touch nothing.
    """
    if os.geteuid() == 0:
        typer.echo(_REFUSE_ROOT, err=True)
        raise typer.Exit(2)
    if has_blank_data_dir():
        typer.echo(_REFUSE_BLANK_DATA_DIR, err=True)
        raise typer.Exit(2)
    if not has_explicit_source(ctx.obj.get("config_path")):
        typer.echo(_REFUSE_NO_SOURCE, err=True)
        raise typer.Exit(2)
    # B3: read the configuration once, then decide whether this is the production store
    # and whether this process may open it, before anything under it is touched.
    from brandsentinel.store import policy

    try:
        config, source = load_config_once(ctx.obj.get("config_path"))
    except ConfigError as e:
        typer.echo(escape_terminal(str(e)), err=True)
        raise typer.Exit(2) from e
    try:
        decision = policy.authorize(config, source)
    except StoreRefused as e:
        _refuse_store(e.checks)
    except OSError:  # a failure to look (a deleted working directory, I/O): fail closed
        _refuse_store(("unclassifiable",))
    ctx.obj["store_decision"] = decision
    return config


def _refuse_store(checks: tuple[str, ...]) -> NoReturn:
    typer.echo(f"{_REFUSE_STORE}: {', '.join(checks)}", err=True)
    raise typer.Exit(2)


def _open_store(ctx: typer.Context, config: Config):
    """Open the store with the authorization `_load_for_store` produced (B3 R15). The
    store layer repeats the checks; its refusal is the same named exit 2."""
    decision = ctx.obj.get("store_decision")
    try:
        return open_store(config, authorization=decision.authorization if decision else None)
    except StoreRefused as e:
        _refuse_store(e.checks)
    except OSError:
        _refuse_store(("unclassifiable",))


@store_app.command("check")
def store_check(ctx: typer.Context) -> None:
    """Run every check a store command runs, without opening the store. Exits 0 when
    a store command would proceed and 2 when it would be refused. Reads metadata and
    the configuration only; creates, migrates and sweeps nothing."""
    _load_for_store(ctx)
    typer.echo(_store_class_line(ctx))
    typer.echo("store check: ok (the store was not opened)")


@app.command()
def version() -> None:
    """Print the BrandSentinel version."""
    typer.echo(__version__)


@app.command()
def status(ctx: typer.Context) -> None:
    """Show store, queue, artifact and raw-log status."""
    config = _load_for_store(ctx)
    store = _open_store(ctx, config)
    try:
        now = datetime.fromtimestamp(time.time(), UTC).isoformat(timespec="seconds")
        typer.echo(f"BrandSentinel {__version__} status at {now}")
        typer.echo(f"store: {config.db_path} (schema v{schema_version(store.conn)})")
        typer.echo(_store_class_line(ctx))

        depths = store.jobs.depths()
        if depths:
            typer.echo("jobs:")
            for row in depths:
                typer.echo(
                    f"  {row['stage']:<10} {row['status']:<8} {row['queue_class']:<6} {row['n']}"
                )
        else:
            typer.echo("jobs: none")

        failures = store.jobs.recent_failures()
        if failures:
            typer.echo("recent failed jobs:")
            for row in failures:
                err = escape_terminal(row["last_error"] or "")
                typer.echo(f"  #{row['id']} {row['stage']} after {row['attempts']} attempts: {err}")

        count, total = store.blobs.stats()
        quotas = config.artifacts
        typer.echo(f"artifacts: {count} blobs, {total} of {quotas.max_store_bytes} bytes")
        if total >= int(quotas.max_store_bytes * (1 - quotas.reserve_fraction)):
            typer.echo(
                "  WARNING: store is in its reserved headroom; only strong-strength and"
                " manual cases can add artifacts"
            )

        _print_discovery(health.collect(store, config, time.time()), time.time())
        _print_analysis(store, config)
        _print_sandbox(config)

        sources = store.raw_sources()
        firehose = "on" if config.rawlog.firehose.enabled else "off"
        typer.echo(
            f"raw logs (firehose {firehose}):"
            if sources
            else f"raw logs: none (firehose {firehose})"
        )
        for source in sources:
            typer.echo(f"  {source:<20} {store.raw_bytes(source)} bytes")
    finally:
        store.close()


def _store_class_line(ctx: typer.Context) -> str:
    found = ctx.obj["store_decision"].classification
    kind = "production" if found.production else "development"
    return f"store class: {kind} ({found.signal})"


def _print_analysis(store, config: Config) -> None:
    conn = store.conn
    enrich = "on" if config.enrich.enabled else "off"
    fetch = "on" if config.fetch.enabled else "off"
    lab = " LAB MODE (lab hosts only, through the lab proxy)" if config.net.lab.enabled else ""
    typer.echo(f"analysis: enrich {enrich}, fetch {fetch}{lab}")
    for stage, outcome, n in conn.execute(
        "SELECT stage, outcome, COUNT(*) FROM stage_runs GROUP BY stage, outcome ORDER BY 1, 2"
    ):
        typer.echo(f"  {stage:<10} {escape_terminal(outcome):<26} {n}")
    d = scheduling.deferred_summary(conn, time.time())
    if d["total"]:
        typer.echo(f"deferred work: {d['total']} ({d['due']} due)")
        for domain, n in d["top_domains"]:
            typer.echo(f"  over allowance: {escape_terminal(domain)} {n}")


def _print_checks(title: str, report) -> None:
    """Print a preflight Report."""
    state = "ok" if report.ok else "FAILED"
    typer.echo(f"  {title}: {state}")
    for c in report.failures:
        typer.echo(f"    FAIL {c.name}: {escape_terminal(c.detail)}")
    for c in report.warnings:
        typer.echo(f"    WARNING {c.name}: {escape_terminal(c.detail)}")


def _print_image(report) -> None:
    """The image identity state of a runtime Report (B7 U14). Stable check names and
    shortened IDs only: no record path, account name or record content."""
    from brandsentinel.sandbox.preflight import short_id

    reason = escape_terminal(report.image_reason or "unknown")
    failed = {c.name for c in report.failures}
    if not any(c.name == "image_selection" for c in report.checks):
        state = "not checked"
    elif report.image_enforced is None:
        state = f"REFUSED ({reason})"
    elif report.image_id:
        verb = "approved" if report.image_enforced else "resolved"
        state = f"{'' if report.image_enforced else 'not '}enforced ({reason}), {verb}"
        state += f" {short_id(report.image_id)}"
    elif failed & {"image_approval", "image_approved", "sandbox_image"}:
        state = f"{'' if report.image_enforced else 'not '}enforced ({reason}), REFUSED"
    else:  # another runtime check failed first: the image was not judged
        state = f"{'' if report.image_enforced else 'not '}enforced ({reason}), not resolved"
    typer.echo(f"  image: {state}")


def _print_sandbox(config: Config) -> None:
    from brandsentinel.sandbox import preflight

    if not config.sandbox.enabled:
        typer.echo("sandbox: disabled by configuration")
        return
    account = preflight.check_account(config)
    _, runtime = asyncio.run(preflight.prepare_runtime(config))
    enabled = account.ok and runtime.ok
    typer.echo(f"sandbox: {'available' if enabled else 'DISABLED'}")
    _print_checks("account", account)
    _print_checks("runtime", runtime)
    _print_image(runtime)


def _ago(ts: float | None, now: float) -> str:
    if ts is None:
        return "never"
    when = datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds")
    return f"{when} ({int(now - ts)}s ago)"


def _print_discovery(h: health.DiscoveryHealth, now: float) -> None:
    typer.echo(f"candidates: {h.candidates_total}")
    for source, n in sorted(h.candidates_by_source.items()):
        typer.echo(f"  seen by {source:<10} {n}")
    if h.certstream_enabled:
        state = "STALE" if h.certstream_stale else "live"
        typer.echo(f"certstream: {state}, last message {_ago(h.certstream_last_message_at, now)}")
        c = h.certstream_counters
        if c:
            typer.echo(
                f"  hour {c.get('hour')}: {c.get('certificates', 0)} certificates,"
                f" {c.get('matched_certificates', 0)} matched, {c.get('events', 0)} events,"
                f" {c.get('new_candidates', 0)} new candidates, {c.get('malformed', 0)} malformed"
            )
        typer.echo(f"  coverage gaps in last 24h: {int(h.open_gaps_seconds_24h)}s")
        for g in h.recent_gaps:
            end = _ago(g["ended_at"], now) if g["ended_at"] else "open"
            jumps = g["detail"].get("cert_index_jumps", {})
            missed = sum(j["missed"] for j in jumps.values())
            extra = f", ~{missed} log entries skipped" if jumps else ""
            typer.echo(
                f"  gap {_ago(g['started_at'], now)} -> {end}"
                f" ({escape_terminal(g['reason'])}{extra})"
            )
    else:
        typer.echo("certstream: disabled")
    if h.dnstwist_enabled:
        typer.echo("dnstwist sweeps:" if h.sweeps else "dnstwist: no sweeps yet")
        for sw in h.sweeps:
            line = f"  {sw.target:<24} {sw.status:<10} {_ago(sw.started_at, now)}"
            if sw.registered is not None:
                line += f" registered {sw.registered}, new {sw.new_count}"
            if sw.error:
                line += f" error: {escape_terminal(sw.error)}"
            typer.echo(line)
        for target in h.unhealthy_targets:
            typer.echo(f"  UNHEALTHY: {target} timed out on its last two sweeps")
    else:
        typer.echo("dnstwist: disabled")
    typer.echo(f"free disk: {h.free_disk_bytes} bytes" + (" (LOW)" if h.low_disk else ""))


@app.command()
def run(
    ctx: typer.Context,
    certstream: Annotated[
        bool | None, typer.Option(help="Consume CertStream (config default).")
    ] = None,
    dnstwist: Annotated[bool | None, typer.Option(help="Run scheduled dnstwist sweeps.")] = None,
    enrich: Annotated[
        bool | None, typer.Option(help="Run passive enrichment (config default).")
    ] = None,
    fetch: Annotated[
        bool | None, typer.Option(help="Run the hardened static fetch (config default).")
    ] = None,
    duration: Annotated[
        float | None, typer.Option(help="Stop after this many seconds (default: run forever).")
    ] = None,
    until_idle: Annotated[
        bool,
        typer.Option(
            "--until-idle",
            help="Also stop once no work is left (rechecks not yet due stay queued)."
            " Needs CertStream and dnstwist off; --duration still bounds the run.",
        ),
    ] = False,
    scope: Annotated[
        Path | None,
        typer.Option(help="Run only the approved cases in this file, once, then stop."),
    ] = None,
    scope_sha256: Annotated[
        str | None, typer.Option("--scope-sha256", help="The sha256 of the approved scope.")
    ] = None,
    log_level: Annotated[str, typer.Option(help="Log level.")] = "INFO",
) -> None:
    """Run discovery (CertStream, dnstwist) and the pipeline until interrupted."""
    from brandsentinel.sandbox.preflight import check_account

    config = _load_for_store(ctx)
    certstream_on = config.discovery.certstream.enabled if certstream is None else certstream
    dnstwist_on = config.discovery.dnstwist.enabled if dnstwist is None else dnstwist
    if until_idle and (certstream_on or dnstwist_on):
        typer.echo(
            "refusing --until-idle: CertStream and dnstwist never go idle;"
            " run with --no-certstream --no-dnstwist",
            err=True,
        )
        raise typer.Exit(2)
    approved = _load_scope(ctx, config, scope, scope_sha256, certstream_on or dnstwist_on)
    account = check_account(config)
    for c in account.failures:
        typer.echo(f"refusing to start: {c.name}: {escape_terminal(c.detail)}", err=True)
    if not account.ok:
        raise typer.Exit(2)
    for c in account.warnings:
        typer.echo(f"WARNING {c.name}: {escape_terminal(c.detail)}", err=True)
    configure_logging(log_level.upper())
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    _check_analysis_config(config)
    store = _open_store(ctx, config)

    async def main() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        if duration is not None:
            loop.call_later(duration, stop.set)
        if approved is not None:
            await _run_scope(store, registry, approved, stop)
            return
        await run_service(
            store,
            registry,
            certstream_enabled=certstream_on,
            dnstwist_enabled=dnstwist_on,
            enrich_enabled=enrich,
            fetch_enabled=fetch,
            stop=stop,
            until_idle=until_idle,
        )

    try:
        asyncio.run(main())
    finally:
        store.close()


def _load_scope(ctx, config: Config, path: Path | None, sha256: str | None, discovery: bool):
    """The approved scope of `run --scope`, or None; exits 2 before the store is opened."""
    from brandsentinel.pipeline import scope

    if path is None and sha256 is None:
        return None
    config_path = ctx.obj.get("config_path")
    if path is None or sha256 is None or config_path is None or discovery:
        typer.echo("--scope needs --scope-sha256, -c and both discovery sources off", err=True)
        raise typer.Exit(2)
    try:
        return scope.load_scope(path, sha256, config, config_path)
    except scope.ScopeError as e:
        typer.echo(f"refusing the scope: {escape_terminal(str(e))}", err=True)
        raise typer.Exit(2) from e


async def _run_scope(store, registry: Registry, approved, stop: asyncio.Event) -> None:
    """Run the scope to its end, or until `stop` (a signal or --duration)."""
    from brandsentinel.pipeline import scope

    stages = scope.build(store, registry, approved)
    work = asyncio.create_task(scope.run_scope(store, stages))
    stopped = asyncio.create_task(stop.wait())
    await asyncio.wait({work, stopped}, return_when=asyncio.FIRST_COMPLETED)
    stopped.cancel()
    cut_short = not work.done()
    work.cancel()
    try:
        await work
    except asyncio.CancelledError:
        pass
    except scope.ScopeError as e:
        typer.echo(f"refusing the scope: {escape_terminal(str(e))}", err=True)
        raise typer.Exit(2) from e
    finally:
        typer.echo(scope.summary(stages))
    if cut_short:
        typer.echo("stopped before the end", err=True)
        raise typer.Exit(1)


def _render_request_line(req, now: float) -> str:
    if req.status == "refused":
        return f"  render not requested: {req.reason}"
    if req.due is not None and req.due > now:
        when = "due " + datetime.fromtimestamp(req.due, UTC).isoformat(timespec="seconds")
    else:
        when = "now" if req.round == 0 else "under way"
    already = " (already requested)" if req.status == "already_requested" else ""
    return f"  render requested for round {req.round} ({when}){already}"


@app.command()
def submit(
    ctx: typer.Context,
    targets: Annotated[list[str], typer.Argument(help="URLs or domain names.")],
    render: Annotated[
        bool,
        typer.Option(
            "--render",
            help="Request a browser render for the case's next undecided analysis round"
            " (budget: browser.analyst_renders_per_day; never bypasses the static-fetch"
            " and official-domain checks).",
        ),
    ] = False,
) -> None:
    """Submit URLs or domains for analysis (never suppressed)."""
    config = _load_for_store(ctx)
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    matcher = Matcher(registry)
    store = _open_store(ctx, config)
    failed = False
    try:
        for target in targets:
            try:
                r = submit_name(store, matcher, target, render=render)
            except OSError as e:
                typer.echo(f"error: cannot write discovery log: {e}", err=True)
                raise typer.Exit(1) from e
            except SubmissionError as e:
                failed = True
                typer.echo(
                    f"rejected {escape_terminal(target)}: {escape_terminal(str(e))}", err=True
                )
                continue
            state = "new case" if r.new_case else "existing case"
            typer.echo(f"{escape_terminal(r.host)}: {state} #{r.case_id}")
            if r.render_request is None:
                continue
            typer.echo(_render_request_line(r.render_request, time.time()))
            if r.render_request.status == "refused":
                failed = True
    finally:
        store.close()
    if failed:
        raise typer.Exit(1)


@app.command()
def sweep(
    ctx: typer.Context,
    targets: Annotated[
        list[str] | None, typer.Argument(help="Registry dnstwist targets (default: all).")
    ] = None,
    plan: Annotated[
        Path | None,
        typer.Option(help="Query exactly the names in this plan instead of running dnstwist."),
    ] = None,
    plan_sha256: Annotated[
        str | None, typer.Option("--plan-sha256", help="The sha256 of the approved plan.")
    ] = None,
) -> None:
    """Run dnstwist sweeps now, ignoring the schedule, or one approved plan."""
    from brandsentinel.discovery import sweep_plan
    from brandsentinel.enrich.dns_records import query as dns_query
    from brandsentinel.net.netguard import make_dns_resolver

    if (plan is None) != (plan_sha256 is None) or (plan and targets):
        typer.echo("--plan needs --plan-sha256 and takes no targets", err=True)
        raise typer.Exit(2)
    config = _load_for_store(ctx)
    configure_logging("WARNING")
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    approved = None
    if plan is not None:
        # Every refusal comes before the store is opened or a name is queried.
        try:
            if config.net.lab.enabled:
                raise sweep_plan.PlanError("lab mode sends no DNS queries")
            approved = sweep_plan.load_plan(plan, plan_sha256)
            sweep_plan.check_registry(approved, config.registry_path, registry)
        except sweep_plan.PlanError as e:
            typer.echo(f"refusing the plan: {escape_terminal(str(e))}", err=True)
            raise typer.Exit(2) from e
    store = _open_store(ctx, config)
    runner = DnstwistRunner(store, Matcher(registry), registry, config)
    known = runner.targets()
    chosen = targets or known
    unknown = [t for t in chosen if t not in known]
    if unknown:
        store.close()
        typer.echo(
            f"not registry dnstwist targets: {escape_terminal(', '.join(unknown))}", err=True
        )
        raise typer.Exit(2)
    failed = False

    def results():
        if approved is None:
            yield from (asyncio.run(runner.sweep(target)) for target in chosen)
            return
        resolver = make_dns_resolver(config.net.dns)
        yield from asyncio.run(
            runner.sweep_plan(approved, lambda name, rdtype: dns_query(resolver, name, rdtype))
        )

    try:
        for r in results():
            failed |= r.status not in ("ok",)
            line = (
                f"{r.target}: {r.status}, {r.permutations} permutations, {r.registered} registered"
            )
            line += f", {r.candidates} candidates, {len(r.new)} new"
            if r.error:
                line += f" ({escape_terminal(r.error)})"
            typer.echo(line)
    finally:
        store.close()
    if failed:
        raise typer.Exit(1)


@app.command()
def replay(
    ctx: typer.Context,
    since_hours: Annotated[
        float | None, typer.Option(help="Only records logged in the last N hours.")
    ] = None,
) -> None:
    """Re-ingest the discovery raw log (idempotent: nothing is duplicated)."""
    config = _load_for_store(ctx)
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    store = _open_store(ctx, config)
    try:
        since = time.time() - since_hours * 3600 if since_hours is not None else None
        stats = replay_events(store, Matcher(registry), since=since)
    finally:
        store.close()
    typer.echo(
        f"replayed {stats.records} records from {stats.segments} segments:"
        f" {stats.ingested} ingested, {stats.duplicates} already present, {stats.invalid} invalid"
    )


@app.command()
def analyze(
    ctx: typer.Context,
    domain: Annotated[str, typer.Argument(help="Domain name to analyze.")],
    passive: Annotated[
        bool,
        typer.Option(
            "--passive/--fetch",
            help="DNS, RDAP, TLS and similarity only (default), or also a static fetch.",
        ),
    ] = True,
) -> None:
    """Collect enrichment facts for one domain and print them. No case is created
    (RDAP answers are cached for reuse)."""
    from brandsentinel.enrich import run_sources
    from brandsentinel.matching.normalize import canonical_host, registrable_domain
    from brandsentinel.pipeline.stages import HTTP_FALLBACK, AnalysisStages, build_network

    config = _load_for_store(ctx)
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    _check_analysis_config(config)
    try:
        host, _ = canonical_host(domain)
    except InvalidName as e:
        typer.echo(f"invalid domain: {escape_terminal(str(e))}", err=True)
        raise typer.Exit(2) from e
    store = _open_store(ctx, config)  # for the shared RDAP cache only
    try:
        guard, fetcher = build_network(config)
        stages = AnalysisStages(store, registry, guard=guard, fetcher=fetcher)

        async def main() -> list:
            obs = await run_sources(stages.context(host, registrable_domain(host)))
            out = [(o.source, o.name, o.value) for o in obs]
            if not passive:
                for url in (f"https://{host}/", f"http://{host}/"):
                    r = await fetcher.fetch(url, mode="evidence")
                    out.append(("fetcher", "http_fetch", r.to_fact()))
                    if r.outcome not in HTTP_FALLBACK:
                        break
            return out

        for source, name, value in asyncio.run(main()):
            text = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, default=str)
            typer.echo(f"== {source} / {name}")
            # split("\n"), not splitlines(): U+2028, NEL and friends inside values
            # must reach escape_terminal rather than become real line breaks.
            for line in text.split("\n"):
                typer.echo(escape_terminal(line))
    finally:
        store.close()


@app.command()
def proxy(
    ctx: typer.Context,
    listen: Annotated[
        list[str], typer.Option("--listen", help="ip:port to listen on (repeatable).")
    ],
    log_level: Annotated[str, typer.Option(help="Log level.")] = "INFO",
) -> None:
    """Run the egress proxy (inside its container; see docker/compose.yaml)."""
    _refuse_root()
    from brandsentinel.net.netguard import DnsResolver, NetGuard, make_dns_resolver
    from brandsentinel.net.proxy import EgressProxy, parse_listen

    config = _load(ctx)
    try:
        addresses = [parse_listen(v) for v in listen]
    except ValueError as e:
        typer.echo(escape_terminal(str(e)), err=True)
        raise typer.Exit(2) from e
    configure_logging(log_level.upper())
    guard = NetGuard(config.net, DnsResolver(make_dns_resolver(config.net.dns)))
    egress = EgressProxy(config.proxy, guard)

    async def main() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        servers = await egress.start(addresses)
        try:
            await stop.wait()
        finally:
            for server in servers:
                server.close()

    asyncio.run(main())


@sandbox_app.command("check")
def sandbox_check(
    ctx: typer.Context,
    network: Annotated[
        bool, typer.Option("--network/--no-network", help="Also check the sandbox network.")
    ] = True,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Also fail on warnings (a check that passed only through the developer"
            " override). The dedicated service account must pass this (SP1).",
        ),
    ] = False,
) -> None:
    """Run the sandbox preflight: account, rootless runtime, image identity and (with a
    direct-egress probe container) the sandbox network. Exits 1 if any check fails."""
    _refuse_root()
    from brandsentinel.sandbox import preflight

    config = _load(ctx)
    account = preflight.check_account(config)
    runner, runtime = asyncio.run(preflight.prepare_runtime(config))
    _print_checks("account", account)
    _print_checks("runtime", runtime)
    _print_image(runtime)
    reports = [account, runtime]
    if network and runner is not None:
        net = asyncio.run(preflight.check_network(runner.docker, config.sandbox, runner))
        _print_checks(f"network {config.sandbox.network}", net)
        for c in net.checks:
            if c.ok and c.name == "direct_egress_blocked":
                typer.echo(f"    probe: {escape_terminal(c.detail)}")
            if c.ok and c.name == "gateway_inhibited":
                typer.echo(f"    examined: {escape_terminal(c.detail)}")
        reports.append(net)
    if not all(r.ok for r in reports):
        raise typer.Exit(1)
    if strict and any(r.warnings for r in reports):
        typer.echo("strict: warnings are failures", err=True)
        raise typer.Exit(1)


@sandbox_app.command("sweep")
def sandbox_sweep(ctx: typer.Context) -> None:
    """Remove every sandbox container labelled with this instance (normally done
    automatically at startup, before job leases are recovered)."""
    _refuse_root()
    from brandsentinel.sandbox.runner import DockerCli, SandboxError, SandboxRunner

    config = _load(ctx)
    docker = DockerCli(config.runtime.docker_host, config.runtime.docker_binary)
    try:
        # No image ID: this runner lists and removes containers, and cannot create one.
        removed = SandboxRunner(config.sandbox, docker).sweep_orphans()
    except SandboxError as e:
        typer.echo(escape_terminal(str(e)), err=True)
        raise typer.Exit(1) from e
    typer.echo(f"removed {removed} container(s) of instance {config.sandbox.instance}")


@sandbox_app.command("selftest")
def sandbox_selftest(
    ctx: typer.Context,
    role: Annotated[str, typer.Argument(help="Worker to test: media or browser.")],
) -> None:
    """Run a worker in a real sandbox container and check its gate (media: hashing,
    OCR, QR, bomb and format rejection, no network; browser: after the network
    check, Chromium's own sandbox, an unprivileged worker, and no direct route
    for a browser without a proxy). Exits 1 if any check fails."""
    _refuse_root()
    from brandsentinel.sandbox import preflight

    if role not in ("media", "browser"):
        typer.echo(f"unknown worker {escape_terminal(role)!s}; expected: media, browser", err=True)
        raise typer.Exit(2)
    config = _load(ctx)
    runner, report = asyncio.run(preflight.prepare_runtime(config))
    _print_checks("runtime", report)
    if runner is None:
        raise typer.Exit(1)
    if role == "media":
        from brandsentinel.sandbox.media_selftest import selftest

        checks = asyncio.run(selftest(runner, config.media))
    else:
        from brandsentinel.sandbox.browser_selftest import selftest

        checks = asyncio.run(selftest(runner, config.browser, config.sandbox))
    report = preflight.Report(checks=checks)
    _print_checks(f"{role} worker", report)
    for c in report.checks:
        if c.ok and c.detail:
            typer.echo(f"    {c.name}: {escape_terminal(c.detail)}")
    if not report.ok:
        raise typer.Exit(1)


# --- triage (M5) ----------------------------------------------------------------------

PriorityOpt = Annotated[
    list[str] | None, typer.Option("--priority", "-p", help="P1..P4 or no_action (repeatable).")
]
CategoryOpt = Annotated[list[str] | None, typer.Option("--category", help="Category (repeatable).")]
LabelOpt = Annotated[str | None, typer.Option(help="Context label, e.g. editorial_or_critical.")]
SourceOpt = Annotated[
    str | None, typer.Option(help="Discovery source: certstream, dnstwist, manual.")
]
StrengthOpt = Annotated[str | None, typer.Option(help="Match strength: strong or weak.")]
StatusOpt = Annotated[str | None, typer.Option(help="Case status, e.g. open.")]
SinceOpt = Annotated[str | None, typer.Option(help="Cases created on or after YYYY-MM-DD (UTC).")]
LimitOpt = Annotated[int | None, typer.Option(help="At most this many cases.")]


def _case_filter(priority, category, label, source, strength, status, since, limit):
    from brandsentinel.policy.scorer import CATEGORIES, NO_ACTION, PRIORITIES
    from brandsentinel.triage import CaseFilter

    bad = [x for x in priority or [] if x not in (*PRIORITIES, NO_ACTION)]
    bad += [x for x in category or [] if x not in CATEGORIES]
    if strength and strength not in ("strong", "weak"):
        bad.append(strength)
    if bad:
        typer.echo(f"unknown filter value(s): {escape_terminal(', '.join(bad))}", err=True)
        raise typer.Exit(2)
    since_ts = None
    if since:
        try:
            since_ts = datetime.strptime(since, "%Y-%m-%d").replace(tzinfo=UTC).timestamp()
        except ValueError as e:
            typer.echo("--since must be YYYY-MM-DD", err=True)
            raise typer.Exit(2) from e
    return CaseFilter(
        priority=tuple(priority or ()),
        category=tuple(category or ()),
        label=label,
        source=source,
        strength=strength,
        status=status,
        since=since_ts,
        limit=limit,
    )


@cases_app.command("list")
def cases_list(
    ctx: typer.Context,
    priority: PriorityOpt = None,
    category: CategoryOpt = None,
    label: LabelOpt = None,
    source: SourceOpt = None,
    strength: StrengthOpt = None,
    status: StatusOpt = None,
    since: SinceOpt = None,
    limit: LimitOpt = None,
) -> None:
    """List cases, highest priority first."""
    from brandsentinel.triage import list_cases

    f = _case_filter(priority, category, label, source, strength, status, since, limit)
    config = _load_for_store(ctx)
    store = _open_store(ctx, config)
    try:
        rows = list_cases(store.conn, f)
    finally:
        store.close()
    if not rows:
        typer.echo("no cases")
        return
    typer.echo(f"{'case':>6}  {'priority':<9} {'category':<22} {'score':>5}  host")
    for c in rows:
        tags = ", ".join([*c.labels, *(f"flag:{x}" for x in c.flags)])
        line = (
            f"{c.case_id:>6}  {c.priority or 'unscored':<9} {c.category or '-':<22}"
            f" {'' if c.score is None else c.score:>5}  {c.host}"
            f"  [{','.join(c.sources)}]" + (f"  {tags}" if tags else "")
        )
        typer.echo(escape_terminal(line))


@cases_app.command("show")
def cases_show(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(help="Case number.")],
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the scored bundle and policy result as JSON.")
    ] = False,
) -> None:
    """Show a case: priority, reasons with evidence, and the observed evidence."""
    from brandsentinel.triage import load_case
    from brandsentinel.triage.report import render_case_text

    config = _load_for_store(ctx)
    store = _open_store(ctx, config)
    try:
        report = load_case(store.conn, case_id)
    finally:
        store.close()
    if report is None:
        typer.echo(f"no case #{case_id}", err=True)
        raise typer.Exit(1)
    if as_json:
        doc = {
            "case_id": case_id,
            "bundle": report.bundle.model_dump(mode="json") if report.bundle else None,
            "policy_result": report.result.model_dump(mode="json") if report.result else None,
            "analyst_labels": report.analyst_labels,
            "render_requests": report.render_requests,
        }
        text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True)
    else:
        text = "\n".join(render_case_text(report))
    # split("\n"): separators such as U+2028 inside values must reach escape_terminal.
    for line in text.split("\n"):
        typer.echo(escape_terminal(line))


@cases_app.command("label")
def cases_label(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(help="Case number.")],
    question: Annotated[
        str | None, typer.Option(help="Decision question (see --help of the evaluation).")
    ] = None,
    value: Annotated[str | None, typer.Option(help="yes, no or unsure.")] = None,
    verdict: Annotated[
        str | None, typer.Option(help="Overall: abusive, suspicious, benign, unrelated, unsure.")
    ] = None,
    by: Annotated[str | None, typer.Option(help="Who is labelling.")] = None,
) -> None:
    """Record an analyst label (per question, or the overall verdict) for evaluation.
    Labels never change the policy decision."""
    from brandsentinel.triage import OVERALL, QUESTIONS, LabelError, record_label

    pairs = []
    if verdict:
        pairs.append((OVERALL, verdict))
    if question or value:
        if not (question and value):
            typer.echo("--question and --value go together", err=True)
            raise typer.Exit(2)
        pairs.append((question, value))
    if not pairs:
        typer.echo(f"give --verdict and/or --question/--value; questions: {', '.join(QUESTIONS)}")
        raise typer.Exit(2)
    config = _load_for_store(ctx)
    store = _open_store(ctx, config)
    try:
        for q, v in pairs:
            record_label(store.conn, case_id, q, v, labelled_by=by)
            typer.echo(escape_terminal(f"case #{case_id}: {q} = {v}"))
    except LabelError as e:
        typer.echo(escape_terminal(str(e)), err=True)
        raise typer.Exit(2) from e
    finally:
        store.close()


@cases_app.command("rescore")
def cases_rescore(
    ctx: typer.Context,
    case_ids: Annotated[list[int] | None, typer.Argument(help="Case numbers.")] = None,
    all_cases: Annotated[bool, typer.Option("--all", help="Every open case.")] = False,
    reextract: Annotated[
        bool,
        typer.Option(
            "--reextract",
            help="First re-run the extractors over each case's stored page (offline).",
        ),
    ] = False,
) -> None:
    """Rebuild each case's evidence bundle from stored facts and score it with the
    current registry and policy (for example after a policy or registry change).
    Nothing is fetched."""
    from brandsentinel.analysis import AnalysisContext
    from brandsentinel.pipeline.stages import reextract as reextract_case
    from brandsentinel.policy.scorer import CaseScorer

    config = _load_for_store(ctx)
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    policy, catalog = _check_analysis_config(config)
    if not case_ids and not all_cases:
        typer.echo("give case numbers or --all", err=True)
        raise typer.Exit(2)
    store = _open_store(ctx, config)
    try:
        scorer = CaseScorer(store.conn, registry, policy)
        ctx = AnalysisContext(scorer.lexicon, catalog)
        ids = case_ids or [
            r[0] for r in store.conn.execute("SELECT id FROM cases WHERE status = 'open'")
        ]
        failed = False
        for case_id in ids:
            try:  # one bad case must not stop the batch
                if reextract and not reextract_case(store, case_id, ctx, now=time.time()):
                    typer.echo(f"case #{case_id}: no stored page to re-extract")
                out = scorer.score(case_id)
            except Exception as e:
                failed = True
                msg = f"case #{case_id}: rescoring failed: {type(e).__name__}: {e}"
                typer.echo(escape_terminal(msg[:500]), err=True)
                continue
            if out is None:
                failed = True
                typer.echo(f"no case #{case_id}", err=True)
                continue
            state = "changed" if out.changed else "unchanged"
            typer.echo(
                f"case #{case_id}: {out.result.priority} {out.result.category}"
                f" score {out.result.score} ({state})"
            )
    finally:
        store.close()
    if failed:
        raise typer.Exit(1)


@app.command()
def report(
    ctx: typer.Context,
    case_ids: Annotated[list[int] | None, typer.Argument(help="Case numbers.")] = None,
    index: Annotated[bool, typer.Option("--index", help="Also write index.html.")] = False,
    out: Annotated[
        Path | None, typer.Option(help="Output directory (default: <data_dir>/reports).")
    ] = None,
) -> None:
    """Write self-contained HTML analyst reports (escaped, strict CSP, no live links)."""
    from brandsentinel.triage import CaseFilter, list_cases, load_case
    from brandsentinel.triage.report import render_case_html, render_index_html, write_private

    if not case_ids and not index:
        typer.echo("give case numbers and/or --index", err=True)
        raise typer.Exit(2)
    config = _load_for_store(ctx)
    out_dir = out or config.reports_dir
    store = _open_store(ctx, config)
    try:
        cases = list_cases(store.conn, CaseFilter())
        wanted = case_ids or ([c.case_id for c in cases] if index else [])
        missing = False
        for case_id in wanted:
            r = load_case(store.conn, case_id)
            if r is None:
                missing = True
                typer.echo(f"no case #{case_id}", err=True)
                continue
            path = write_private(out_dir / f"case-{case_id}.html", render_case_html(r))
            typer.echo(escape_terminal(str(path)))
        if index:
            path = write_private(out_dir / "index.html", render_index_html(cases, time.time()))
            typer.echo(escape_terminal(str(path)))
    finally:
        store.close()
    if missing:
        raise typer.Exit(1)


@export_app.command("csv")
def export_csv(
    ctx: typer.Context,
    out: Annotated[
        Path, typer.Option("--out", "-o", help="CSV file to write, or - for stdout.")
    ] = Path("-"),
    priority: PriorityOpt = None,
    category: CategoryOpt = None,
    label: LabelOpt = None,
    source: SourceOpt = None,
    strength: StrengthOpt = None,
    status: StatusOpt = None,
    since: SinceOpt = None,
    limit: LimitOpt = None,
) -> None:
    """Export cases as CSV (stable columns; formula triggers neutralized)."""
    from brandsentinel.triage import list_cases, load_case
    from brandsentinel.triage.export import to_csv
    from brandsentinel.triage.report import write_private

    f = _case_filter(priority, category, label, source, strength, status, since, limit)
    config = _load_for_store(ctx)
    store = _open_store(ctx, config)
    try:
        cases = list_cases(store.conn, f)
        # One case at a time: every bundle is not held in memory at once.
        text = to_csv(r for c in cases if (r := load_case(store.conn, c.case_id)) is not None)
    finally:
        store.close()
    if str(out) != "-":
        write_private(out, text)
        typer.echo(f"wrote {len(cases)} case(s) to {escape_terminal(str(out))}")
    elif sys.stdout.isatty():
        # A terminal shows control characters as visible escapes.
        for line in text.split("\r\n"):
            if line:
                typer.echo(escape_terminal(line))
    else:
        # Piped or redirected: the exact CSV, identical to --out (cells are already
        # sanitized at storage and formula-neutralized).
        sys.stdout.write(text)


def _check_analysis_config(config: Config):
    """Load the policy and payment catalog, or exit 2 with a readable error."""
    from brandsentinel.analysis.payment import CatalogError, ProviderCatalog
    from brandsentinel.policy.scorer import Policy, PolicyError

    try:
        return Policy.load(config.analysis.policy), ProviderCatalog.load(
            config.analysis.payment_providers
        )
    except (PolicyError, CatalogError) as e:
        typer.echo(escape_terminal(str(e)), err=True)
        raise typer.Exit(2) from e


def _overlay(config: Config) -> Path | None:
    """The lab registry overlay, only in lab mode."""
    return config.net.lab.registry_overlay if config.net.lab.enabled else None


def _load_registry(path: Path, overlay: Path | None = None) -> tuple[Registry, ValidationReport]:
    try:
        return load_registry(path, overlay)
    except RegistryError as e:
        for err in e.errors:
            typer.echo(f"error: {escape_terminal(err)}", err=True)
        raise typer.Exit(1) from e


@registry_app.command("validate")
def registry_validate(
    ctx: typer.Context,
    path: Annotated[Path | None, typer.Option(help="Registry file (default: config).")] = None,
    overlay: Annotated[
        Path | None, typer.Option(help="Also merge this overlay (e.g. registry/lab-overlay.yaml).")
    ] = None,
    legacy_dir: Annotated[
        Path, typer.Option(help="Check coverage of the legacy scripts' inputs.")
    ] = Path("legacy"),
) -> None:
    """Validate the registry and report counts by status and tier."""
    registry_file = path or _load(ctx).registry_path
    registry, report = _load_registry(registry_file, overlay)
    for warning in report.warnings:
        typer.echo(f"warning: {escape_terminal(warning)}")

    missing: list[str] = []
    if legacy_dir.is_dir():
        try:
            missing = missing_legacy(registry, read_legacy(legacy_dir))
        except LegacyImportError as e:
            missing = [str(e)]
        for item in missing:
            typer.echo(f"error: legacy input missing: {escape_terminal(item)}", err=True)
    else:
        typer.echo(f"legacy coverage not checked: {escape_terminal(str(legacy_dir))} not found")

    typer.echo(f"registry {escape_terminal(str(registry_file))}:")
    for section, counts in report.counts.items():
        detail = ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "none"
        typer.echo(f"  {section:<20} {detail}")
    if missing:
        raise typer.Exit(1)
    typer.echo("ok")


@registry_app.command("collect")
def registry_collect(
    ctx: typer.Context,
    brand: Annotated[
        list[str] | None, typer.Option("--brand", help="Only this brand id (repeatable).")
    ] = None,
) -> None:
    """Build the reference corpus from confirmed reference assets and pages
    (verified HTTPS on confirmed official domains only). Images are hashed in the
    media sandbox, which outside lab mode runs only under the dedicated account."""
    from brandsentinel.analysis.payment import ProviderCatalog
    from brandsentinel.pipeline.stages import build_network
    from brandsentinel.sandbox.media_client import MediaClient
    from brandsentinel.sandbox.preflight import hostile_content_runtime
    from brandsentinel.sandbox.runner import SandboxError
    from brandsentinel.visual.collector import Collector

    config = _load_for_store(ctx)
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    _check_analysis_config(config)
    unknown = sorted(set(brand or ()) - {b.id for b in registry.brands})
    if unknown:
        typer.echo(f"unknown brand(s): {escape_terminal(', '.join(unknown))}", err=True)
        raise typer.Exit(2)
    if not (config.sandbox.enabled and config.media.enabled):
        typer.echo("collection needs the media sandbox (sandbox.enabled, media.enabled)", err=True)
        raise typer.Exit(1)
    runner, report = asyncio.run(hostile_content_runtime(config))
    if runner is None:
        _print_checks("media sandbox", report)
        raise typer.Exit(1)
    browser = _reference_browser(config, runner)
    store = _open_store(ctx, config)
    try:
        _, fetcher = build_network(config)
        collector = Collector(
            store.conn,
            registry,
            fetcher,
            MediaClient(runner, config.media),
            config.media,
            config.registry_path.parent / "assets",
            providers=ProviderCatalog.load(config.analysis.payment_providers),
            browser=browser,
        )
        try:
            result = asyncio.run(collector.collect(brand))
        except SandboxError as e:
            typer.echo(f"media sandbox unavailable: {escape_terminal(str(e))}", err=True)
            raise typer.Exit(1) from e
    finally:
        store.close()
    for a in result.assets:
        why = f" ({a['why']})" if a.get("why") else ""
        typer.echo(escape_terminal(f"asset {a['id']} [{a['brand']}]: {a['result']}{why}"))
    for p in result.pages:
        why = f" ({p['why']})" if p.get("why") else ""
        typer.echo(escape_terminal(f"page {p['url']} [{p['brand']}]: {p['result']}{why}"))
    for i in result.images:
        typer.echo(escape_terminal(f"image {i['url']} ({i['kind']}): {i['result']} {i['why']}"))
    for o in result.observations:
        typer.echo(escape_terminal(f"candidate {o['kind']} [{o['brand']}]: {o['value']}"))
    typer.echo(
        f"corpus: {result.added} added, {result.unchanged} unchanged, {result.retired} retired;"
        f" {len(result.observations)} candidate observation(s) for review"
    )


def _reference_browser(config, runner):
    """The browser client for reference page screenshots, once the sandbox network
    check (with its direct-egress probe) passes; otherwise None, and said why."""
    from brandsentinel.sandbox.browser_client import build_browser_client

    if not config.browser.enabled:
        return None
    client, failed = asyncio.run(build_browser_client(runner, config))
    if client is None:
        for reason in failed:
            typer.echo(f"  network check: {escape_terminal(reason)}", err=True)
        typer.echo("reference screenshots skipped: the sandbox network check failed", err=True)
    return client


@registry_app.command("corpus")
def registry_corpus(ctx: typer.Context) -> None:
    """List the reference corpus as matching will use it, and any entry the
    current registry no longer vouches for."""
    from brandsentinel.visual.corpus import load_corpus

    config = _load_for_store(ctx)
    registry, _ = _load_registry(config.registry_path, _overlay(config))
    store = _open_store(ctx, config)
    try:
        corpus = load_corpus(store.conn, registry)
    finally:
        store.close()
    typer.echo(f"corpus {corpus.version}")
    for e in corpus.entries:
        typer.echo(
            escape_terminal(
                f"  #{e.id} {e.brand} {e.kind} {e.origin} {e.source} sha256 {e.sha256[:16]}"
                f" phash {e.phash} {e.width}x{e.height}"
            )
        )
    for rid, why in corpus.rejected:
        typer.echo(escape_terminal(f"  #{rid} NOT USED: {why}"))


@app.command()
def match(
    ctx: typer.Context,
    names: Annotated[list[str] | None, typer.Argument(help="Domain names to match.")] = None,
    file: Annotated[
        Path | None, typer.Option("--file", "-f", help="File with one name per line.")
    ] = None,
    registry: Annotated[Path | None, typer.Option(help="Registry file (default: config).")] = None,
) -> None:
    """Match names against the registry and print one JSON result per line."""
    if registry is not None:
        loaded, report = _load_registry(registry)
    else:
        config = _load(ctx)
        loaded, report = _load_registry(config.registry_path, _overlay(config))
    for warning in report.warnings:
        typer.echo(f"warning: {escape_terminal(warning)}", err=True)
    matcher = Matcher(loaded)
    inputs = list(names or [])
    if file is not None:
        try:
            inputs += [line.strip() for line in file.read_text(encoding="utf-8").splitlines()]
        except (OSError, UnicodeDecodeError) as e:
            typer.echo(f"error: cannot read {escape_terminal(str(file))}: {e}", err=True)
            raise typer.Exit(1) from e
    failed = False
    for name in filter(None, inputs):
        try:
            typer.echo(matcher.match(name).to_json())
        except InvalidName as e:
            failed = True
            typer.echo(f"invalid name {escape_terminal(name)!s}: {e}", err=True)
    if failed:
        raise typer.Exit(1)


def _register_planned(name: str, milestone: str, summary: str) -> None:
    def planned(args: Annotated[list[str] | None, typer.Argument(hidden=True)] = None) -> None:
        typer.echo(f"'{name}' is not implemented yet (planned for {milestone}).", err=True)
        raise typer.Exit(2)

    app.command(
        name=name,
        help=f"{summary} [planned: {milestone}]",
        context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
    )(planned)


for _name, (_milestone, _summary) in _PLANNED.items():
    _register_planned(_name, _milestone, _summary)
