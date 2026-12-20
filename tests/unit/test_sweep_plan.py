"""The bounded sweep: only approved names are queried, and unknown is never absent."""

import asyncio
import hashlib
import json

import pytest
import yaml
from tests.conftest import REGISTRY_PATH
from typer.testing import CliRunner

from brandsentinel.cli import app
from brandsentinel.discovery import sweep_plan as S
from brandsentinel.discovery.dnstwist_runner import DnstwistRunner
from brandsentinel.matching.matcher import Matcher
from brandsentinel.pipeline import health
from brandsentinel.registry.loader import load_registry

SEED = "sadhguru.org"
NX = {"status": "nxdomain", "values": []}


def ok(*values):
    return {"status": "ok", "values": list(values)}


@pytest.fixture(scope="module")
def plan():
    return S.generate(REGISTRY_PATH, [SEED], words=["donate"], max_registered=3)


class FakeLookup:
    """Answers from a table; everything else is NXDOMAIN. Records queries and pauses."""

    def __init__(self, answers=None):
        self.answers = {(SEED, "NS"): ok("ns1.example."), **(answers or {})}
        self.queries = []
        self.pauses = []

    async def __call__(self, name, rdtype):
        self.queries.append((name, rdtype))
        return self.answers.get((name, rdtype), NX)

    async def sleep(self, seconds):
        self.pauses.append(seconds)


def sweep(store, plan, lookup):
    registry, _ = load_registry(REGISTRY_PATH)
    runner = DnstwistRunner(store, Matcher(registry), registry, store.config)
    return asyncio.run(runner.sweep_plan(plan, lookup, sleep=lookup.sleep))


def detail(store):
    row = store.conn.execute("SELECT status, detail_json FROM discovery_runs").fetchone()
    return row["status"], json.loads(row["detail_json"])


def cases(store):
    return store.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]


def test_the_plan_is_deterministic_and_holds_only_lookalikes(plan):
    assert plan == S.generate(REGISTRY_PATH, [SEED], words=["donate"], max_registered=3)
    registry, _ = load_registry(REGISTRY_PATH)
    matcher = Matcher(registry)
    names = {n.name: n.technique for s in plan.seeds for n in s.names}
    assert all(matcher.match(n).candidate for n in names)
    assert not names.keys() & {d.name for d in registry.domains}
    assert names["sadhguru.yoga"] == "tld-swap"
    assert names["sadhguru-donate.com"] == "brand-word"
    assert names["sadhgru.org"] == "omission"
    assert {"tld-swap", "brand-word", "homoglyph", "idn-homograph"} <= set(names.values())


def test_a_seed_must_be_a_registry_sweep_target():
    with pytest.raises(S.PlanError, match="not a sweep target"):
        S.generate(REGISTRY_PATH, ["example.com"], words=[])


def test_exactly_the_planned_names_are_queried_one_paced_query_at_a_time(store, plan):
    name = plan.seeds[0].names[0].name
    timeout = {"status": "timeout", "values": []}
    lookup = FakeLookup(
        {
            (name, "NS"): ok("ns1.x."),
            (name, "A"): ok("203.0.113.7"),
            (name, "AAAA"): timeout,
        }
    )
    (r,) = sweep(store, plan, lookup)
    planned = [SEED, *plan.controls, *(n.name for n in plan.seeds[0].names)]
    assert [n for n, t in lookup.queries if t == "NS"] == planned
    assert [q for q in lookup.queries if q[1] != "NS"] == [(name, "A"), (name, "AAAA")]
    assert lookup.pauses == [plan.interval_seconds] * (len(lookup.queries) - 1)
    assert len(lookup.queries) <= plan.max_queries
    assert (r.status, r.registered, cases(store)) == ("ok", 1, 1)
    event = json.loads(
        store.conn.execute("SELECT context_json FROM discovery_events").fetchone()[0]
    )
    assert (event["target"], event["fuzzer"]) == (SEED, "tld-swap")
    assert event["dns"]["dns_a"] == ["203.0.113.7"]
    assert "dns_aaaa" not in event["dns"]  # the lookup failed: unknown, not empty


def test_a_failed_lookup_is_unresolved_not_absent_and_opens_no_case(store, plan):
    first, second, third = (n.name for n in plan.seeds[0].names[:3])
    lookup = FakeLookup(
        {
            (first, "NS"): {"status": "timeout", "values": []},
            (second, "NS"): {"status": "servfail", "values": []},
            (third, "NS"): {"status": "no_answer", "values": []},
        }
    )
    (r,) = sweep(store, plan, lookup)
    status, d = detail(store)
    assert r.status == status == "partial" and cases(store) == 0
    assert r.error == "3 names unresolved"
    assert d["unresolved"] == {first: "timeout", second: "servfail", third: "no_answer"}
    assert d["absent"] == len(plan.seeds[0].names) - 3


@pytest.mark.parametrize("broken", ["seed", "control"])
def test_a_failed_control_stops_before_any_candidate(store, plan, broken):
    answers = (
        {(SEED, "NS"): {"status": "timeout", "values": []}}
        if broken == "seed"
        else {(plan.controls[-1], "NS"): ok("wildcard.example.")}
    )
    lookup = FakeLookup(answers)
    (r,) = sweep(store, plan, lookup)
    assert r.status == "error" and "control failed" in r.error
    assert not {n for n, _ in lookup.queries} & {n.name for n in plan.seeds[0].names}
    assert cases(store) == 0


def test_repeated_failures_stop_the_sweep_and_the_rest_is_not_checked(store, plan):
    names = [n.name for n in plan.seeds[0].names]
    lookup = FakeLookup({(n, "NS"): {"status": "timeout", "values": []} for n in names})
    (r,) = sweep(store, plan, lookup)
    _, d = detail(store)
    assert r.status == "partial" and "in a row" in r.error
    assert len(d["unresolved"]) == S.MAX_CONSECUTIVE_FAILURES
    assert d["not_checked"] == len(names) - S.MAX_CONSECUTIVE_FAILURES


def test_over_the_cap_no_case_is_opened_and_the_names_are_kept(store, plan):
    names = sorted(n.name for n in plan.seeds[0].names[: plan.max_registered + 1])
    lookup = FakeLookup({(n, "NS"): ok("ns1.x.") for n in names})
    (r,) = sweep(store, plan, lookup)
    status, d = detail(store)
    assert r.status == status == "too_large" and d["registered_domains"] == names
    assert cases(store) == 0
    assert store.conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0


def test_an_interrupted_sweep_records_no_case_and_does_not_stay_running(store, plan):
    class Interrupted(FakeLookup):
        async def __call__(self, name, rdtype):
            if len(self.queries) > len(plan.controls) + 5:
                raise asyncio.CancelledError
            return await super().__call__(name, rdtype)

    with pytest.raises(asyncio.CancelledError):
        sweep(store, plan, Interrupted())
    assert detail(store)[0] == "error" and cases(store) == 0
    (s,) = health.collect(store, store.config, 1e10).sweeps
    assert "interrupted" in s.error


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["seeds"][0]["names"].append({"name": "Evil.com", "technique": "x"}),
        lambda d: d["seeds"][0]["names"].append({"name": "www.evil.com", "technique": "x"}),
        lambda d: d["seeds"][0]["names"].append({"name": "10.0.0.1", "technique": "x"}),
        lambda d: d["seeds"][0]["names"].append(d["seeds"][0]["names"][0]),
        lambda d: d["seeds"][0]["names"].append({"name": "sadhguru.zip", "technique": "x"}),
        lambda d: d.update(interval_seconds=0),
        lambda d: d.update(extra=1),
    ],
)
def test_a_malformed_plan_is_refused(tmp_path, plan, change):
    data = plan.model_dump()
    change(data)
    path = tmp_path / "p.json"
    path.write_text(json.dumps(data))
    with pytest.raises(S.PlanError, match="invalid plan"):
        S.load_plan(path, hashlib.sha256(path.read_bytes()).hexdigest())


def cli_sweep(tmp_path, plan, *, sha=None, registry=None, **config):
    path = tmp_path / "p.json"
    path.write_text(plan.model_dump_json())
    conf = tmp_path / "c.yaml"
    conf.write_text(
        yaml.safe_dump(
            {
                "data_dir": str(tmp_path / "data"),
                "registry_path": str(registry or REGISTRY_PATH),
                **config,
            }
        )
    )
    sha = sha or hashlib.sha256(path.read_bytes()).hexdigest()
    args = ["-c", str(conf), "sweep", "--plan", str(path), "--plan-sha256", sha]
    return CliRunner().invoke(app, args)


def test_the_cli_refuses_before_the_store_exists(tmp_path, plan):
    other = tmp_path / "other.yaml"
    other.write_text(REGISTRY_PATH.read_text() + "\n# changed\n")
    seed = plan.seeds[0]
    foreign = plan.model_copy(
        update={
            "seeds": [
                seed.model_copy(
                    update={"names": [S.PlannedName(name="unrelated.com", technique="x")]}
                )
            ]
        }
    )
    off = {"certstream": {"enabled": False}, "dnstwist": {"enabled": False}}
    for result, why in (
        (cli_sweep(tmp_path, plan, sha="0" * 64), "not the approved one"),
        (cli_sweep(tmp_path, plan, registry=other), "different registry"),
        (cli_sweep(tmp_path, foreign), "not a lookalike"),
        (cli_sweep(tmp_path, plan, discovery=off, net={"lab": {"enabled": True}}), "lab mode"),
    ):
        assert result.exit_code == 2 and why in result.output, result.output
    assert not (tmp_path / "data").exists()
    lone = CliRunner().invoke(app, ["sweep", "--plan", "p.json"])
    assert lone.exit_code == 2 and "--plan-sha256" in lone.output


def test_the_cli_runs_the_approved_plan(tmp_path, plan, monkeypatch):
    lookup = FakeLookup()

    async def query(_resolver, name, rdtype):
        return await lookup(name, rdtype)

    monkeypatch.setattr("brandsentinel.enrich.dns_records.query", query)
    fast = plan.model_copy(
        update={
            "interval_seconds": 0.1,
            "controls": [c for c in plan.controls if c.endswith(".com")],
            "seeds": [
                plan.seeds[0].model_copy(
                    update={"names": [n for n in plan.seeds[0].names if n.name == "sadhguru.com"]}
                )
            ],
        }
    )
    lookup.answers[("sadhguru.com", "NS")] = ok("ns1.x.")
    result = cli_sweep(tmp_path, fast)
    assert result.exit_code == 0, result.output
    assert f"{SEED}: ok, 1 permutations, 1 registered, 1 candidates" in result.output
