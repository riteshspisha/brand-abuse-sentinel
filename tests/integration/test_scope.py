"""A scoped run touches only the approved names: jobs, requests, DNS and budgets."""

import asyncio
import hashlib
import json

import pytest
from tests.conftest import build_matcher
from tests.security.harness import (
    TEST_NET,
    harness_context,
    harness_resolver,
    rdap_bootstrap,
)
from typer.testing import CliRunner

from brandsentinel.cli import app
from brandsentinel.config import Config
from brandsentinel.discovery.submit import submit
from brandsentinel.net.netguard import PolicyViolation, parse_url
from brandsentinel.pipeline import scope as S
from brandsentinel.registry.model import Registry
from brandsentinel.store import open_store

SITE, REG, OTHER = "sadhguru.co", "innerengineering.yoga", "sadhguru.com"
LIMITS = {
    "site_requests": 96, "site_requests_each": 8, "tls_handshakes": 24,
    "tls_handshakes_each": 2, "rdap_requests": 64, "dns_queries": 480,
}  # fmt: skip


def make_scope(sites=(SITE,), registration_only=(REG,), **limits):
    zero = "0" * 64
    return S.Scope(
        format="enrich-scope/1", sites=list(sites), registration_only=list(registration_only),
        limits={**LIMITS, **limits}, config_sha256=zero, registry_sha256=zero, policy_sha256=zero,
    )  # fmt: skip


SETTINGS = {
    "jobs": {"max_attempts": 1}, "sandbox": {"enabled": False}, "media": {"enabled": False},
    "browser": {"enabled": False}, "scheduling": {"recheck_after_days": []},
    "fetch": {"max_addresses_tried": 1, "max_redirects": 3, "total_timeout_seconds": 5},
    "net": {"dns": {"timeout_seconds": 0.5, "lifetime_seconds": 1.0}},
}  # fmt: skip


class Env:
    def __init__(self, tmp_path, harness, registry_data):
        self.h = harness
        self.store = open_store(Config(data_dir=tmp_path / "data", **SETTINGS))
        self.registry = Registry.model_validate(registry_data)
        self.matcher = build_matcher(registry_data)
        for n in (SITE, REG, OTHER, "www." + SITE, "evil.example"):
            harness.dns.set(n, A=["127.77.0.1"])
        harness.recorder.requests.clear()
        self.before = dict(harness.dns.counts) if hasattr(harness.dns, "counts") else {}

    def url(self, path, host=SITE, port=None, scheme="http"):
        return f"{scheme}://{host}:{port or self.h.http.port}{path}"

    def add(self, name, path="/ok", **kw):
        return submit(self.store, self.matcher, self.url(path, name, **kw)).case_id

    def run(self, scope):
        stages = S.build(
            self.store, self.registry, scope,
            resolver=harness_resolver(self.h, timeout_seconds=0.5, lifetime_seconds=1.0),
            guard={"test_networks": [TEST_NET], "allowed_ports": self.h.ports},
            verify_context=harness_context(self.h), site_context=harness_context(self.h),
            bootstrap=rdap_bootstrap_for(self.h),
        )  # fmt: skip
        asyncio.run(S.run_scope(self.store, stages))
        return stages.gate

    def pages(self):
        return [p for _, p, _ in self.h.recorder.requests if not p.startswith("/rdap/")]

    def facts(self, case, name):
        return [
            json.loads(r[0])
            for r in self.store.conn.execute(
                "SELECT value_json FROM facts WHERE case_id = ? AND name = ?", (case, name)
            )
        ]

    def jobs(self, case):
        sql = (
            "SELECT stage, status, attempts FROM jobs"
            " WHERE json_extract(payload_json, '$.case_id') = ? ORDER BY id"
        )
        return [tuple(r) for r in self.store.conn.execute(sql, (case,))]


def rdap_bootstrap_for(h):
    base = rdap_bootstrap(h)["services"][0][1]
    return {"services": [[["co", "yoga", "com"], base]]}


@pytest.fixture
def env(tmp_path, harness, registry_data):
    e = Env(tmp_path, harness, registry_data)
    yield e
    e.store.close()


def test_only_approved_cases_run_and_registration_only_gets_no_page_request(env):
    site, reg, other = env.add(SITE), env.add(REG, "/never"), env.add(OTHER, "/other")
    asked = env.h.dns.count(OTHER, "A")
    gate = env.run(make_scope())
    assert env.pages() == ["/ok"]
    hosts = {d["Host"].split(":")[0] for _, p, d in env.h.recorder.requests if p == "/ok"}
    assert hosts == {SITE}
    assert env.jobs(site) == [("enrich", "done", 1), ("fetch", "done", 1)]
    assert env.jobs(reg) == [("enrich", "done", 1)]  # no fetch job exists to run later
    assert env.jobs(other) == [("enrich", "pending", 0)]
    assert env.h.dns.count(OTHER, "A") == asked
    assert env.facts(reg, "dns_records") and not env.facts(reg, "http_fetch")
    assert not env.facts(other, "dns_records")
    rdap = [p for _, p, _ in env.h.recorder.requests if p.startswith("/rdap/")]
    assert sorted(rdap) == [f"/rdap/domain/{REG}", f"/rdap/domain/{SITE}"]
    scored = {r[0] for r in env.store.conn.execute("SELECT case_id FROM scores")}
    assert scored == {site, reg}
    assert gate.totals()["site"] == 1 and gate.totals()["rdap"] == 2


@pytest.mark.parametrize("target", ["www." + SITE, OTHER, "evil.example"])
def test_an_off_scope_redirect_is_recorded_but_neither_resolved_nor_followed(env, target):
    to = env.url("/stolen", target)
    case = env.add(SITE, f"/redirect?to={to}")
    env.add(REG)
    asked = env.h.dns.count(target, "A")
    env.run(make_scope())
    assert env.h.dns.count(target, "A") == asked
    assert not any(p == "/stolen" for p in env.pages())
    (fetch,) = env.facts(case, "http_fetch")
    assert (fetch["outcome"], fetch["error"]["kind"]) == ("redirect_limit", "out_of_scope")
    assert fetch["hops"][0]["location"] == to
    result = json.loads(env.store.conn.execute(
        "SELECT result_json FROM scores WHERE case_id = ?", (case,)).fetchone()[0])  # fmt: skip
    assert "blocked_redirect" not in {r["rule"] for r in result["reasons"]}


def test_private_addresses_and_rebinding_stay_refused(env):
    env.h.dns.set(SITE, A=["10.0.0.5"])
    case = env.add(SITE)
    env.add(REG)
    env.run(make_scope())
    (fetch,) = env.facts(case, "http_fetch")
    assert (fetch["outcome"], fetch["error"]["kind"]) == ("blocked", "blocked_address")
    assert env.pages() == []


def test_a_redirect_to_a_private_address_literal_is_refused(env):
    case = env.add(SITE, "/redirect?to=http://169.254.169.254/latest")
    env.add(REG)
    env.run(make_scope())
    (fetch,) = env.facts(case, "http_fetch")
    assert fetch["error"]["kind"] == "out_of_scope" and len(fetch["hops"]) == 1


def test_the_request_budget_is_enforced_before_the_request(env):
    case = env.add(SITE, "/chain/3")
    env.add(REG)
    gate = env.run(make_scope(site_requests_each=2))
    assert env.pages() == ["/chain/3", "/chain/2"]
    (fetch,) = env.facts(case, "http_fetch")
    assert fetch["error"]["kind"] == "scope_budget_spent"
    assert gate.refused["site budget"] == 1


def test_the_dns_budget_is_hard_and_leaves_a_visible_failure(env):
    case = env.add(SITE)
    env.add(REG)
    total = lambda: sum(env.h.dns.count(n, t) for n in (SITE, REG)  # noqa: E731
                        for t in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"))  # fmt: skip
    before = total()
    gate = env.run(make_scope(dns_queries=5))
    assert gate.totals()["dns"] == 5 and total() - before <= 5
    assert env.facts(case, "http_fetch")[0]["outcome"] == "dns_error"
    assert env.pages() == []


def test_handshakes_are_counted_and_the_certificate_comes_from_the_page_request(env):
    env.h.dns.set(SITE, A=["127.77.0.2"])  # a self-signed certificate: verified try, then not
    case = env.add(SITE, "/ok", port=env.h.selfsigned.port, scheme="https")
    env.add(REG)
    gate = env.run(make_scope())
    assert gate.totals()["tls"] == 2
    (cert,) = env.facts(case, "tls_certificate")
    assert cert["certificate"]["sha256"] == hashlib.sha256(
        env.h.cert_der["selfsigned"]).hexdigest()  # fmt: skip
    assert cert["verification_passes"] is False and cert["verification_error"]


def test_the_handshake_budget_stops_the_second_handshake(env):
    env.h.dns.set(SITE, A=["127.77.0.2"])
    case = env.add(SITE, "/ok", port=env.h.selfsigned.port, scheme="https")
    env.add(REG)
    gate = env.run(make_scope(tls_handshakes_each=1))
    assert gate.totals()["tls"] == 1 and gate.refused["tls budget"] == 1
    assert env.pages() == [] and env.facts(case, "http_fetch")[0]["outcome"] == "tls_error"


def test_a_denial_is_recorded_and_not_retried(env):
    case = env.add(SITE, "/status/403")
    env.add(REG)
    env.run(make_scope())
    assert env.pages() == ["/status/403"]
    assert env.facts(case, "http_fetch")[0]["status"] == 403


def test_a_second_run_is_refused(env):
    env.add(SITE), env.add(REG)
    env.run(make_scope())
    env.h.recorder.requests.clear()
    with pytest.raises(S.ScopeError, match="first and only attempt"):
        env.run(make_scope())
    assert env.h.recorder.requests == []


def test_a_handler_refuses_a_job_outside_the_scope_even_if_it_is_claimed(env):
    env.add(OTHER), env.add(SITE), env.add(REG)
    stages = S.build(env.store, env.registry, make_scope())
    while job := env.store.jobs.claim("enrich", "t", 60):
        if job.payload["name"] == OTHER:
            with pytest.raises(S.ScopeError, match="out of scope"):
                asyncio.run(stages.enrich(job))
        elif job.payload["name"] == REG:
            with pytest.raises(S.ScopeError, match="out of scope"):
                asyncio.run(stages.fetch(job))
    assert stages.gate.totals() == {"site": 0, "tls": 0, "rdap": 0, "dns": 0}


def test_a_missing_case_refuses_the_whole_run(env):
    env.add(SITE)
    with pytest.raises(S.ScopeError, match="0 open cases"):
        env.run(make_scope())
    assert env.h.recorder.requests == []


@pytest.mark.parametrize(
    "url",
    [
        "https://rdap.example/domain/evil.com",
        "https://rdap.example/domain/" + SITE + "?x=1",
        "http://rdap.example/domain/" + SITE,
        "https://127.0.0.1/domain/" + SITE,
        "https://www." + SITE + "/domain/" + SITE,
        "https://rdap.example/entity/" + SITE,
        "https://data.iana.org/other.json",
    ],
)
def test_rdap_requests_outside_the_scope_are_refused(url):
    gate = S.Gate(make_scope(), bootstrap_url="https://data.iana.org/rdap/dns.json")
    with pytest.raises(PolicyViolation, match="out_of_scope"):
        gate.rdap(parse_url(url, allowed_ports=[80, 443]))
    assert gate.totals()["rdap"] == 0


def test_the_scope_cannot_exceed_what_was_approved():
    for bad in ({"tls_handshakes": 25}, {"dns_queries": 481}, {"rdap_requests": 65},
                {"site_requests": 97}):  # fmt: skip
        with pytest.raises(ValueError):
            make_scope(**bad)
    with pytest.raises(ValueError):
        make_scope(sites=[f"a{i}.com" for i in range(16)], registration_only=[])
    for name in ("www." + SITE, "Sadhguru.co", "10.0.0.1", REG):
        with pytest.raises(ValueError):
            make_scope(sites=[name])


def test_the_cli_refuses_altered_files_before_the_store_exists(tmp_path):
    import yaml
    from tests.conftest import REGISTRY_PATH, REPO

    policy = REPO / "config" / "policy.yaml"
    conf, path = tmp_path / "c.yaml", tmp_path / "s.json"
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()  # noqa: E731

    def attempt(digest=None, pin=True, **changes):
        data = {"data_dir": str(tmp_path / "data"), "runtime": {"allow_developer_account": True},
                **SETTINGS, **changes}  # fmt: skip
        conf.write_text(yaml.safe_dump(data))
        pins = {"config_sha256": sha(conf) if pin else "1" * 64,
                "registry_sha256": sha(REGISTRY_PATH), "policy_sha256": sha(policy)}  # fmt: skip
        path.write_text(json.dumps({**make_scope().model_dump(), **pins}))
        args = ["-c", str(conf), "run", "--no-certstream", "--no-dnstwist", "--scope", str(path)]
        return CliRunner().invoke(app, [*args, "--scope-sha256", digest or sha(path)])

    for result, why in (
        (attempt(digest="0" * 64), "the scope is not the approved one"),
        (attempt(pin=False), "configuration file is not the approved one"),
        (attempt(media={"enabled": True}), "does not fit a scoped run: media"),
        (attempt(jobs={"max_attempts": 3}), "retries"),
        (attempt(scheduling={"recheck_after_days": [1]}), "rechecks"),
    ):
        assert result.exit_code == 2 and why in result.output, result.output
    assert not (tmp_path / "data").exists()
    # Approved files, but a store without the cases: refused, and nothing was requested.
    result = attempt()
    assert result.exit_code == 2 and "0 open cases" in result.output, result.output
    assert '"site": 0' in result.output


def test_a_dns_query_for_any_other_name_never_reaches_the_resolver():
    class Inner:
        def __init__(self):
            self.asked = []

        async def resolve(self, host, rdtype, search):
            self.asked.append(host)

    gate, inner = S.Gate(make_scope()), Inner()
    resolver = S.ScopedResolver(inner, gate)
    for name in (OTHER, "www." + SITE, "rdap.example"):
        with pytest.raises(S._BudgetSpent):
            asyncio.run(resolver.resolve(name, "A"))
    gate.rdap(parse_url(f"https://rdap.example/domain/{SITE}", allowed_ports=[443]))
    for name in (SITE, REG, "rdap.example"):
        asyncio.run(resolver.resolve(name, "A"))
    assert inner.asked == [SITE, REG, "rdap.example"] and gate.totals()["dns"] == 3
