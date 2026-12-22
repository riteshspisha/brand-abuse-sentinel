"""The Overview: every number equals the store's, groups stay distinct, zero is zero."""

from __future__ import annotations

import json
import time

import pytest
import yaml
from tests.detection_support import REPO, lab_registry
from tests.unit.dashboard.snapshot_support import provenance
from tests.unit.dashboard.test_dashboard_render import PAYLOADS, check, opened, visible

from brandsentinel.dashboard import export as X
from brandsentinel.dashboard import overview as O
from brandsentinel.dashboard import render as R
from brandsentinel.dashboard.views import queue_view

PROV = [{"source": "t", "recorded_by": "t", "recorded_at": "2026-12-20"}]
CONFIRMED = [PROV[0] | {"verified_by": "t", "verified_at": "2026-12-20"}]


def publish(conn, root, registry_path=None):
    prov = provenance()
    if registry_path:
        prov = X.provenance(REPO / "config" / "policy.yaml", registry_path, None)
    return X.publish(root, conn, mode="development", prov=prov)


def overview(root, brand=""):
    with opened(root) as snap:
        base = O.build(snap, queue_view(snap))
        return O.select(base, brand, created_at=snap.manifest.created_at)


def health_text(root):
    """Sweeps, sources and gaps moved from the Overview to Coverage & Health."""
    from brandsentinel.dashboard import insight, pages

    with opened(root) as snap:
        q = queue_view(snap)
        found = insight.build(snap)
        p = pages.build(snap, q, O.build(snap, q, found), found)
        return visible(R.render_health(p.health, q.info))


def submit(store, *names):
    from brandsentinel.discovery.submit import submit as sub
    from brandsentinel.matching.matcher import Matcher

    return [sub(store, Matcher(lab_registry()), f"http://{n}/").case_id for n in names]


def registry_file(tmp_path, **sections):
    data = yaml.safe_load((REPO / "registry" / "lab-overlay.yaml").read_text(encoding="utf-8"))
    for key, items in sections.items():
        data[key] = [*(data.get(key) or []), *items]
    path = tmp_path / "registry.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_every_count_equals_the_store(published):
    store, ids, _unscored, root, _ = published
    o = overview(root)
    sql = lambda q: store.conn.execute(q).fetchone()[0]  # noqa: E731
    assert o.total == sql("SELECT COUNT(*) FROM cases") == len(ids) + 1
    assert o.names_total == sql("SELECT COUNT(*) FROM candidates")
    assert sum(n for *_, n in o.relations) == o.total
    external = [f for f in o.facts if f.relation == "external"]
    for code, _, _, n in o.priorities:
        stored = {
            r[0] for r in store.conn.execute("SELECT id FROM cases WHERE priority=?", (code,))
        }
        assert n == len(stored & {f.case_id for f in external}), code
    assert o.unscored == 1 and o.unreadable == 0
    by_source = dict(store.conn.execute(
        "SELECT source, COUNT(*) FROM candidate_sources GROUP BY source"))  # fmt: skip
    assert {s.source: s.candidates for s in o.sources} == by_source


def test_an_empty_store_shows_zero_and_says_so(store, snap_root):
    publish(store.conn, snap_root)
    o = overview(snap_root)
    assert o.total == 0 and all(n == 0 for *_, n in o.priorities)
    assert all(d.count == 0 and d.bar == "" for d in o.trend) and len(o.trend) == O.TREND_DAYS
    text = visible(R.render_overview(o))
    assert "No external discovery has a priority in this snapshot." in text
    assert "Coverage &amp; Health" in R.render_overview(o)
    assert "No discovery source has recorded anything in this store." in health_text(snap_root)
    assert o.brands  # the registry is shown before anything is found


def test_the_four_trust_groups_stay_distinct(store, snap_root, tmp_path):
    def domain(name, status, kind="official", suppresses=False):
        return {"name": name, "brand": "lumina-foundation", "status": status, "kind": kind,
                "suppresses": suppresses, "provenance": CONFIRMED}  # fmt: skip

    path = registry_file(
        tmp_path,
        domains=[
            domain("official-lumina.com", "confirmed"), domain("maybe-lumina.com", "candidate"),
            domain("partner-lumina.com", "confirmed", "third_party"),
            domain("old-lumina.com", "rejected"),
        ],
    )  # fmt: skip
    names = {
        "www.official-lumina.com": "official", "shop.maybe-lumina.com": "unverified",
        "partner-lumina.com": "partner",
        # Another tenant of a partner's platform, a rejected entry and lookalikes are external.
        "other.partner-lumina.com": "external", "old-lumina.com": "external",
        "official-lumina.com.evil.com": "external", "xofficial-lumina.com": "external",
    }  # fmt: skip
    ids = dict(zip(submit(store, *names), names.values(), strict=True))
    publish(store.conn, snap_root, path)
    o = overview(snap_root)
    assert {f.case_id: f.relation for f in o.facts} == ids
    assert [n for *_, n in o.relations] == [4, 1, 1, 1]
    assert o.unscored == 4  # the headline counts cover external discoveries only


def test_the_ranking_holds_only_external_scored_cases_in_engine_order(seeded, snap_root, tmp_path):
    store, *_ = seeded
    publish(store.conn, snap_root)
    before = overview(snap_root)
    assert before.top and all(r.priority != "No action" for r in before.top)
    scores = [int(r.score) for r in before.top if r.priority == before.top[0].priority]
    assert scores == sorted(scores, reverse=True)
    # The same case leaves the ranking once its domain is a registry domain.
    host = store.conn.execute(
        "SELECT k.registrable_domain FROM cases c JOIN candidates k ON k.id = c.candidate_id"
        " WHERE c.id = ?", (before.top[0].case_id,),
    ).fetchone()[0]  # fmt: skip
    path = registry_file(
        tmp_path,
        domains=[
            {"name": host, "brand": "lumina-foundation", "status": "candidate", "provenance": PROV}
        ],
    )
    publish(store.conn, snap_root, path)
    after = overview(snap_root)
    assert before.top[0].case_id not in {r.case_id for r in after.top}
    assert after.total == before.total  # still counted, in its own group


def test_one_brand_narrows_cases_and_entries(published):
    *_, root, _ = published
    everything, one = overview(root), overview(root, "lumina-foundation")
    assert 0 < one.total <= everything.total
    assert {i.brand for i in one.identities} == {"lumina-foundation"}
    row = next(b for b in everything.brands if b.id == "lumina-foundation")
    assert row.cases == one.total
    none = overview(root, "save-rivers")
    assert none.total == sum("save-rivers" in f.brands for f in everything.facts)


def test_registry_accounts_and_references_are_listed_with_their_source(store, snap_root, tmp_path):
    entry = {"brand": "lumina-foundation", "status": "candidate",
             "provenance": [PROV[0] | {"source": "https://lumina.example.org/h"}]}  # fmt: skip
    path = registry_file(
        tmp_path,
        accounts=[entry | {"platform": "x", "handle": "lumina", "url": "https://x.com/lumina"}],
        reference_assets=[
            entry | {"id": "a1", "kind": "logo", "url": "https://lumina.example.org/l.png"}
        ],
    )
    publish(store.conn, snap_root, path)
    o = overview(snap_root)
    (account,) = [i for i in o.identities if i.kind == "Social account"]
    assert account.detail == "x: lumina" and account.status == "candidate"
    assert account.source == "hxxps://lumina.example[.]org/h"
    row = next(b for b in o.brands if b.id == "lumina-foundation")
    assert (row.accounts, row.accounts_confirmed, row.references) >= (1, 0, 1)


def test_discovery_counts_and_times_are_exported_but_never_error_text(store, snap_root):
    now = time.time()
    run = (
        "INSERT INTO discovery_runs (source, target, started_at, finished_at, status, detail_json)"
    )
    for started, status, detail in (
        (now - 900, "ok", {"registered": 9, "new_count": 9}),
        (now - 60, "timeout", {"registered": "x<b>", "new_count": True, "error": "SECRET-ERR"}),
    ):
        store.conn.execute(
            run + " VALUES ('dnstwist', 'lumina.test', ?, ?, ?, ?)",
            (started, started + 5, status, json.dumps(detail)),
        )
    store.conn.execute(
        "INSERT INTO coverage_gaps (source, started_at, ended_at, reason, detail_json)"
        " VALUES ('certstream', ?, NULL, 'SECRET-WHY', '{}')", (now - 7200,),
    )  # fmt: skip
    store.conn.execute(
        "INSERT INTO source_state VALUES ('certstream', ?, ?)",
        (json.dumps({"last_message_at": now - 7200, "x": "SECRET-STATE"}), now),
    )
    final = publish(store.conn, snap_root)
    assert b"SECRET" not in (final / "store.sqlite").read_bytes()
    o = overview(snap_root)
    (target,) = o.targets  # the latest sweep only
    assert (target.status, target.registered, target.new) == (
        "timeout", "not recorded", "not recorded",
    )  # fmt: skip
    (gap,) = o.gaps
    assert gap.ended is None and gap.length.startswith("2 h")
    feed = {s.source: s for s in o.sources}["certstream"]
    assert feed.candidates == 0 and feed.last_message.datetime
    assert "still open at the snapshot" in health_text(snap_root)


def test_the_trend_counts_cases_by_first_seen_day(store, snap_root):
    ids = submit(store, "a-lumina.com", "b-lumina.com", "c-lumina.com")
    now = time.time()
    for case_id, age in zip(ids, (0, 0, 3), strict=True):
        store.conn.execute(
            "UPDATE candidates SET first_seen = ? WHERE id ="
            " (SELECT candidate_id FROM cases WHERE id = ?)", (now - age * 86400, case_id),
        )  # fmt: skip
    X.publish(snap_root, store.conn, mode="development", prov=provenance(), now=now)
    o = overview(snap_root)
    assert [d.count for d in o.trend][-4:] == [1, 0, 0, 2]
    assert len(o.trend[-1].bar) == O.BAR_CELLS and len(o.trend[-4].bar) == O.BAR_CELLS // 2


@pytest.mark.parametrize("payload", PAYLOADS)
def test_hostile_stored_values_are_inert_on_the_overview(store, snap_root, payload):
    submit(store, "x-lumina.com")
    publish(store.conn, snap_root)
    with opened(snap_root) as snap:
        queue = queue_view(snap)
        prov = provenance()
        shape = check(R.render_overview(O.select(O.build(snap, queue), "", created_at=1.8e9))).shape
    row = ("domain", "lumina-foundation", payload, payload, payload, 0, payload, payload)
    rows = tuple(row if r[0] == "domain" else r for r in prov.registry_rows)
    hostile_brand = ("brand", payload, payload, payload, "candidate", 0, payload, payload)
    store.conn.execute("UPDATE candidate_sources SET source = ?", (payload,))
    import dataclasses

    X.publish(snap_root, store.conn, mode="development",
              prov=dataclasses.replace(prov, registry_rows=(*rows, hostile_brand)))  # fmt: skip
    with opened(snap_root) as snap:
        base = O.build(snap, queue_view(snap))
    assert payload not in base.brand_ids  # an id outside the id alphabet never reaches a link
    html = R.render_overview(O.select(base, "", created_at=1.8e9))
    hostile = [t for t in check(html).shape if t[0] not in ("br", "/")]
    plain = [t for t in shape if t[0] not in ("br", "/")]
    assert {t[0] for t in hostile} <= {t[0] for t in plain}


def test_an_invalid_registry_file_refuses_the_export(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nbrands: nope\n")
    with pytest.raises(X.ExportError) as e:
        X.provenance(REPO / "config" / "policy.yaml", bad, None)
    assert (e.value.code, e.value.exit_code) == ("export_registry_invalid", 52)


def test_a_lookalike_that_only_exists_is_not_counted_as_impersonation(published):
    store, *_, root, _ = published
    o = overview(root)
    external = [f for f in o.facts if f.relation == "external" and f.state == "scored"]
    assert sum(n for *_, n in o.stages) == len(external)
    for f in external:
        bundle, result = (
            json.loads(v)
            for v in store.conn.execute(
                "SELECT s.bundle_json, s.result_json FROM cases c JOIN scores s"
                " ON s.id = c.score_id WHERE c.id = ?", (f.case_id,),
            ).fetchone()
        )  # fmt: skip
        if f.row.verdict != "abusive":
            assert (f.stage == "abuse") == any(r["kind"] == "abuse" for r in result["reasons"])
            if f.stage != "abuse":
                assert (f.stage == "page") == bool(bundle["http"]["body_sha256"])
    assert "A similar name is not a finding." in visible(R.render_overview(o))


@pytest.mark.parametrize(
    "body,abuse,verdict,stage",
    [
        (None, 0, None, "name"), ("ab", 0, None, "page"), ("ab", 50, None, "abuse"),
        ("ab", 50, "benign", "abuse"), (None, 0, "abusive", "confirmed"),
    ],
)  # fmt: skip
def test_evidence_stages(body, abuse, verdict, stage):
    assert O._stage(body, abuse, verdict) == stage


def test_sweep_details_and_discovery_context_keep_only_checked_values(published):
    store, ids, _, root, _ = published
    now = time.time()
    store.conn.execute(
        "INSERT INTO discovery_runs (source, target, started_at, finished_at, status, detail_json)"
        " VALUES ('dnstwist', 'lumina.test', ?, ?, 'partial', ?)",
        (now - 60, now - 50, json.dumps({
            "registered": 2, "permutations": 40, "absent": 30, "not_checked": 6,
            "unresolved": {"luminx.test": "servfail", "<b>x</b>": "SECRET-1",
                           "lumiina.test": "SECRET message with spaces"},
            "error": "SECRET-2",
        })),
    )  # fmt: skip
    cand = store.conn.execute("SELECT candidate_id FROM cases WHERE id = ?", (ids[1],)).fetchone()
    store.conn.execute(
        "INSERT INTO discovery_events VALUES ('ev-hostile', 'dnstwist', 'x.test', ?,"
        " 'candidate', ?, ?, ?, ?)",
        (now, cand[0],
         json.dumps({"hits": [{"type": "keyword", "brand": "lumina", "note": "SECRET-3"}]}),
         json.dumps({"target": "lumina.test", "fuzzer": "SECRET 4 spaces",
                     "dns": {"dns_ns": ["ns1.example.net", "<script>"],
                             "dns_a": ["203.0.113.9", "999.1.1.1"]},
                     "raw": "SECRET-5"}),
         now),
    )  # fmt: skip
    final = publish(store.conn, root)
    assert b"SECRET" not in (final / "store.sqlite").read_bytes()
    with opened(root) as snap:
        unresolved = dict(snap.conn.execute("SELECT name, reason FROM unresolved_names"))
        target, method, hits, dns = snap.conn.execute(
            "SELECT target, method, hits_json, dns_json FROM case_discovery WHERE case_id = ?",
            (ids[1],),
        ).fetchone()
        checked = snap.conn.execute(
            "SELECT checked, absent, not_checked FROM discovery_targets"
            " WHERE target = 'lumina.test'"
        ).fetchone()
    assert unresolved == {"luminx.test": "servfail", "lumiina.test": "reason not shown"}
    assert (target, method) == ("lumina.test", None)
    assert json.loads(hits) == [{"type": "keyword", "brand": "lumina"}]
    assert json.loads(dns) == {"ns": ["ns1.example.net"], "a": ["203.0.113.9"]}
    assert tuple(checked) == (40, 30, 6)
