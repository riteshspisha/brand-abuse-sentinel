# Bounded lookalike sweep (development)

!!! warning "Development only"
    This is **development-tested code**. It has run once on real names, on
    2026-12-20: DNS only, 831 names, no site contacted. Running `sweep --plan` sends DNS queries, which needs the owner's approval for that run.

A normal `sweep` lets dnstwist permute a domain and resolve thousands of names. A bounded
sweep separates deciding from doing: the exact names are written to a file first, a person
approves the file by its sha256, and the sweep queries those names and no others.

## 1. Make the plan (offline)

```sh
python -m brandsentinel.discovery.sweep_plan --registry /abs/registry.yaml \
    --seed sadhguru.org --out /abs/plan.json
```

The same inputs give the same bytes. Each seed must be a sweep target in the registry (a
`confirmed` or `legacy-unverified` official domain). The names are the seed's label with:

| Technique | Example for `sadhguru.org` |
|---|---|
| another suffix (22 of them) | `sadhguru.yoga` |
| a word from `registry/dictionaries/brand-words.dict` | `sadhguru-donate.com` |
| one typing error, by dnstwist's rules: omission, transposition, repetition, vowel swap, hyphenation | `sadhgru.org` |
| one look-alike letter | `sabhguru.com` |
| an IDN homograph: one accented letter, or the whole label in Cyrillic | `xn--adhguru-cpb.com` |

A name is kept only if the matcher ties the name alone to a brand, and never if it is on a
registry domain. A plan holds at most 1,500 names.

## 2. Run the approved plan

```sh
brandsentinel -c /abs/config.yaml sweep --plan /abs/plan.json --plan-sha256 HEX
```

Before the store is opened or a name is queried it refuses: another sha256, a plan made from
a different registry file, a name the registry rules no longer call a lookalike, and lab mode.

Queries go one at a time, at least `interval_seconds` apart, to the resolver in `net.dns`.
Each name gets one NS query; a delegated name also gets A and AAAA. No site is contacted and
there is no WHOIS or RDAP in this step. Control lookups come first: the seeds must resolve,
and an invented name under every suffix must not. If a control fails, nothing is recorded.

| Answer | Recorded as |
|---|---|
| NS records | **registered**: one case, one enrichment job. Existing is not evidence of abuse |
| NXDOMAIN | **absent**: not in DNS. It may still be registered without a delegation |
| timeout, SERVFAIL, no NS record | **unresolved**: listed in the run with its reason. The run is `partial`, never `ok` |

Ten failed lookups in a row stop the sweep; the rest are counted as not checked. If more
names are registered than the plan's `max_registered`, the run is `too_large`, the names are
kept in the run row and **no case is opened**.

## 3. Look at chosen names

A plain `run` would work through every open case. To look at some of them, a person approves a
scope file, and one run does exactly that:

```sh
brandsentinel -c /abs/config.yaml run --no-certstream --no-dnstwist \
    --scope /abs/scope.json --scope-sha256 HEX
```

The scope (`pipeline/scope.py`) lists at most 15 names: `sites` get DNS, RDAP and one page
request; `registration_only` names get DNS and RDAP and never a fetch job. It also holds the
budgets and the sha256 of the configuration, registry and policy files, and is refused if any
of them changed. The configuration must have no sandbox, media, browser, rechecks or retries.

| Enforced | How |
|---|---|
| Other cases do not run | jobs are claimed by case, and the handler checks the stored name again |
| Other hosts are not contacted | each hop is checked against the exact names before DNS. `www.` is another host. The refused redirect is recorded |
| RDAP stays on the approved names | the request must be `https` and about an approved name, redirects included |
| DNS stays on the approved names | those names and the RDAP servers in use, nothing else |
| Budgets are hard | page requests, TLS handshakes to sites, RDAP requests and DNS queries are counted before they are made |
| One attempt | each case must be waiting for its first and only attempt, so a second run is refused |

The certificate is taken from the page request's handshake, not from a connection of its own.
`netguard` and the fetcher work as always under this. The site's `robots.txt` is not read: one
page is requested per case, links are not followed, and a suspect site could otherwise hide
itself by asking not to be looked at.

### The first scoped run

One approved run on 2026-12-20 looked at 15 names within every budget and left the other 35
jobs alone. No case is confirmed as abuse. It also showed where the scores mislead:

- A web filter on the local network answered for four sites, and its page was scored as the
  site's own (`benign_related`). Those sites are unknown. Run this from an unfiltered network.
- A "domain for sale" page that names the brand scores as impersonation, up to P1.
- An unrelated business that uses the same words as a brand scores as impersonation.
- "Not an official site of" is not recognized as a disclaimer.

## Tests

`tests/unit/test_sweep_plan.py` runs offline with a recording fake lookup: which names are
queried and how far apart, each refusal, failed controls, unresolved names, the stop after
repeated failures, and the cap.
`tests/integration/test_scope.py` runs scoped enrichment against the local harness: other
jobs, off-scope and private redirects, each budget, altered files and a second run.
