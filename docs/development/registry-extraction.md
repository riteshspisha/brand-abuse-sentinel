# Provisional registry extraction (development)

!!! warning "Development only"
    This tool is **development-tested code**. It has not been run against a real site, and
    running it with `--fetch` contacts one, which needs the owner's approval for that run.

`src/brandsentinel/registry/extract.py` reads a few official pages and proposes Brand
Registry entries from them. It exists because `registry collect` works only from
**confirmed** pages, and nothing can be confirmed before someone has collected what there is
to confirm.

```sh
python -m brandsentinel.registry.extract --registry registry/brands.yaml \
    --page isha-foundation=https://isha.sadhguru.org/ --out /abs/provisional.yaml
```

Without `--fetch` it prints the exact requests and stops. With it, it sends them.

## What it requests

- Only the pages named with `--page` (at most 12) and each host's `robots.txt`. Links are
  read and never followed.
- A page must be `https`, on port 443, on a domain the registry already lists as official.
  Every redirect must stay on a host of a named page.
- Through the hardened fetcher with **verified TLS**: GET only, no cookies, public addresses
  only, with its time and size limits.
- One request at a time, at least 5 seconds apart, or the site's `Crawl-delay` when longer.
  A host that asks for more than 60 seconds is skipped.
- `robots.txt` is obeyed (RFC 9309: longest match, `*` and `$`). If it cannot be read, the
  host is skipped, because unknown is not permission. A redirect into a disallowed path is
  discarded after the fact.

It stores no page. Images are recorded by URL and never downloaded.

## What it writes

A **new** registry file: the given registry plus entries with status `candidate`, each
citing its page, the time and the page's sha256. The given registry is never changed, an
existing output is never replaced, and the result is validated first.

| Found on the page | Goes to |
|---|---|
| links and JSON-LD `sameAs` to a social account | `accounts` |
| the page itself | `reference_pages` |
| icons, `og:image` and logo-like images on an official domain | `reference_assets` |
| images on other hosts | the report only |
| other domains the page links to | the report only: a link is not proof of a relationship |
| titles, site names, JSON-LD names | the report only: a new keyword changes matching, so a person decides |

The report is `<out>.report.json`. Nothing added can suppress a finding: that needs a
`confirmed` entry, and only the organization confirms one.

## Social accounts

`accounts` is a registry section with `platform`, `handle`, `url` and `brand`, beside the
usual status and provenance. The URL must be the canonical form that
`registry/accounts.py` builds, so one account has one entry. Share buttons, posts and
look-alike hosts are not accounts. Accounts are an inventory: they take no part in matching,
do not change the registry digest, and nothing monitors impersonating accounts yet.

## Why not Scrapling

The roadmap named Scrapling as the parser. The pages are already parsed by `selectolax`,
which the detection extractors use, and Scrapling's own value, its fetchers and browser
modes, is ruled out here. It would add a dependency and no capability, so it is not used.
A page that shows its content only after running scripts yields little; the report shows
that as low counts.

## Tests

`tests/unit/test_registry_extract.py` runs offline with a recording fake fetcher: which URLs
are requested and how far apart, each `robots.txt` refusal and failure, hosts outside the
registry, redirects, hostile links, and that the result is valid and suppresses nothing new.
