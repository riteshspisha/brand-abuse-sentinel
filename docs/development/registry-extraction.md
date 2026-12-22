# Provisional registry extraction (development)

!!! warning "Development only"
    This tool is **development-tested code**. It has read real pages once, on 2026-12-20:
    the Isha home page and its official digital handles page. Running it with `--fetch`
    contacts a site, which needs the owner's approval for that run.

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
- Redirects are walked by the tool, one counted request each, at most 5 per page. The next
  address is checked against the named hosts and `robots.txt` **before** it is requested.
- One request at a time, at least 5 seconds apart, or the site's `Crawl-delay` when longer.
  A host that asks for more than 60 seconds is skipped.
- `robots.txt` is obeyed (RFC 9309: longest match, `*` and `$`). If it cannot be read, the
  host is skipped, because unknown is not permission.

By default it stores no page. `--keep DIR` saves the bytes received in a new directory, named
by their sha256, so a page can be read again without another request. Images are recorded by
URL and never downloaded.

## What it writes

A **new** registry file: the given registry plus entries with status `candidate`, each
citing its page, the time and the page's sha256. The given registry is never changed, an
existing output is never replaced, and the result is validated first.

| Found on the page | Goes to |
|---|---|
| links and JSON-LD `sameAs` to a social account | `accounts` |
| the page itself | `reference_pages` |
| icons, `og:image` and images whose file name, alt text or class says logo, on an official domain | `reference_assets` |
| images on other hosts | the report only |
| other domains the page links to | `linked_domains` in the report only: a link is not proof of a relationship |
| other hosts of the page's own domain | `own_hosts` in the report only |
| platform links that are not an account address, and links whose label names another account | `questionable_links` in the report |
| titles, site names, JSON-LD names | the report only: a new keyword changes matching, so a person decides |

The report is `<out>.report.json`. Nothing added can suppress a finding: that needs a
`confirmed` entry, and only the organization confirms one.

## Social accounts

`accounts` is a registry section with `platform`, `handle`, `url` and `brand`, beside the
usual status and provenance. The URL must be the canonical form that
`registry/accounts.py` builds, so one account has one entry. Share buttons, posts and
look-alike hosts are not accounts, and a misspelled platform host is reported, never
corrected. YouTube handles may be in any script (letters, marks and digits only). An
entry's `brand` is a **guess** from the keywords in its handle, else the page's brand, and
its provenance note says so. Accounts are an inventory: they take no part in matching,
do not change the registry digest, and nothing monitors impersonating accounts yet.

## What the registry enforces, and what it does not

| Distinction | Enforced by |
|---|---|
| Approved by the organization | status `confirmed`, refused without `verified_by` and `verified_at`. Only these can suppress, give relief or enter the image corpus |
| Claimed on an official page | status `candidate` with the page as source. Read by nothing that scores or matches a site |
| Known from the legacy scripts | status `legacy-unverified`. Seeds sweeps and labels a match; never suppresses |
| Authorized partner | `third_party` plus a `confirmed` `authorized_domain` relationship |
| Found by discovery | a case in a store. No code writes one into a registry |

Two gaps, harmless while accounts take no part in detection:

- A doubtful account looks like any other candidate in the file. The doubt is only in the
  extraction report and the reviewer's notes, as is the fact that `brand` is a guess (that
  one is also in the entry's provenance note).
- `verified_by` is free text, so the schema cannot tell a person from a script.

**Proposed, not built:** an optional `review` note on an account, with validation refusing
`confirmed` while the note is there. It is needed before accounts are used for detection.

## Keeping fetched pages

The run of 2026-12-20 used `--keep`, so the three responses it read (`robots.txt` and two
public pages) are stored outside the repository. **Proposed policy**, for the owner to
decide:

- Keep nothing by default; `--keep` only when the approval for that run says so.
- Kept bytes stay private to the operator (0700), outside the repository and any backup or
  snapshot, and are named by the sha256 the registry entries cite.
- Delete them once the organization has reviewed the entries, or after 90 days, whichever
  is first. The report, with its URLs, times and hashes, is kept.
- Deleting is a separate, recorded step that the owner approves. Nothing expires silently.

## Why not Scrapling

Evaluated on 2026-12-20: Scrapling 0.5.4, its `Selector` only, against the `selectolax`
parser the detection extractors already use.

- **Same result on real input.** Links, titles, JSON-LD, metadata, images and forms were
  identical on both Isha pages and on every lab and demo fixture. The accounts first missed
  were missed by our account rules, not by the parser.
- **Worse on hostile input.** Of 19 synthetic cases, 5 differed. `selectolax` follows the
  HTML5 rules browsers use. Scrapling parses with `lxml`, which lost a link below 5,000
  nested elements.
- **Adaptive selectors do not apply.** They find an element again after a site changes by
  picking the most similar one. This tool reads every link and uses no site-specific
  selector, and an official identity must not rest on a similarity guess. They also save
  page elements to a SQLite file, by default inside the installed package.
- **Cost.** Five direct dependencies, among them `lxml`, a second native parser for
  untrusted HTML. Its fetchers and browser modes are ruled out: they would bypass the
  hardened fetcher.

Reconsider it if a needed page requires a site-specific selector that keeps breaking. Both
Isha pages carry their content in the HTML, so no browser is needed for them. A page that
shows its content only after running scripts yields little; the report shows that as low
counts.

## Tests

`tests/unit/test_registry_extract.py` runs offline with a recording fake fetcher: which URLs
are requested and how far apart, each `robots.txt` refusal and failure, hosts outside the
registry, redirects, hostile links, and that the result is valid and suppresses nothing new.
