# Residual findings: verified Ubuntu snapshot copy (B7 U13)

Accepted limits after a full-depth review (2026-12-04). The image's APT step reads a
verified local copy of exactly the files of the pinned snapshot that the build needs
([Ubuntu package snapshot](../runbooks/sandbox.md#ubuntu-package-snapshot)). The trust root,
the pinned versions and APT's own checks are unchanged. What the copy does not do:

- **Docker builds have used it only on the developer's host.** Two integrated builds passed on
  scratch daemons (2026-12-17 and 2026-12-18; merged in #40). Before them, the Dockerfile step was tested with a stubbed
  `apt-get` in the unit suite, and against real APT (apt 2.8.3, Ubuntu 24.04.5 base) on a
  scratch root with no network. Real APT's list-file names for a `file:` source, its
  fallbacks (by-hash to plain path, `.xz` to `.gz`) under `--error-on=any`, and the effect
  of phased updates on candidate selection are confirmed by those runs and the two
  builds, for this snapshot and base image only.
- **The `--print-uris` check is defence in depth.** It passes when APT prints nothing to
  fetch. It is meaningful only because real APT prints `file:` pool URIs, which the
  scratch-root runs showed. The copy is the only source either way.
- **The copy stays in the `COPY dist/` layer** (about 39 MB). The APT step deletes it from
  the filesystem, but the legacy builder has no build-time mount, so the bytes remain in
  that layer of the image archive.
- **The cache directory is the operator's.** `stage` verifies it, then copies and hashes
  each copy, and the Dockerfile checks the staged copy once more, so a change between the
  checks fails the build. The cache is not protected against its owner. Its integrity
  matters only for availability: APT and the pinned lock refuse other bytes.
- **`verify --keyring` needs a good signature by the pinned fingerprint as the primary
  key.** A future signature by a subkey would be refused until the tool is changed.
- **`fetch` is bounded per request, not overall.** Each request has a time limit and a
  speed floor but no size cap. A run makes at most one attempt per source per missing
  file. Two concurrent runs on one cache share partial files; the hash check still
  refuses wrong bytes. A partial download is kept only for content-addressed files, and is
  cut back to what was held when a source fails.
- **A refresh resolves the closure by hand.** A new snapshot needs its index files
  downloaded by hand, the closure resolved offline with APT, `derive`, and a reviewed
  commit that pins the new lock.
- **`fetch` contacts third parties.** It reaches the official Ubuntu hosts directly with
  curl (HTTPS only, no redirects, no configuration file or caller environment), not through
  `net/netguard.py`. These are build inputs from the trusted archive whose bytes are
  checked against the lock, not untrusted suspect hosts (section 3, invariant 1). Running
  it is an approved network action, like any build-input download.
