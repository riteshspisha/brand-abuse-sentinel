# Residual findings: G1 stream filter (B7 U13a, 2026-11-25)

These are the accepted limits of `scripts/service-account/stream_filter.py`, the first step of U13 in the [B7 plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md) ("The G1 stream filter", KTD12, invariant I-IMG).

**Status: accepted on the developer's host and merged (#40, 2026-12-18); a proposed control until U3's dry run on the release stream.**
- `load-image.sh` now stages only through the filter (B7 U13b, not installed; see [its residual findings](feat-b7-image-gate.md)). The installed M8 loader still runs `docker load` directly.
- The previous version of the filter (before the schema reconciliation below) was run against a scratch developer daemon on 2026-11-27: all 106 cases passed, with exact image-record checks. The owner accepted that as development evidence for that version only. This version passed U13's real-daemon acceptance test on a scratch daemon on 2026-12-17: 114 of 114 cases as expected. The acceptance condition also needs U3's dry run on the release stream, so the filter is still a **proposed** control. Until it meets that condition, G1 does not start.
- Approval records, activation (G5), the image lock and rollback are U13b's; Compose is U13c's.

## What the filter does

- **Input and output.** It reads a `docker save <ID>` archive on stdin. It is the only writer to its child, `<docker> --host <host> load`, which it starts itself. Both the executable and the socket are absolute and named on the command line. The filter never looks `docker` up on `PATH` and passes the child no `DOCKER_*` variable. With `--dry-run` (U3), it validates the stream and starts no child at all.
- **The accepted archive** is the layout that U15 recorded for `docker save <ID>` on the containerd image store (DV1, DV8), with the metadata shapes of the representative sandbox-image build added by the owner on 2026-11-27 (see "Schema reconciliation"). Ten real archives from U15 are accepted:
  - ustar headers exactly as Go's `archive/tar` writes them: plain octal fields, a `%06o\0 ` checksum, no prefix, link or owner names;
  - the directories `blobs/` and `blobs/sha256/`, then the blobs, then `index.json`, `manifest.json` and `oci-layout`, in that order;
  - two zero blocks, then the end of the input.
- **Refused before the offending member is forwarded:**
  - member types other than file and directory: links, devices, FIFOs, PAX (local or global), GNU long names, GNU sparse;
  - other paths, duplicate members (a second `index.json` included), and members out of order;
  - other header encodings, and non-zero padding;
  - unknown JSON keys in exact case. Go's decoder matches keys case-insensitively, so an exact-case allowlist with no unknown keys leaves it nothing to fold;
  - any `annotations`, which covers both name routes DV8 found;
  - non-empty `RepoTags`, and a `repositories` member;
  - a nested index or a second manifest;
  - a configuration label whose key is a name annotation key;
  - a value of the wrong type in the configuration's `config` object or a history entry. Each allowed key has exactly one type: `Cmd` and `Env` are lists of strings, `User`, `WorkingDir`, `created`, `comment` and `created_by` are strings, `empty_layer` is a boolean, and `Labels` maps strings to strings;
  - a layer media type other than exactly `application/vnd.oci.image.layer.v1.tar+gzip` or `application/vnd.docker.image.rootfs.diff.tar.gzip`. The configuration, manifest and index media types are unchanged, one value each;
  - duplicate JSON keys, non-standard constants, a byte-order mark, lone surrogates, and nesting too deep to parse;
  - size caps: a JSON blob over 1 MiB, the metadata members, 4096 members, 16 GiB of input.
- **Identity.** The expected ID is the digest of the single manifest that `index.json` names (U15 constraint 1). The blobs present must be exactly that manifest, its configuration and its layers, at the declared sizes. `manifest.json` must mirror them. Every blob's sha256 must equal its name.
- **Refusal is never a clean end of stream** (U15 constraint 3, DV3):
  - `index.json` and every member after it are withheld until the whole archive, including the end-of-archive marker, has been read and validated. DV8 found `index.json` to be the only member the daemon reads names from, so a refusal at any point, including at the last member, leaves the daemon a stream without one;
  - each layer's final chunk is withheld until its digest matches, so a digest refusal leaves the member short;
  - on refusal, failure, a signal (TERM, INT, HUP) or the `--timeout` deadline, the filter sends the child SIGKILL before ending its stdin, so a handled exit never ends the stream cleanly;
  - the first signal ends the run, and later signals are held off until cleanup and the report are done. Signals are blocked while the child and its output readers start, so none can arrive before the child is recorded or be taken by a reader thread;
  - the child is also set to receive SIGKILL if the filter itself dies. If the filter is killed outright, the kernel closes the pipe before that signal arrives, so the child may see an end of input. Only the withholding above keeps a name out in that case.
- **Pass.** The filter forwards the archive byte for byte (the hash of its input equals the hash of its output). The child exits 0, and its standard output is exactly `Loaded image ID: <expected ID>`, on one line.
- **Timeout.** `--timeout` (default one hour, at most seven days) bounds the whole run, streaming included. A stalled input, or a load that stops reading or never finishes, is killed when it expires.
- **Report and exit codes.** The filter prints one JSON line. Untrusted text is escaped to printable ASCII at every raise site and again at the report boundary. Exit codes: 0 pass, 2 usage, 3 refused, 4 load failed or timed out, 5 interrupted, 6 any other error (named by its exception type). `index_sent` is false only if no byte of `index.json` was ever written to the child.

## Evidence

- **Tests.** `tests/unit/test_stream_filter.py` builds real archive bytes for every refusal class and starts an inert stub in place of `docker load`. A tripwire `docker` on `PATH` checks that no real one is ever run. Every refusal is checked from the filter's own byte count (nothing from `index.json` on was sent) and from the child's exit (SIGKILL). On 2026-11-25, under CPython 3.12.14, the file ran 185 passed, 0 failed, 0 skipped, and it had failed in full before the filter existed. The signal and timeout tests also passed 15 repeated runs, and a probe sending four signals back to back passed 180 runs.
- **U15 archives, offline, in dry run:**
  - the ten archives that `docker save` produced on the U15 daemon pass;
  - the seventeen crafted DV8 archives are refused, first on their `tarfile`-written headers;
  - with their headers re-encoded in DV1's format and their contents unchanged, the twelve route archives are still refused, each for its route.

  These results are recorded outside the repository.

## Schema reconciliation (2026-11-27)

A representative build of the sandbox image (the accepted filter commit, the actual Dockerfile, the legacy builder and the containerd image store) was characterized offline. The filter refused it in a dry run, first on its history entries. The characterization also found configuration keys and a layer media type the filter did not allow. Its exact metadata members were preserved. The owner then approved exactly these additions, and nothing else:
- in the configuration's `config` object: `Cmd` and `Env` (lists of strings), `User` and `WorkingDir` (strings), beside `Labels`;
- in history entries: `created_by` (string) and `empty_layer` (boolean), beside `created` and `comment`;
- as a layer media type: `application/vnd.docker.image.rootfs.diff.tar.gzip`, beside the OCI gzip type. The legacy builder writes its `COPY dir:` layer with the Docker type, so a manifest mixes both.

What did not change: every name refusal, the identity binding (manifest digest, config and layer descriptors, `diff_ids` count, `manifest.json` mirror), the size caps, member structure, withholding, and the kill on refusal. No new value is read as a name: DV8 found that only `index.json` descriptor annotations name an image. Name-like text in the new fields (an `Env` entry such as `io.containerd.image.name=...`, a `created_by` with a `LABEL` instruction) is accepted as plain text; whether a real daemon ignores it is a case in U13's real-daemon gate.

The filter does not check that the history entries without `empty_layer` match the layers in number. History is display metadata and is not a name route; no evidence or security reason supports the extra refusal.

**Tests.** `tests/unit/fixtures/g1_representative/` holds the build's configuration, manifest, `index.json` and `manifest.json`, byte for byte (each sha256 is checked). The archive itself was deleted under the authorized teardown, so the archive tests pair the verbatim configuration with seven small synthetic layers, in the build's media-type order. Each refusal test changes one thing from that accepted archive and checks the refusal's detail, so an earlier refusal cannot stand in for the control under test.

On 2026-11-27, under CPython 3.12.14, `uv run pytest tests/unit/test_stream_filter.py -q -p no:cacheprovider` ran:
- against the previous filter (commit `87fcba5`): 119 failed, 227 passed. All 28 positive representative tests failed; so did refusal tests whose control an earlier refusal had masked;
- against this change: 346 passed, 0 failed, 0 skipped.

The offline suite (`-m "not docker and not lab and not models"`) ran 3601 passed, with 1 skipped (the existing tesseract skip) and 119 deselected.

**Review (2026-11-27).** A full-depth review (correctness, security, adversarial, testing, maintainability, standards) found no defect in the filter change. The review probed Go's case-insensitive and Unicode-folding key matching, escaped and duplicate keys, invalid UTF-8, type confusion such as a boolean against an integer, and media-type variants. Every case was refused or decoded identically by both parsers. Tests added from the review:
- the allowed keys and their types must stay one table;
- fold spellings, case-variant pairs, escaped duplicates and invalid UTF-8;
- a duplicate `mediaType` key holding two approved values;
- a Docker-typed layer that is not gzip, or whose digest differs.

## Review (2026-11-25)

A full-depth review (correctness, security, adversarial, reliability, testing, maintainability, standards) found no tar or JSON parser differential that reaches a name. It found these defects, all fixed with regression tests shown failing first:
- **Two signals in quick succession** escaped the handler, skipping the SIGKILL and the report. The child then read a clean end of input; `index.json` was still withheld. Fixing it exposed two further gaps, also fixed:
  - CPython refuses to re-register a pending signal as ignored ("ignored due to race condition");
  - a signal delivered to an output-reader thread left the main thread blocked in its read.
- **No bound while streaming.** The timeout covered only the load after the end of input.
- **Untrusted JSON keys reached the report unescaped** in one error path, and an unexpected exception exited with an unnamed code and no report.
- **Weak tests.** Some tests could not observe what they claimed, and some branches had none: early end of archive, device numbers, the escaping of child output, trailer size caps.

## Residual limits

- **The release image is not in the evidence.** The schema now matches one representative build, not the release stream. U3 must still dry-run the filter on the release stream, and the release build may differ:
  - another builder (BuildKit) writes other shapes, for example attestation manifests in `index.json`. Those are refused, so the filter fails closed;
  - any other configuration key, layer media type, member order or header encoding is refused. Widening needs a recorded shape and an owner decision; the implementer may not add keys.
- **Accepting the archive is not trusting the image.** The filter decides only whether a load can name an image. The new fields include the container's command, environment and user, which the filter does not judge. Whether the image may run is for the G5 verification and U14's runtime enforcement.
- **Parser differential.** The filter's view of the stream (its own ustar parser and Python's `json`) and the daemon's (Go) could still differ on input this step did not foresee. The structural refusals narrow this:
  - exact ustar encoding; no PAX or GNU extensions; no prefix;
  - name bytes after the terminator refused;
  - exact-case JSON keys, with duplicates refused.

  The real-daemon test showed the daemon names nothing for each refusal class it covers (2026-12-17); it cannot cover input nobody foresaw.
- **Content the filter does not inspect.** Layers are checked by path, size, gzip magic and digest only. Their contents are never decompressed, and `diff_ids` are not verified against them. DV8 found no name route in layer content.
- **Configuration labels.** Labels with a name-annotation key are refused as defence in depth. DV8 did not probe labels as a name route.
- **A killed load can leave unnamed content blobs.** Their presence or absence is not a signal (U15 constraint 3).
- **The filter trusts its operator.** The expected ID must come from sealed records, and `--docker` and `--host` must name the account's executable and daemon. The filter checks their form only. Running it from the sealed kit with the M8 interpreter under `-I -B` is G1's procedure, not enforced here.
- **Parent-death signal.** The child's SIGKILL on the filter's death uses Linux `prctl(PR_SET_PDEATHSIG)` through `ctypes`. Even without it, a stream cut before the end never carries `index.json`.
- **After `index.json` is sent.** If the load then fails, times out or is interrupted (`index_sent: true`, exit 4, 5 or 6), the daemon may still have loaded the validated image by ID, without a name. A tar reader can stop at the end-of-archive blocks without waiting for the end of input. G1's procedure must treat any non-pass as "the image may be present by ID".
- **The docker CLI's own configuration.** The child gets no `DOCKER_*` variables, and `--host` overrides contexts. The CLI still reads the account's `~/.docker/config.json` through the password database. That is the account's own, same-trust input, but an empty `--config` directory for the child would remove it. That is not done here.
- **A signal before the handlers exist.** A signal during interpreter startup, before the filter installs its handlers, ends it with no report and the signal's own exit status. No child exists at that point.
- **Naming only.** A SIGALRM sent from outside is reported as `timeout`. In a dry run, a timeout is reported with the verdict `load_failed`.
- **Untested paths.** Two paths are shown by review and probes, not by tests: a signal while the child starts, and a closed standard output when the report is printed. A filter killed outright cannot be observed offline in the order "end of input, then SIGKILL".
