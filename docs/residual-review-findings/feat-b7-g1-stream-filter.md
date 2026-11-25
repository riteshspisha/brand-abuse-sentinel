# Residual findings: G1 stream filter (B7 U13a, 2026-11-25)

These are the accepted limits of `scripts/service-account/stream_filter.py`, the first step of U13 in the [B7 plan](../plans/2026-11-10-002-chore-b7-production-promotion-plan.md) ("The G1 stream filter", KTD12, invariant I-IMG).

**Status: development-tested offline only. Nothing calls the filter yet.**
- `load-image.sh` still runs `docker load` directly. Wiring the filter into it is later U13 work.
- No real daemon has received a filtered stream. The filter's acceptance condition needs U13's real-daemon acceptance test and U3's dry run on the release stream, so the filter is still a **proposed** control. Until it meets that condition, G1 does not start.
- Approval records, activation (G5), the image lock, rollback and Compose are not part of this step.

## What the filter does

- **Input and output.** It reads a `docker save <ID>` archive on stdin. It is the only writer to its child, `<docker> --host <host> load`, which it starts itself. Both the executable and the socket are absolute and named on the command line. The filter never looks `docker` up on `PATH` and passes the child no `DOCKER_*` variable. With `--dry-run` (U3), it validates the stream and starts no child at all.
- **The accepted archive** is the layout that U15 recorded for `docker save <ID>` on the containerd image store (DV1, DV8). Ten real archives from U15 are accepted:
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

## Review (2026-11-25)

A full-depth review (correctness, security, adversarial, reliability, testing, maintainability, standards) found no tar or JSON parser differential that reaches a name. It found these defects, all fixed with regression tests shown failing first:
- **Two signals in quick succession** escaped the handler, skipping the SIGKILL and the report. The child then read a clean end of input; `index.json` was still withheld. Fixing it exposed two further gaps, also fixed:
  - CPython refuses to re-register a pending signal as ignored ("ignored due to race condition");
  - a signal delivered to an output-reader thread left the main thread blocked in its read.
- **No bound while streaming.** The timeout covered only the load after the end of input.
- **Untrusted JSON keys reached the report unescaped** in one error path, and an unexpected exception exited with an unnamed code and no report.
- **Weak tests.** Some tests could not observe what they claimed, and some branches had none: early end of archive, device numbers, the escaping of child output, trailer size caps.

## Residual limits

- **The release image is not in the evidence.** DV1 and DV8 recorded only single-layer `FROM scratch` images. Their configuration has `created`, `architecture`, `os`, `rootfs`, `history` (`created`, `comment`) and `config.Labels`.
  - The sandbox image's configuration also has `User`, `Env`, `Cmd` and `WorkingDir`, and history entries with `created_by` and `empty_layer`. M8's inspect output shows this.
  - The filter therefore **refuses the release stream today**: it fails closed. Widening the configuration schema needs the release stream's own DV8 record (U3) or an owner-reviewed probe, and an owner decision. The implementer may not add keys.
  - The same holds for any layer media type other than `tar+gzip`, any other member order, and any other header encoding.
- **Parser differential.** The filter's view of the stream (its own ustar parser and Python's `json`) and the daemon's (Go) could still differ on input this step did not foresee. The structural refusals narrow this:
  - exact ustar encoding; no PAX or GNU extensions; no prefix;
  - name bytes after the terminator refused;
  - exact-case JSON keys, with duplicates refused.

  Only the real-daemon test can show the daemon names nothing for each refusal class.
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
