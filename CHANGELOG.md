# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) ·
Versioning: [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **The command lines and the files an operator names** (found by a fuzz of the arguments,
  2026-12-08; `tests/test_cli_file_errors.py`). `atelya-govern`, `atelya-attest` and
  `atelya-anchor`:
  - a path that cannot be read or written (a directory, a missing file or folder) for the
    op-log, a chain, a key file, a digest file, `--out` or `--ledger` ended in a Python
    traceback. Now: one message naming the path, exit status 1 as before;
  - `atelya-attest` and `atelya-anchor` ended in a traceback on a file with a line that is not
    JSON, bytes that are not UTF-8, or JSON lines that are not objects. Now: one message with
    the file and the line number, never the line (`amem_attest.NotJsonLines`; `verify` says
    TAMPER DETECTED). `atelya-attest root` on a file that is not a chain says so;
  - **`--out` (or `--ledger`) naming a file the command reads is refused** and nothing is
    written. Before, `attest <oplog> --out <oplog>`, `audit <oplog> --out <oplog>` and
    `export-digest <chain> --out <chain>` replaced their own input, and `atelya-anchor anchor
    <chain> --ledger <chain>` appended a checkpoint to the chain;
  - **`<data dir>/.erasure_key` given as the op-log is refused.** Before, every command that
    reads an op-log took the key's bytes for a torn last line and moved them to
    `.erasure_key.torn`, leaving a key file the HMACs could no longer be checked with;
  - a damaged `.erasure_key` (not 32 bytes) is one message (`ErasureKeyError`, a
    `RuntimeError` as before) and nothing is changed;
  - `atelya-govern attest --v2 --out F` with an F that is there and is not a chain (a text
    file, the erasure key) ended in a traceback whose message advised repairing F as an
    op-log. Now: one message naming F and the line, nothing written;
  - **On Python 3.10, an option value of `--` (as in `--key=--`) was read as no value.**
    3.10's argparse hands over an empty list for it (3.11 and later: the string). So
    `atelya-govern attest --key=--` wrote a chain **without the key** (SHA-256 where
    HMAC-SHA256 was asked for), `atelya-attest` and `atelya-anchor` ended in a traceback, and
    `--max-age-days=--` ended in a traceback. Now every version reads the string, and an
    option with a type gives the parser's usage error (`dashdash_values`);
  - `atelya-anchor latest --label L` for a label the ledger does not have printed a traceback
    instead of "no checkpoints for label";
  - `atelya-anchor --selftest` failed when `AMEM_ATTEST_KEY` was set: it now runs without the
    key variables of the environment and puts them back.

### Changed
- **An `action_decision` line is plain by its own id** (`amem_attest.unguessable`; owner decision
  of 2026-11-30). The event registry gives the type a line id (`"line_id": "call"`). Such a line
  gets a plain SHA-256 when its `call` is a uuid4 in hex, every record it names (`id`) is a
  uuid4, and it holds no content (only the registry's fields, a `reason` that is a reason
  code); it need not name a record. Keyed: a call that is missing or not a uuid4, also when
  the line names a uuid4 record; a record of 48 bits. So a store of uuid4 records and action
  decisions verifies without the key. Every other type is as before. `atelya-govern`'s audit
  events take their digest by the same rule.
- **Which attest v2 lines get a plain SHA-256** (`amem_attest.unguessable`; for 0.2.1). Before,
  the rule looked at `id` alone. Now both must hold: every field of the line that names a
  record (`id`, `a`, `b`, `holder`) is a uuid4 in hex, and there is at least one; and the event
  registry knows the line's type, with no content on a line of a type that carries none (only
  the registry's fields, a `reason` or `why` that is a reason code or an erasure HMAC). So a
  contradiction flag between two uuid4 records is plain, and a store of such records with
  flags verifies without the key. Keyed now, where the old rule gave a plain entry: a line that
  also names a 48-bit record (a `key_conflict` whose holder is an older record), a line of a
  type the registry does not know, a soft erase's forget line (its `reason` is the pattern).
  Existing chains still verify: an entry is checked as the kind it was written as.
  `atelya-govern`'s audit events take their digest by the same rule.

### Added
- **Audit events for the op-log lines `atelya-govern` writes** (atelya web3-features-spec W4):
  the forget lines of a soft erase or retention, purge markers and `release` each give one
  CloudEvents 1.0 object, to the JSON Lines file named by `AMEM_EMIT_FILE` and to the entry
  points of the group `atelya.emit_hooks`, the engine's sinks. Delivery is best-effort and
  happens after the op-log lock is released; a sink that fails is counted and never fails the
  command. With a sink active the command's result holds
  `"audit_events": {"delivered": n, "failed": n}`; without one nothing is built and no key is
  read or created. `amem_governance.audit_event` decides what may leave from the event
  registry (`EVENT_FIELDS`): record ids, reason codes, `src.trust` and `src.path`, HMACs;
  never text, a slot key, an erase pattern or a note. `tests/test_govern_emit.py`.

### Changed
- Wording only (no behaviour change): the attest v2 texts said every id atelya writes has
  48 bits. That holds for atelya 0.3.4 and earlier; an engine that gives new records a uuid4
  gets plain entries for the lines naming such a record by `id` (`amem_attest.unguessable`,
  unchanged). `ATTESTATION.md`, the docstrings of `amem_attest.py` and `amem_governance.py`.

### Added
- **`provenance <oplog> --id <rid>`** (atelya web3 goal spec B1): who wrote a record, when,
  through which channel, and what retired it, as JSON lines with no text: its add and
  updates (seq, ts, trust, path, the author as an HMAC with `<data_dir>/.erasure_key`), the
  records its keyed add retired, what retired it (an explicit supersede, or a later keyed
  add, which retires the holders of its key without a supersede line), key conflicts on
  either side, flags, quarantine, release and forget. Read-only: on a torn last line it
  refuses and names the repair command, and it never creates the key. A reason written as free text before 0.3.1 prints as null.
  `tests/test_govern_provenance.py`.
- **`verify-ots` names what an anchor does not cover**: when the chain has grown since the
  anchor, `NOT COVERED: seq A..B were attested after this anchor`, after both `VERIFIED`
  and `PENDING`.

### Changed
- **SIGPIPE is set by the command-line entry point, not by `main()`**: `amem_governance.main()`,
  `amem_attest.main()` and `amem_anchor.main()` no longer change the SIGPIPE disposition of the
  process that calls them. The console scripts (`atelya-govern`, `atelya-attest`,
  `atelya-anchor`) and `python <file>.py` enter through the new `cli()`, which sets it, so a
  command piped to `head` or `less` still ends quietly. Before, a longer-lived process that
  had called `main()` (a test runner, a server) kept the default disposition, and a later
  write to a closed pipe ended it without output. `tests/test_sigpipe_entry.py`.
- **`replay()`** runs through `_replay_iter()`, which `provenance` shares, so the same-key
  supersede rule exists once. No behaviour change.
- **README wording**: "guarantee" is no longer used; the section is now "What it does — and
  does not" (the claims rules of atelya's harness plan H3). No behaviour change.

### Added
- **`amem_governance.EVENT_FIELDS`**: the op-log event types and the fields each may
  carry (record events `add` and `update` carry text; every other event only ids,
  reason codes and HMACs). Identical to atelya's `amem/events.py`, whose lint compares
  the two and checks that every event type the code writes is listed.
- **Test-count manifest in CI** (`tests/expected_counts.json`, `tools/test_counts.py`):
  the test job runs the suite through `tools/test_counts.py run`, which records the
  passed and skipped counts, and checks them against the manifest; a `ci-summary` job
  needs every job and fails if a job uploaded no counts, a count changed without a
  manifest change, or any job did not succeed. `tools/test_counts.py` is byte-identical
  to atelya-internal's. CI now also runs on `feat/**` and `scratch/**` pushes.
- **Quarantine commands** for atelya's payment-content quarantine (atelya
  records below user trust whose text holds a wallet address are hidden from
  recall and logged as `{"op": "quarantine", "id", "reason":
  "payment_content"}`). `list-quarantine <oplog>` prints the ids still
  quarantined: ids only, never text. `release <oplog> --id <rid>` is the
  operator's decision to re-certify one record as user: it appends
  `{"op": "release", "id", "reason": "operator"}` (with `ts` and `v: 2`)
  under the op-log lock and bumps the purge epoch so running doors reload;
  an unknown or purged id writes nothing and exits 1. A hard purge removes
  both event types with the record (they name it in `id`).
- **OpenTimestamps anchoring of the v2 head** (ATTESTATION.md §9):
  `export-digest` (no extra), and with the new extra `atelya-attest[ots]`
  (opentimestamps 0.5.0, opentimestamps-client 0.8.0, Python 3.11+)
  `anchor-ots`, `upgrade-ots`, `verify-ots`. Only the 32-byte head is sent
  to calendars; every anchor states the last seq it covers; private mode
  refuses the network without `--allow-network`; `verify-ots` checks the
  Bitcoin attestation against your own bitcoind and exits 3 while pending.
- **Attest v2, a hash-only chain** (ATTESTATION.md §8). `attest --v2` writes
  one entry per op-log line, `{"v": 2, "seq", "line_sha256" | "line_hmac" +
  "keyed": true, "prev"}`, with no payload: a plain SHA-256 of the line's
  exact bytes when the line names its record by a uuid4 (122 random bits),
  else HMAC-SHA256 with `<data_dir>/.erasure_key` (atelya's ids have 48
  bits today, so its lines are keyed). Re-running it verifies, then appends.
  `verify-chain` reads v1 and v2; a v2 chain is checked against its op-log
  (`--oplog`) and the first problem is named (modified, reordered, inserted
  or missing line, a redaction naming a line still there or chained before
  it, a broken link, a missing key). A hard erase or retention with a v2
  chain at the default path verifies it, purges, and appends one redaction
  record per purged record; `--drop-attest` is not needed. v1 chains keep
  the refusal; `attest` without `--v2` will not overwrite a v2 chain. The
  standalone `amem_attest.py verify`/`root` point a v2 chain to
  `atelya-govern verify-chain`. Anchoring a v2 head is not implemented yet.
- **Op-log schema version 2.** Every event governance writes (soft and hard
  erase, retention) carries `ts`, an RFC 3339 UTC time with microseconds and
  a trailing `Z`, and `v: 2`, in place of `created_at`. A line without `v` is
  version 1. The readers (`audit`, `lineage`, `conflicts`, `summary`, `erase`,
  `retention`, `attest`) take a time from `created_at`, from an epoch `ts`
  (version 1) or from an RFC 3339 `ts` (version 2), in memory only; no old
  line is rewritten. The `audit` time column now also shows the time of
  version-1 events that carry an epoch `ts` (forget, supersede, flag).
- **A store written by a newer version is refused.** A line with `v` above 2,
  or a `v` that is not a positive integer, stops every reader above with an
  error naming the file, the line and the version found (or its JSON type),
  before anything is changed. `verify-chain` (a chain file) and
  `repair --quarantine-bad-lines` (which keeps every JSON object) do not
  apply it. `amem_attest.build_chain` refuses such an event too.
- `ts` is the authoritative time. The readers take `ts` first and `created_at`
  only when `ts` is missing or unreadable.
- `attest`: the entry `ts` of a version-2 event is the event's own `ts`.
  Version-1 entries are built exactly as before, so a chain rebuilt from an
  old op-log keeps its hashes and stays consistent with its anchors.

### Deprecated
- `created_at` on an `add` is deprecated but still written by atelya, the same
  instant as the event's `ts`, so that atelya-attest 0.2.0 keeps dating and
  retiring records written by atelya with schema 2. It will be removed only in
  the next major version, and only after atelya-attest 0.2.x is no longer
  supported.

### Fixed
- `audit` and `retention --max-age-days` crashed (TypeError) on an add whose
  `created_at` was a string; such an add now has no time, like a missing one.

## [0.2.0] — 2026-11-04

The changes below fix residue that a hard `erase` or hard `retention` left
behind. Before, a hard purge removed the record's own lines but could leave
its text, or values derived from it, elsewhere in the op-log: old
`key_conflict` events (an 80-character excerpt and no id), `flag` events
naming the record (kept by retention), old-format lines without an id
(matched but not removed), purge markers holding a plain SHA-256 of the
pattern, and `.vec` lines of ids the op-log no longer names. The details are
under Changed below. The attest hash chain has limits. It stores every
op-log event verbatim, so it holds the text of every record it covers. A
hard purge therefore refuses while `<oplog>.attest.jsonl` exists, and
`--drop-attest` deletes that file together with the history it recorded. A
chain written elsewhere with `--out` is neither checked nor cleaned. A chain
that stores only hashes and can be verified across purged positions is not
implemented. The tool rewrites only the op-log and its side files (`.torn`,
`.corrupt`, `.vec`); copies kept anywhere else are reached only by installed
post-purge hooks, or not at all.

### Changed
- **Hard purge removes every trace it can reach, by one rule for erase and
  retention.** Every event naming a purged id in `id`, `a`, `b` or `holder`
  goes (retention used to keep flags); old `key_conflict` events, which stored
  the first 80 characters of a text and no id, go when that excerpt is a
  prefix of a purged text; old-format `{"text": ...}` lines without an id are
  purgeable (they were matched but left in the file); `<oplog>.torn` and
  `<oplog>.corrupt` lines holding a purged text (a prefix of the `"text"`
  value, or a 20-character window, matched raw and JSON-escaped) go; and
  `.vec` lines of ids the op-log no longer names go.
- **Purge markers hold HMAC-SHA256 of the pattern** (`erasure:hmac-sha256:`)
  with `<data_dir>/.erasure_key` (32 bytes, mode 0600, created on first need,
  never deleted by erase or retention; back it up with the data directory,
  or existing HMACs can no longer be checked). A plain SHA-256 of a short or
  guessable pattern could be confirmed by hashing guesses. Existing
  `erasure:sha256:` markers are left as written. A marker for an id-less line
  names no id (its positional id would point at another line after the
  rewrite). On Windows the 0600 mode is not enforced (Windows keeps only the
  read-only bit of a POSIX mode): the key file relies on the ACL of the
  location that holds the data directory.
- **A hard purge refuses while `<oplog>.attest.jsonl` exists**, because the
  chain stores every event verbatim; `--drop-attest` deletes the chain file
  and proceeds. Chain files written elsewhere with `--out` are not checked.
  8 new tests, 2 changed (they pinned the plain-sha256 marker and retention
  keeping flags); suite: **93**.
- **Bad op-log lines are no longer skipped silently.** The op-log is the
  source of truth, so `read_log` (and every command built on it) now raises
  `OplogError` for a line that is not valid JSON or is JSON but not an
  object, naming the file and line number and the repair command; the
  message never contains the line. Before, invalid JSON was skipped and a
  non-object line crashed with `AttributeError` or `TypeError`.
  - A **torn tail** (the last line has no newline and does not parse, as
    left by a crash mid-write) is appended unchanged to `<oplog>.torn` and
    truncated, and the read continues.
  - Hard `erase` and `retention` keep every other line **byte for byte**
    (blank lines and legacy `{"text": ...}` lines included); before, they
    re-serialized every kept event and dropped invalid lines. They refuse
    to run when a middle line is bad.
  - `verify-chain` never repairs the chain file; a bad line there is
    reported as tampering.
  - Every append, rewrite, torn-tail move and repair holds `<oplog>.lock`
    (`fcntl.flock`; `msvcrt.locking` on Windows, not tested on Windows).

### Added
- `repair --quarantine-bad-lines <oplog>`: a dry run lists bad lines by
  number and category, never their content; `--apply` moves them unchanged
  to `<oplog>.corrupt` as `<line number><TAB><line>`, moves a torn tail to
  `<oplog>.torn`, and keeps every other line in order. 11 new tests, one
  replaced (it pinned the silent skipping); suite: **85**.
- Post-purge hooks. After every **hard** erase or retention, each installed entry
  point in the group `atelya.purge_hooks` is called as
  `hook(oplog_path, purged, match)`: `purged` maps each purged record id to the
  SHA-256 digests of every text it ever had; `match` is the erase regex (`None`
  for retention). Hooks **never receive the erased text**. They let a product
  that keeps copies of memory text outside the op-log (session caches, tool
  files) remove them in the same command. The CLI prints every hook and its
  outcome, or one line saying none is installed; a failed hook makes it exit 1
  with `ERASE INCOMPLETE`. A hard erase that matches nothing still runs the
  hooks, so re-running the same command finishes an interrupted cleanup.
  Soft mode runs no hooks (the text stays in the op-log by design). Without
  hooks installed, behaviour is unchanged. 7 new tests; suite: **70**.

### Fixed
- `atelya-attest` and `atelya-anchor` had the same parser problem as
  `atelya-govern` (below): on those Pythons an option before the path
  (`atelya-anchor anchor --label X chain.jsonl`, `atelya-attest attest --out
  c.jsonl log.jsonl`) failed with exit 2. Both now use
  `parse_intermixed_args` (no subparsers, `REMAINDER` or mutually exclusive
  groups). `tests/test_governance_cli.py` now runs every documented form of
  all three tools plus five other option orders for these two; suite:
  **211**.
- README: the engine figures now give every run of each metric with its
  source: CacheBlend agreement 97.5% (2026-06, LLM judge) and 96.5%
  (2026-07-11 rerun, lexical scoring); full-system billing saving +39.1%,
  +37.7% (2026-06-11) and +33.5% (2026-07-08), and the final-turn figures.
  It no longer says the billing misses are in this CHANGELOG: they are in
  the engine's changelog, which is not published.
- **On Python 3.10, 3.11, 3.12.0 to 3.12.6 and 3.13.0 the CLI rejected an
  option placed between the subcommand and the op-log path** ("unrecognized
  arguments", exit 2). That includes the documented
  `repair --quarantine-bad-lines <oplog>`, which the op-log load error tells
  the user to run. argparse on those versions matched the optional `oplog`
  positional to zero strings before the option, then had no positional left
  for the path; the parser now uses `parse_intermixed_args`. New
  `tests/test_governance_cli.py` runs every command form found in README.md,
  ATTESTATION.md, the usage text and the load error, plus a few other option
  orders, and checks that each does its job; CI runs the suite on 3.10, 3.11,
  3.12.3 (Ubuntu 24.04's Python), 3.12 and 3.13.
- After a hard purge with no post-purge hook installed, the CLI said "only
  the op-log and its .vec sidecar were purged", although `.torn` and
  `.corrupt` are cleaned too. It now names every file the purge rewrote or
  deleted (op-log, `.vec`, `.torn`, `.corrupt`, and the attest chain dropped
  with `--drop-attest`), and the JSON line gains `cleaned` (base names) when
  there is one. The usage text now says that exit 1 also means the command
  refused or could not run (default attest chain present, bad op-log line,
  invalid `--match`, missing op-log), that argument errors exit 2, and that
  the 0600 mode of `.erasure_key` is not enforced on Windows. 44 new tests;
  suite: **137**.
- `erase` that matches no record printed `HARD PURGE (content removed)` (or
  `SOFT forget` without `--hard`), and with no hooks installed also claimed
  "the op-log and its .vec sidecar were purged". Nothing had been touched.
  It now prints `NO MATCH: no record matched --match; the op-log was not
  changed` and "nothing was purged"; the pattern is never echoed, since it
  may be the very text being erased. `retention` with nothing due prints
  "nothing was purged" too. Output for a matching erase and exit codes are
  unchanged. 5 new tests; suite: **75**.

### Changed
- Readability refactor: cryptic locals renamed (`ev`→`event`, `cp`→`checkpoint`,
  `ch`→`chain_head`, `r`→`record`, `rx`→`regex`, `st`→`status`, `ap`→`parser`),
  the dead `OPS_WRITE` constant removed, and one implicit `return None` made an
  explicit `return 0`. No behaviour change — selftests, the 63-test suite and the
  hard-erase marker digest are identical before and after. Not yet on PyPI.

## [0.1.1] — 2026-07-16

### Added
- `tests/test_amem_governance.py`: 22-case suite covering replay/supersede,
  GDPR **soft-forget vs hard-purge** (purge itself logged; the marker's
  `reason` records a **SHA-256 digest** of the erasure pattern — verifiable
  without ever leaking it), retention by age and by active-cap
  (oldest-first), audit timeline/export, lineage, conflict winners, CLI guard
  exits, and an attest → verify-chain → tamper round-trip. Total suite: **63**.
- `SECURITY.md` (private vulnerability reporting) and this `CHANGELOG.md`.
- CI: `ruff format --check` + `ruff check` lint job alongside the
  Python 3.10–3.13 test matrix.

### Changed
- CLI internals: argparse result variable `A` → `args` (PEP 8); op-log parse
  `except Exception` narrowed to `ValueError`; JSON export uses a context
  manager; `SIGPIPE` restored to default so piping to `head`/`less` exits
  quietly (141) instead of tracebacking.
- Code style: `ruff format` applied repo-wide (line length 100); combined
  imports split (E401). No behavior change — full suite green before/after.
- Packaging: SPDX `license = "Apache-2.0"` string (deprecated classifier
  removed); version bumped to 0.1.1.
- Docs: the 60-second demo's tamper step is now cross-platform (the previous
  `sed -i` form breaks on macOS/BSD sed).

### Fixed
- `atelya-anchor check` no longer silently passes when `--label` is forgotten
  but the ledger holds anchors under other labels — it lists them and fails
  (found by the user walkthrough).
- Dead temp-dir allocation removed from the attest self-test.
- Governance timeline test made timezone-hermetic (asserted timestamp
  structure instead of a local-year prefix; previously failed on UTC−4).

### Security
- Hard-purge markers record the erasure pattern as a **SHA-256 digest**
  (`erasure:sha256:<hex>`) instead of verbatim — erasing by a literal secret no
  longer re-embeds it in the audit trail (D6).
- Key loaders now refuse empty/whitespace-only keys from `--key`, keyfiles, or env vars instead of
  silently downgrading HMAC to plain SHA-256; inline key flags emit a stderr warning
  (visible in `ps`/shell history — prefer keyfile or env). (CodeRabbit R1)

## [0.1.0] — 2026-07-02

### Added
- Initial public release: hash-chained, tamper-evident attestation
  (`amem_attest.py`, SHA-256 with optional HMAC), external root anchoring
  (`amem_anchor.py`), and the governance CLI (`amem_governance.py`: audit,
  lineage, conflicts, GDPR erasure, retention, summary, attest/verify-chain).
- 38-test suite (attest known-answer vectors + independent stdlib verifier;
  anchor round-trips) and the `ATTESTATION.md` spec & threat model.
- Published to PyPI as **`atelya-attest`**; Apache-2.0.
