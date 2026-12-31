---
purpose: Deterministic validator layers, pinned copies, and append-only gates.
last_human_reviewed: 2026-12-31
covers:
  - extras/check_license_headers.py
  - extras/check_stale_phrases.py
  - scripts/check_bandit_skip_baseline.py
  - scripts/check_coverage_floors.py
  - scripts/check_harness_patterns.py
  - scripts/check_harness_smoke.py
  - scripts/check_history_sha.py
  - scripts/check_import_shadowing.py
  - scripts/check_policy_code_integrity.py
  - scripts/check_python_syntax.py
  - scripts/check_leaks.py
  - scripts/code_shape.py
  - scripts/_stale_text.py
  - scripts/run_security_scanners.py
---

# Deterministic validators

[Back to the substrate map](00_substrate.md). The behavioural corpus that runs
beside these layers is in [evals and assurance](05_evals_assurance.md).

Syntax checks, configuration validation, secret scanning, policy AST pins,
coverage floors, import-shadowing detection, doc assertions, hook smoke tests,
and the real agent-context scanner form separate layers. The scanner's smoke test uses
randomized encoded families and runs the actual scanner against disposable
context. Each governed surface must block independently so a working root scan
cannot mask an ignored sibling.

A project keeps scripts of its own beside the kit's. A rule about how the kit
writes its code holds for the kit's files, which `KIT_SCRIPTS` names. A
check that asks whether a file parses, shadows a module, or holds a credential
or a dangerous command holds for every file
([postmortem](../postmortems/2026-12-25-the-kits-coding-rule-held-a-projects-script.md)).

A validator that reads JSON handles both ways the reader fails: text that is
not JSON raises a value error, and nesting past the reader's limit raises a
recursion error. Each says so in one line and exits non-zero. A test reads
every script and fails on a JSON read that nothing handles
([postmortem](../postmortems/2026-12-21-json-readers-handled-one-of-two-errors.md)).

The credential-pattern scanner is `check_leaks.py`. A name matching the
substrate's own read deny rule or the exfil guard's sensitive-path pattern would
stop an agent reading or running the kit's scanner source, so the scanner's name
avoids both rather than either guard being weakened. A test derives the protected
names from the deny rules and the command policy so no substrate file wears
one, and another installs each profile and finds no file those rules hide: a
hidden one fails every commit made in Claude Code's sandbox
([postmortem](../postmortems/2026-12-27-the-sandbox-hid-a-file-of-the-kits.md)). The scan skips nested session worktrees.

`code_shape.py` reports reviewability risks in project code while excluding the
vendored substrate and generated caches. Governance-only diffs remain visible.
Its governance classification includes governed project context such as
knowledge siblings and Superpowers plans even though those files are not
substrate-owned for upgrade purposes.
Finding-response and postmortem gates connect significant fixes to regression
evidence without asking a model to decide whether code is correct.

Copies of a shared definition are pinned, not trusted. The canonical surface
inventory in `_substrate_surfaces.py` has three hand-maintained fallbacks for a
stripped install (`substrate_doctor.py`, `write_install_json.py`, and
`code_shape.py`), and each is either byte-parity with canonical or an explicitly
documented divergence, enforced by a discovery test that fails on an unclassified
copy. The same lock-down now covers the `_doc_common` safety primitives: every
`except: def _safe_*` fallback behind a `from _doc_common import` must be a
fail-closed stub (return None, or raise), never a reimplementation. A "same
algorithm" mirror drifts behind the primitive it copies: a fallback that opens
the parent by multi-component path, or skips the post-op liveness check, runs an
OLDER guard, which is the fail-open shape a dropped guard has, only slower to
notice. `_doc_common` is never stripped, so such fallbacks would be dead code in
every profile anyway.

A gate over an APPEND-ONLY record needs an additive remedy that the gate
actually implements. `check_history_sha.py` requires local proof for new or
modified `shipped-green` claims, reports unchanged committed imports with
unavailable proof as unverified-here, and still refuses invalid local evidence.
It reads a missing label as
`unverified` (a required label could not be cleared after a union merge), and
`check_lessons.py` requires every test or gate lesson's evidence to exist
([lessons, records, and recall](10_lessons_recall.md)). It fails when a merge,
rebase or edit loses or changes a committed entry, and `--repair` puts the
committed text back ([a merge keeps every entry
whole](#a-merge-keeps-every-entry-whole)). `check_history_sha.py` validates `docs/HISTORY.md`, which
must never be edited, so the only permitted fix for a wrong SHA is a further
entry. It printed exactly that advice from the start and ignored it (the
`Correction` marker was counted and skipped with no pairing), so a repository
that recorded an unresolvable SHA was red forever with no route the tooling
allowed. Since v3.8.49 an entry whose third field is `Correction-of-<sha>`
supersedes the unresolvable-SHA finding for that SHA alone. The hatch is
deliberately narrow: it never silences the future-dated finding, a correction
naming a SHA no EARLIER entry references is itself drift, and a correction
naming a SHA that resolves is itself drift. Superseding is bound to entry
ORDER: a correction clears only entries written above it. Keying the hatch by
SHA alone would let a correction pre-forgive a bad SHA not yet recorded, and let
a corrected SHA appended again reuse the same retirement. In a SHALLOW clone
the gate refuses to judge at all (exit 2, naming `git fetch --unshallow`): every
SHA older than the fetch boundary is an absent object, not drift, and printing the
append-a-Correction remedy there would corrupt HISTORY permanently once a full
clone resolved those SHAs. The same shape is handled for `AGENT_BUS.md` by
the agent-context scanner's legacy line-and-content-hash evidence pairs.

Deep security scanners and dependency cooldown require explicit availability and
configuration. Advisory tools cannot upgrade missing evidence into a pass.
Auditor agents add independent review, but their verdicts supplement rather than
replace deterministic gates.

The eval corpus measures its listed attacks and benign tasks. A perfect reported
rate is not a proof against unmodeled classes, host compromise, or an attacker
who can replace the gate and every integrity anchor together.

## A merge keeps every entry whole

Git's union driver merges line by line. Lines both sides end with come out
once, after both sides' lines, and a run of four or more lines both sides share
comes out once between them. So when two branches each append an entry ending in
`**Outcome:** unverified` and a blank line, the first side's entry loses those
lines, and entries sharing four lines in a row interleave. A rebase or
cherry-pick uses the same driver. The chain reports a `RECORD MISMATCH`, but CI
and a fresh clone have no chain.

`append_history` writes `**Outcome:**` before `**Knowledge:**`, so an entry ends
with its own text; older entries end with their label. It appends nothing to a
file the check below finds damaged: an entry recorded in the chain beside a
damaged copy breaks the chain once the copy is repaired. Where the comparison
cannot be made it appends, and the check reports why when it runs.

`check_history_sha.py` fails when the working file lacks an entry that the base
branch has or that a commit on the branch added, holds a damaged copy (an entry
a commit added under the header of one it lost), or holds an entry a merge wrote
a second time, which a union merge does after a squash merge. It compares the
commits not on the base branch, chosen as for imported claims ([lessons,
records, and recall](10_lessons_recall.md)), and the working file, which counts
as a merge of HEAD and MERGE_HEAD during a merge.

The base's record is its own. Its entries are read at the newest base commit
HEAD holds, and a base commit that a merge brings in may change them. So a
branch is never held to text the base has since replaced, and damage that
reached the base is not repaired from a branch. An entry is required once,
however often a commit holds it.

In CI the base is `SUBSTRATE_HISTORY_BASE`, then the pull request's base, then
the default branch the event payload names, then `origin/HEAD`, `main` and
`master`. Each names a branch of `origin`; `SUBSTRATE_HISTORY_BASE` alone may
name another remote's branch, such as `upstream/main` in a fork whose own
`origin/main` is behind. A checkout with no base at all compares the last 50
commits; no base in CI, or a base HEAD shares no history with, is exit 2. A
branch with no commit yet has nothing to compare; a branch whose commit object
is gone is an error. The base is a local remote-tracking ref, so
rewriting that ref narrows the comparison in that checkout only; CI fetches the
real one. More than 128 MiB of committed HISTORY to compare is exit 2. Entries
are compared as `_doc_common.history_unit`, the unit the chain hashes, so a
dropped blank separator is not damage. A later commit may repair an earlier one:
only the working file must be whole. `--repair` puts each damaged copy's
committed entries back in its place, removes a second copy (the later one: the
first copies stay where they stand), appends any other lost entry at the end,
then runs the check. A lost blob object is an error
(exit 2), which a blobless clone reports when it is offline.

Not detected: a rebase that damages the replayed commit's own new entry, whose
original no compared commit holds; and a merge made on the base branch itself
and pushed, because the commits compared are those not on the base. A pull
request's merge of the base is compared in the pull request's CI.

`docs/REJECTED.md` and `AGENT_BUS.md` entries are one line. A line-based merge
never splits a line and keeps one copy only of a line both sides added, which is
the same entry, so no gate reads either file.
`tests/test_history_evidence_portability.py` merges all three files with git's
union driver.

## Stale-text scans and the record writers

The doc-consistency suite reads the tree for strings that are stale as agent
context: an old product name, the deprecated Codex flag, a pin on one
interpreter version, advice to load `.substrate/config` as shell, and a removed
script or `manage.sh` command. `_stale_text.py` holds those six scans once. A
line that says the thing is removed or deprecated passes the scans that have
that excuse.

The suite also reads the append-only records (`docs/HISTORY.md`,
`docs/REJECTED.md`, `AGENT_BUS.md`), and an entry there is never edited. So the
writers (`append_history`, `append_rejected`, `agentsync.sh msg`) apply the same
list before they record. They refuse an entry the suite would fail on and name
the scan, while the entry can still be reworded. They do this only where the
suite is present: a consumer install strips it, so nothing there would fail
afterwards. The interpreter-pin scan does not read the records. An entry states
which interpreter a gate ran on, which is a fact about that run and not a pin,
the same reason `BENCHMARK.md` is left out. The agent-context scanner and the
leak scanner also read these records, and neither is applied before recording.
