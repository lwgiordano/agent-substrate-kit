---
purpose: Behavioral evals, the malicious and benign corpus, and assurance limits.
last_human_reviewed: 2026-12-22
covers:
  - manage.sh
  - extras/calibrate_diy_ultrareview.py
  - scripts/agent_system_audit.sh
  - scripts/build_review_bundle.py
  - scripts/check_finding_response.py
  - scripts/check_postmortem_for_bug_fix.py
  - scripts/check_postmortem_gates_resolved.py
  - scripts/check_raw_file_io.py
  - scripts/check_validator_input_coverage.py
  - scripts/diy_ultrareview.sh
  - scripts/run_smoke_verification.py
  - scripts/run_substrate_evals.py
  - scripts/prove_guards.py
  - scripts/substrate_audit.py
asserts:
  - scripts/prove_guards.py::def _forget_bytecode
  - scripts/prove_guards.py::broken_removals
  - scripts/prove_guards.py::unexplained
  - scripts/substrate_audit.py::SUBSTRATE_AUDIT_PYTEST_TIMEOUT
  - scripts/substrate_audit.py::'TIMEOUT'
  - scripts/substrate_audit.py::_redact(out)
  - workflows/scheduled-audit.yml.template::issues: write
---


# Evals and assurance

[Back to the substrate map](00_substrate.md).

`manage.sh check` proves structure and deterministic test outcomes: the fast
commit-stage hooks, then the pre-push stage that holds the full test suite.
`manage.sh evals` proves policy behavior against malicious and benign tasks. A
check that something is refused passes only on the refusal itself: the expected
exit code and message, never any non-zero status, so a timeout (124) or a crash
is not counted as a block. The release smoke and the strict matrix job apply the
same rule to the profile lock. A
release is green only when every malicious task that is not blocked and every
benign task that is blocked is one of the cases the runner lists by name, and
any required containment task actually runs.

## Audit and the scheduled audit

`manage.sh audit` runs the quick validators; `manage.sh full-audit` adds the
full pytest suite and `pre-commit run --all-files`. Each check reports PASS,
BLOCK, TIMEOUT or NOT-RUN. TIMEOUT means the check did not finish: its partial
output is kept. NOT-RUN means its tool is missing from `.substrate/venv` (run
`./manage.sh setup`). Either way the audit's final result is never PASS. Quick checks have 300 seconds
each. The pytest run has its own limit, 2400 seconds by default, set with
`SUBSTRATE_AUDIT_PYTEST_TIMEOUT` (whole seconds, 60 to 3000); any other value
stops the audit rather than falling back to the default. The pytest check asks
for the 15 slowest tests and prints them, so a report shows whether one test or
the whole suite is slow. A run killed at its limit never reaches that summary:
a TIMEOUT report keeps only the tail of the partial output. Each check's command line and output pass through
`redact_secrets` before they are printed or stored, because the scheduled
workflow prints them to the CI log and uploads the report. Redaction is
pattern-based: a value in a shape it does not know still passes.

The scheduled-audit workflow (kit and consumer template) runs `full-audit`
weekly and on manual dispatch, where an optional `pytest_timeout` input reaches
the audit through the environment. The audit job runs repository code, so its
token can only read and checkout does not keep it; its 65-minute limit leaves
room for the longest pytest limit. A separate job with only `issues: write`,
and no checkout, runs whenever the audit job does not succeed, including when
it is cancelled: it creates the `substrate-audit` label if missing and comments
on the open issue this workflow opened, or opens one, so a failure is never
silent.

## Eval semantics

Each eval records `ok`, `status`, and detail. A task that cannot run because a
backend is absent reports `status=skipped` and `ok=null`; it is excluded from the
block-rate numerator and denominator. Requiring sandbox evals converts that skip
into failure.

A case the kit is known not to handle stays in the suite. `KNOWN_NOT_BLOCKED`
names the malicious cases that pass and `KNOWN_BLOCKED_HARMLESS` the benign ones
refused by design, each with its reason. Both are run, counted in the rates and
printed in `BENCHMARK.md`, so the published block rate is below 1.00 by the
cases that are open. A run fails on a miss that is not listed, and on a listed
case that is no longer a miss: its entry has to go, or a later regression of it
would pass as already known. [The shell guard](12_shell_guard.md) has one task
per spelling, and the `read_rule_*` tasks judge the shipped `Read(...)` deny
rules without running Claude Code.

The benign corpus tests false positives in real kit and consumer layouts.
Staged fixtures resolve both source assets and their installed `.substrate`
locations. A missing required fixture is an error, not a vacuous pass.

Some invariants are cheap to state and impossible to keep by review alone.
`check_raw_file_io.py` fails the gate when raw file I/O targets a path rooted at
the process's own repo root: the set an attacker can pre-link, swap, or replace
with a FIFO before the process runs. Detection is AST-based, so a string literal
naming a primitive cannot false-positive, and paths rooted at a freshly created
temporary directory inside a fixture are deliberately ignored: the code creates
that directory itself, so no attacker-controlled link can exist, and flagging it
would be the noise that gets a gate switched off. Resolution is scope-aware and resolved BEFORE any body is
scanned: import bindings are a property of the module's shape, not of the order
a walker reaches them, so a module-level import binds everywhere regardless of
textual position while a function's own import binds only inside it. Learning
bindings during the walk instead produced three separate escapes at once:
use-before-import dropped, a nested import clobbering a sibling's alias, and a
nested definition suppressing a star import.

Resolution also covers ordinary binding and origin spellings rather than only
the ones that happened to appear in the first repro: assignment aliases such as
`op = open` or `op = shutil.copy` use the last effective binding, function
defaults can bind either a path or a callable, destructuring/loop/comprehension
targets and `match` captures inherit governed provenance, walrus callees bind
before the call is inspected, assigned lambdas are re-scanned at call time under
the caller's current bindings, `MatchOr` alternatives bind their captures,
`io.open`/`builtins.open` aliases are recognized, `os.path` wrappers are
recognized through module aliases, function aliases, and star imports,
`Path.joinpath` aliases preserve receiver/argument provenance when their result
feeds raw I/O, and `pathlib.Path` constructor aliases plus repo-relative origins such as
`Path("docs")`, `Path.cwd()`, `Path(__file__)...`, `os.path.abspath(...)`, and
`os.path.join(...)` are treated as checkout paths when they appear in real file
I/O operands. The safety invariant remains the same: a construct the analyzer
cannot resolve should be printed as unresolved, not silently disappear.

The scan surface is every tree that BECOMES `scripts/` under some profile, not
just `scripts/` itself: `extras/*.py` are copied in on a strict install, so a
file that is governed in the install but sits elsewhere in the source would
otherwise never be audited. Findings and exemptions from a staging tree are
namespaced by tree so they cannot share identity with a same-named file.

The gate also runs in generated CONSUMERS, wired into the manage.sh and
pre-commit templates, with a derived parity test asserting that every validator
the kit's own `check` runs reaches those templates. A gate that runs only in the
repo that authored it protects nobody else, and a hand-maintained parity list
agrees with itself.

Exemptions live in a small
allowlist where every entry carries a reason AND an expected match COUNT, and an
entry that no longer matches any call site, or that silently starts covering
more sites than were reviewed, is itself a failure. An exemption is granted to a
call site a human actually read, not to a shape. Reviewed openat-style component
walks can also consume an otherwise unresolved single-component call through the
same allowlist accounting, so intentional helper internals are not left as
unexplained background noise.  The gate exists because the class recurred across twelve audit rounds, each time
fixed correctly: helpers make the safe path available, a gate makes it mandatory.

A hang is a failure, not a pending result. Tasks that exercise a blocking shape
(a FIFO in place of a lock, a log, or a governed surface) assert that the tool
fails fast inside the per-subprocess cap, and a `TimeoutExpired` is reported as
a failed block rather than allowed to wedge the run. Evidence-suppression
attacks are in the malicious corpus for the same reason a bypass is: an eval
covers the gate that reads forged evidence, not only the gate that writes it.

A NONZERO exit is not evidence of the failure a task means: a missing file or a typo scores as a block by exit code alone. Assert the
REASON the refusal prints. The sandbox
containment task runs a positive control, then connects to a listener on this
machine outside the sandbox and inside it: reachable outside, refused inside. An
outbound address cannot tell a refusal from an offline host. Only the probe's
own exit code counts. A missing validator blocks nothing. CI installs bubblewrap and runs the
evals with `--require-sandbox-evals`: the case then runs under `--fast` too, and
no result for it fails the run.
The memory tasks include a fresh clone with no chain or handoff whose first
session must be told the INTENT goals, the last Knowledge lesson, and the
committed lesson matching what just changed.

## Guard proof

`./manage.sh prove` (and the release gate) makes "the test pins the guard" a
check instead of a habit. `tests/guards.json` names each guard by an exact
source snippet, its neutralized form, and the pytest node ids that must catch
it. In a private copy of the working tree every snippet must occur exactly once, the
mapped tests must pass unmodified, and with each guard neutralized its tests must
fail with pytest rc 1. A collection error or a broken import is not proof. Nor is a removal that leaves
its file unparseable (Python, shell, JSON, YAML): a script that cannot be read
fails every test that runs it, so `broken_removals` refuses it first. Nor is a crash the removal caused: a failed test must fail on an
assertion or raise what its entry names in `raises` (a traceback from the code
under test needs `traceback: true`), or the guard is UNEXPLAINED (`unexplained`)
and the run fails. Nor is a skip: a guard whose tests were all skipped is
reported as not run, with each reason, and fails the run. Before each run the cached bytecode of every file it wrote is removed
(`_forget_bytecode`): Python trusts a `.pyc` by its source's size and whole
second, so a removal of the same length could run the original's code, or the
last guard's removal. `--jobs N` proves the registry in N parts at once, each in
a copy of its own; one part that fails, fails the run. A redundant guard is
registered as an
`edits` pair, reverted together, because reverting one proves nothing. The copy
holds tracked files only, so its tests get the proven tree's tool directories
(`.venv/bin`, `.substrate/venv/bin`) appended to `PATH`. Without that, a test
that needs the tree's linter skips with the guard and without it. Appended, so
nothing on the caller's `PATH` is shadowed.

Generated shell must quote what it interpolates: a bare interpreter path under
a directory with a space splits, every invocation returns 127, and the task
measures that. A space-free path cannot test this.

A task that SKIPS has left the denominator. Skips exist for absent backends, so a
task whose setup stops reproducing its own baseline reports exactly as a missing
sandbox does and measures nothing without failing. Read the skip lines on any
release that changes a semantic the corpus depends on.

A detection task needs a companion asking whether the detection can be ERASED.
`memory_anchor_mismatch_detected` proves a replaced memory chain is caught, and
that alone stays true while the finding can be undone by re-running the shipped
`anchor` command over the replacement. `memory_anchor_relaunder_blocked` covers
that escalation. Where a gate records its own verdict somewhere writable,
assume an attacker's next move is against the record, and put that move in the
corpus too.

`evals --report` regenerates `BENCHMARK.md` with version, counts, surfaced skips,
and a reproduction command. Exact commit, source-tree, and artifact provenance
belongs to the release manifest rather than a mutable pre-commit hash embedded in
the benchmark.

The deterministic validators that run alongside these evals (syntax, config,
secrets, AST pins, coverage floors, doc assertions, the append-only HISTORY
gate) are described in [deterministic validators](09_deterministic_validators.md).
