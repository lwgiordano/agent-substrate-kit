---
purpose: Command policy, hooks, sandboxing, and local or remote governance.
asserts:
  - scripts/command_policy.py::looks_dangerous_command
  - scripts/check_substrate_config.py::def config_text_problem
  - scripts/lang_gate.sh::run_gate(){
  - scripts/edit_presence.py::def after(hook)
  - scripts/edit_presence.py::SUBSTRATE_EDIT_PRESENCE_MINUTES
  - templates/claude/settings.json.template::edit_presence.py
  - scripts/check_exfil_guard.py::_first("allowUnsandboxedCommands") is False
  - scripts/sandbox_detect.py::not isinstance(cfg["backend"], str)
  - scripts/check_substrate_config.py::r.returncode not in (0, 3)
  - scripts/sandbox_exec.sh::the env policy could not be read
last_human_reviewed: 2026-12-11
covers:
  - manage.sh
  - scripts/_substrate_config.sh
  - scripts/_substrate_surfaces.py
  - scripts/_text_safety.py
  - scripts/check_dep_cooldown.py
  - scripts/check_exfil_guard.py
  - scripts/check_github_governance.py
  - scripts/check_hook_smoke.py
  - scripts/check_policy_code_integrity.py
  - scripts/check_substrate_config.py
  - scripts/check_validator_input_coverage.py
  - scripts/command_policy.py
  - scripts/copilot_hook_adapter.py
  - scripts/edit_presence.py
  - scripts/harness_usage.py
  - scripts/lang_gate.sh
  - scripts/remote_detect.py
  - scripts/sandbox_detect.py
  - scripts/sandbox_exec.sh
  - scripts/setup_branch_protection.sh
  - scripts/substrate_profile.py
---

# Policy and governance

[Back to the substrate map](00_substrate.md).

The substrate evaluates command and configuration data through deterministic
parsers. `.substrate/config` is never sourced. Invalid keys, malformed lines,
dangerous configured commands, and attempts to lower frozen capability floors
stop the gate before project commands run.

## Command and hook policy

ONE POLICY FILE, ONE PARSER. `SUBSTRATE_PROFILE` decides strict-only behaviour at
the runtime hook boundary, in the release gate, in the doctor's reported tier and
in anchor-publication enforcement, and every Python reader takes it from
`_doc_common.substrate_profile`, which mirrors `_substrate_config.sh` exactly:
split on `\n` ONLY, skip blank and comment lines, drop a trailing ` #` comment,
require the exact key, strip one layer of quotes, LAST assignment wins. Each rule
is there because a private copy got it wrong: first-match made
standard-then-strict read as base-tier, prefix matching let
`SUBSTRATE_PROFILE_OLD=` answer, substring matching read "not strict yet" as
strict, and `str.splitlines()` broke on VT/FF/GS where `while IFS= read -r` does
not, so an assignment hidden after a control character inside a shell COMMENT won.
Four separate readers carried some version of this. Whoever splits the text
decides the semantics, so the canonical parser takes RAW config text, never
pre-split lines. The WRITERS mirror the same rule from the other side: they
rewrite every assignment, because rewriting only the first leaves a later
duplicate winning and a profile raise silently not in force. A discovery test
fails on any new reader that does not route here. The rest of the config
grammar has one Python implementation too: `check_substrate_config.parse_config_text`
(KEY=VALUE, key allowlist, no substitution, balanced quotes, enum and integer
domains), split the same way and shared by the validator and `./manage.sh
projects`. Before any line is read, both it and the shell loader refuse the same
bytes (`config_text_problem`): control characters anywhere except tab, the line
break and a CR right before it (NEL, LS and PS included, since `splitlines()`
readers break on them even inside a comment), and anything but printable ASCII
outside comment lines. Bash `read` drops a NUL that Python keeps, so without that rule a command
the validator saw as one harmless word could run in the shell as a download
piped into a shell.

`command_policy.looks_dangerous_command` is the shared policy seam for configured
and interactive shell checks. The policy blocks destructive filesystem forms,
credential or environment disclosure, dangerous Git history changes, upload or
exfiltration patterns, and command constructions the strict profile cannot prove
safe. Structural integrity checks pin the policy's regex and AST shape so a
compile-clean allow-all replacement does not pass.

Claude, Codex, and Copilot adapters normalize their host payloads into the same
decision. Malformed or missing shell payloads fail closed when containment is
required. Hook smoke tests exercise denial behavior rather than checking only
that a script parses. A runner that times out stops its process group before
it kills it, as the [receipt](11_receipts_projects.md) timeout does: on macOS a
group signal lands member by member, and a stopped parent cannot act between
a child's kill and its own. A scan of `scripts/` fails on any group kill that
does not follow a stop.

## Harness usage

The hooks keep a local record of what they decided, so an operator can see which
rules fire in real work (ADR 0003). `harness_usage.record` appends one line per
decision to `.substrate/usage/events.jsonl`: the hook (exfil guard, lint-on-write,
completion gate, session start), its outcome, the fixed name of the rule that
decided, small counts such as latency and injected context size, and the lesson
ids session start injected. The command, paths, findings and prompt text are
never stored: rule names are the policy's fixed reasons, and the writer drops
any field or character outside a fixed vocabulary. Recording runs after the
verdict is fixed and never raises, so it cannot change one. The append walks the
directory with `open_dir_chain`, opens with `O_NOFOLLOW`, and writes only to a
regular file with one link; anything else is skipped. The log rotates once at
2 MiB, is Git-ignored and left out of receipts and release packages, and is off
with `SUBSTRATE_USAGE_LOG=0`. The test suite, evals and hook smoke turn it off.
The Copilot adapter decides in-process and does not record yet.

`./manage.sh usage [--days N] [--json]` reports outcomes per hook, blocks and
overrides per rule (kept apart: an override where a rule would have blocked is
an operator calling that block a false positive), lint findings by linter,
context size and truncation, and lessons never injected once five session
starts are in the window. It re-checks every field it reads and shows only rule
names a hook writes (the policy's reasons, read from `command_policy.py`, plus
the hooks' fixed names); any other reads as unrecognized, so no free text from
the log reaches an agent reading the report. It measures and changes nothing; a
prune is a reviewed change.

## Edit presence

Two sessions can share one checkout, and neither knows the other is writing the
file it is about to change. On Claude Code `edit_presence.py` runs after every
write by an edit tool (Edit, Write, MultiEdit, NotebookEdit) and leaves one
marker per file and session under `.substrate/usage/presence/`. When a different session wrote the
same file inside the window (ten minutes, or `SUBSTRATE_EDIT_PRESENCE_MINUTES`),
the hook says so once, on stderr with exit 2, which the host shows to the agent
beside the result of its write. It says so again only when that session writes
the file again. `SUBSTRATE_EDIT_PRESENCE` is `notice` by default. `hold` also
runs the hook before the write and refuses the edit while another session's
window is live. `off` records nothing.

Each session writes only its own marker, so no file is updated by two sessions
at once. Names and contents hold a hash of the session id. The next writer
clears markers older than a day. The directory is agent-writable, so this lets
cooperating sessions see each other and is not access control: anything that
can write there can raise a note or, under `hold`, keep a file held. A folder
with more markers than a file has sessions is ignored unread, which also means
`hold` sees nobody there, and the next writer empties it. A host that does
not name the session is neither recorded nor answered, which today means Codex
and Copilot. A file changed by a shell command is not seen here; the
[working-tree advisory](07_agent_context_governance.md) covers the doc that
falls behind. `edit_presence.py list` prints who wrote what in the last hour.

## Sandbox and exfiltration

Sandbox detection resolves an available backend from configuration and host
capability. Execution uses a secretless allow-listed environment and marks the
contained child. Language gates, configured lint/typecheck/test commands, and
release tests route through `sandbox_exec.sh` when sandbox mode is enabled.

The detector exits 2 for a bad `.substrate/sandbox.json`, a value of the wrong
type included. The config gate blocks on every exit but 0 and 3 (no backend
here), and `sandbox_exec.sh` refuses to run on every exit but 0.

When `.substrate/required_sandbox=1`, interactive commands require a host-bound
containment proof: a routed sandbox marker, a supported Claude strict-sandbox
configuration for a Claude invocation, or an explicit operator attestation.
The Claude proof reads the value Claude Code applies, project local over
project shared over user: a strict file under one that switches the sandbox
off proves nothing, nor does a settings file that is present but unreadable,
nor any setup with an `excludedCommands` entry.
Claude settings do not prove containment for Codex, Copilot, or an unknown host.
Codex-native host detection remains unavailable; routing and attestation cover
that case. Missing proof blocks rather than downgrading.

## Local and remote governance

Strict local mode requires operational and security checks but does not require a
GitHub-only CODEOWNERS file. Remote governance is an orthogonal capability locked
by `.substrate/required_remote_governance`. Enabling it requires CODEOWNERS
coverage and the trusted-base workflow. Offline detection reads Git config only
and never claims live branch protection is active; `enable remote --check` is the
operator path for live verification. CI runs it when an admin-readable token is
stored as the `SUBSTRATE_ADMIN_TOKEN` secret — in step-scoped env on the one step
that needs it, never on a `pull_request` run, whose unreviewed code could print
it — and otherwise prints a notice that live protection was not verified.

The canonical surface inventory feeds harness scanning, strict ownership, and CI
audit triggers. It distinguishes substrate-owned install surfaces from governed
project-authored context such as knowledge siblings and execution plans: both
require review, but only generated or install-supplied knowledge files enter the
install drift baseline. Deterministic parity tests pin the critical cross-list
mappings and every local fail-safe inventory fallback.

The policy-code integrity pin reads the target `command_policy.py` and
`check_agent_harness.py` source through a component-walk rooted at the target
tree, not through a multi-component string path. A symlinked parent, linked
leaf, FIFO/special file, or post-read source swap is a pin failure even if the
bytes available through the redirected path hash to the expected value.

The language gate (`lang_gate.sh`) skips only when the repo has nothing for
that gate: no npm script of that name, no Go source files, or no language. Once
a gate applies, the command's exit status is the gate's: a failing lint or test,
a sandbox refusal, a toolchain missing although the repo needs it, and an
unreadable `package.json` all fail.

Dependency cooldown and security scanner tiers are explicit. Scanner output kept
for a finding is redacted before it is stored under `.substrate/audits/security/`
(Git-ignored) or printed with `--json`. A branch-protection check that cannot
read protection (no token, 401, 403, 404) skips with exit 0 unless `--require`,
and in Actions also raises a warning annotation, so a skip is never only a log
line. Offline or missing
backend states report skipped or unavailable instead of false success, and a
required tier blocks when its evidence cannot be produced. Dependency manifests
and lockfiles are part of that evidence: absent ecosystem files still mean "no
discoverable direct dependencies for that ecosystem", but a present manifest or
lockfile that cannot be read safely as a private regular file is malformed
evidence, not an empty dependency set.

Frozen `.substrate/required_*` locks fail closed at every reader: an absent
lock means no lock was pinned, but a present lock that is a symlink, a
**hard link** (`st_nlink > 1`), a directory, a FIFO/special file, unreadable,
undecodable, out-of-domain, or padded beyond a few bytes fails the config gate,
and the exfil guard treats such a sandbox lock as containment-required. The
reader opens with `O_NOFOLLOW | O_NONBLOCK` (a symlinked lock is never followed
to an attacker-controlled value; a FIFO fails fast instead of hanging the hook),
checks `st_nlink > 1` on the fstat result (a hard link IS a regular file, so
`O_NOFOLLOW`+`S_ISREG` alone would read a shared outside inode's value), and
reads the whole small-bounded content (a `0`-then-padding-then-`1` file cannot
be truncated into a lowering value). Permission flips are not content drift, so
a malformed lock must never be cheaper than a governed edit. An absent
`.substrate/config` does not bypass the locks either — every pinned minimum
above a default fails the gate rather than vanishing with the file.
