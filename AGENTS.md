# AGENTS.md — Canonical AI + human project instructions

Read this file before doing any work in this repository.
Keep this file byte-stable: it sits at the top of the cached prompt
prefix. Volatile state (session handoffs, todo state) is injected by
hooks at context tail — never add it here.

## Startup protocol (keep it light)

1. Session start injects the `docs/INTENT.md` objectives, the last 5
   `docs/HISTORY.md` summaries with each entry's Knowledge lesson, the
   `docs/lessons.jsonl` rules whose triggers match recently changed files,
   and the newest `docs/REJECTED.md` entries. They are summaries: check one
   against its file before you rely on it, and read the files directly if
   none were injected. Do not re-propose a rejected approach without new
   information (`./manage.sh reject` logs one).
2. If a session-handoff block was injected at session start, verify it
   against `git log -5 --oneline` before trusting it. If other agents work
   this repo, run `./manage.sh bus --digest` (open claims + recent entries)
   instead of reading all of `AGENT_BUS.md`.
3. Read `docs/knowledge/*.md` and `docs/decisions/*.md` ONLY for the
   area you are about to touch (just-in-time, not wholesale);
   `./manage.sh recall "<question>"` returns the matching sections.

## Source-of-truth order

1. Running code and deterministic check results.
2. Current ADRs in `docs/decisions/`.
3. Knowledge docs in `docs/knowledge/`.
4. HISTORY entries.
5. Agent memory or chat context.

## What the hooks already do (don't duplicate this work)

- Every Edit/Write is linted immediately when a linter for the file's
  language is installed (`lint_on_write.py`); fix reported errors before
  moving on. Silence can also mean no linter ran.
- Every TodoWrite is mirrored to `docs/.todo_state.json`.
- Compaction and session end capture STRUCTURED state to
  `.substrate/memory/tasks/current.json`; session start restores from that
  JSON plus sanitized HISTORY summaries, and records the git baseline to
  `.substrate/memory/session_start.json`. `docs/CURRENT_SESSION.md` is a
  derived human view only — never re-injected, never trusted as input.
- Opt-in (SUBSTRATE_COMPLETION_GATE=1): a Stop-hook gate nudges when
  project files changed with no self-audit recorded after the last
  change (`./manage.sh memory skill-run self-audit`). Warning-only.

## Docs/code parity contract

For non-trivial work, read both the docs that claim to cover the target
area and the code itself, and resolve any difference between them before
building on either (source-of-truth order says which wins).
If code changes invalidate a knowledge doc, update the doc and bump
`last_human_reviewed`.

## Definition of done

1. The requested behavior is implemented.
2. The smallest relevant deterministic checks pass.
3. Relevant docs are updated or explicitly not needed.
4. Substantial work has run the `self-audit` skill.
5. Security-sensitive changes have a security-auditor pass.
6. UI changes have a design-auditor pass when this repo has UI.
7. No BLOCK auditor findings remain unresolved.

## Hard rules

- Never read, print, or commit secrets.
- Never edit previous `docs/HISTORY.md` entries: the record is
  append-only; add a correction entry instead.
- Never hand-edit `docs/manifest.json` (it is generated); use
  `scripts/update_manifest.py --fix`.
- Strict mode reserves `scripts/` for the substrate; put PROJECT scripts in
  `tools/`, `bin/`, or `project-scripts/` — a project file under `scripts/`
  trips the trusted-base freeze.
- Never claim completion if deterministic checks failed: the checks
  decide what is done.
- Never bypass hooks or CI unless the operator explicitly authorizes it:
  they enforce these rules.
- Never mutate production systems or live credentials without explicit
  operator approval.
- Do not run Superpowers and GSD as competing primary workflow
  controllers in the same repo.

## Primary workflow

This repo's selected primary workflow is: `superpowers`.
Substrate profile: `standard` (see `.substrate/config`).

## Commands

```bash
./manage.sh doctor    # readiness: file/hook wiring, security, operational
./manage.sh check      # full validator chain + lint/typecheck/test + pre-commit
./manage.sh evals      # prove the policy BEHAVES (block-rate / false-positive-rate)
./manage.sh prove      # remove each registered guard in a copy; its tests must fail
./manage.sh audit      # quick self-audit report
./manage.sh release    # package + verify from the built artifact
```

## Auditor agents

Read-only auditor subagents review a finished change without your
reasoning in their context, and their reading stays out of yours:

- security-auditor
- test-auditor
- architecture-auditor
- documentation-auditor
- design-auditor
- harness-auditor
- checklist-auditor (pass it the domain: regex, yaml-parsing,
  ast-parsing, commit-msg-hooks)

Use one when an independent read is worth a second pass: substantial
or security-sensitive changes, or a review whose reading you will not
need afterwards. Check a small change yourself. Each reports
PASS / WARN / BLOCK with `file:line` evidence.

## Project-specific instructions

### Project name

Agent Substrate Kit v3 — the governance substrate itself (this repo is the kit
source; consumers install it via `bootstrap.sh`).

### Stack

Python 3.11+ (validators, hooks, evals, memory chain) and Bash (`manage.sh`,
`bootstrap.sh`, `release_gate.sh`); `uv`-managed `.venv` for the kit's own
tooling and a separate `.substrate/venv` created by `./manage.sh setup` for the
validators pre-commit runs. Offline-complete at the base; no language runtime
is required in consumer repos.

### Build and test commands

```bash
./manage.sh check
./manage.sh evals
./manage.sh release
```

### Architecture docs

- `docs/ARCHITECTURE.md`
- `docs/INTENT.md`

### Design system

UI enabled for this install: `no`.
If UI work exists, read `design-system/MASTER.md` first and page
overrides in `design-system/pages/` second.
