# AGENTS.md — Canonical AI + human project instructions

Keep this file short and byte-stable: it loads every turn, at the top of
the cached prompt prefix. Volatile state (session handoffs, todo state)
is injected by hooks at context tail: never add it here.

## Startup protocol (keep it light)

1. Session start injects objectives, recent `docs/HISTORY.md` summaries,
   matching `docs/lessons.jsonl` rules and the newest `docs/REJECTED.md`
   entries. They are summaries: check one against its file before you
   rely on it, and read the files directly if none were injected. Do not
   re-propose a rejected approach without new information
   (`./manage.sh reject` logs one).
2. Verify an injected session handoff against `git log -5 --oneline`
   before trusting it. If other agents work this repo, run
   `./manage.sh bus --digest`.
3. Read `docs/knowledge/*.md` and `docs/decisions/*.md` ONLY for the
   area you are about to touch; `./manage.sh recall "<question>"`
   returns the matching sections.

## Source-of-truth order

1. Running code and deterministic check results.
2. Current ADRs in `docs/decisions/`.
3. Knowledge docs in `docs/knowledge/`.
4. HISTORY entries.
5. Agent memory or chat context.

For non-trivial work, read both the docs that cover the target area and
the code, and resolve any difference before building on either. If a
code change invalidates a knowledge doc, update the doc and bump
`last_human_reviewed`.

## Hooks

Hooks lint every write and capture todo and session state; do not redo
their work. Fix the lint errors a write reports before moving on
(silence can also mean no linter ran). `docs/CURRENT_SESSION.md` is a
derived human view: never trust it as input.

## Definition of done

1. The requested behavior is implemented.
2. The smallest relevant deterministic checks pass.
3. Relevant docs are updated or explicitly not needed.
4. Substantial work has run the `self-audit` skill.
5. Security-sensitive changes have a security-auditor pass.
6. UI changes have a design-auditor pass when this repo has UI.
7. No BLOCK auditor findings remain unresolved.

Read-only auditor subagents review a finished change without your
reasoning in their context. Use one when an independent read is worth a
second pass; check a small change yourself. Each reports
PASS / WARN / BLOCK with `file:line` evidence.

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

## Commands

```bash
./manage.sh doctor    # readiness: file/hook wiring, security, operational
./manage.sh check      # full validator chain + lint/typecheck/test + pre-commit
./manage.sh evals      # prove the policy BEHAVES (block-rate / false-positive-rate)
./manage.sh prove      # remove each registered guard in a copy; its tests must fail
./manage.sh audit      # quick self-audit report
./manage.sh release    # release gate: every check, the guard proof, evals
```

Primary workflow: `superpowers`. Substrate profile: `standard`
(see `.substrate/config`).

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
