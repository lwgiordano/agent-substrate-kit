---
purpose: Upgrade provenance, authority floors, transactions, and postconditions.
asserts:
  - scripts/write_install_json.py::def valid_project_files
  - scripts/substrate_upgrade.py::def _project_files
  - scripts/substrate_upgrade.py::_exec_module_from_source
  - scripts/substrate_upgrade.py::_apply_capability_floor
  - scripts/substrate_upgrade.py::NEVER_OVERWRITTEN
last_human_reviewed: 2026-12-27
covers:
  - bootstrap.sh
  - manage.sh
  - scripts/_minisign.py
  - scripts/_substrate_config.sh
  - scripts/_verify_backends.py
  - scripts/check_substrate_config.py
  - scripts/substrate_profile.py
  - scripts/substrate_upgrade.py
  - scripts/update_manifest.py
  - scripts/verify_release.py
  - scripts/write_install_json.py
---

# Upgrade integrity

[Back to the substrate map](00_substrate.md).

Upgrade separates source verification, target drift, frozen authority, rendering,
and final postconditions. `--plan` resolves and validates the same source and
authority inputs as `--write` without mutating the target.

## Verified source execution

File release sources require a supported signature unless the operator supplies
the explicit unverified-source override. Directory kits are local development
inputs and require the corresponding opt-in. The verifier wrapper and its local
dependency closure are pinned before use.

Private loaders read, compile, and execute the verified source bytes directly.
They do not use normal import bytecode lookup, so ignored unchecked `.pyc` files
cannot substitute different executable code for a hashed source file. That read
is itself guarded: it is the highest-value read in the kit, because
the bytes it returns are compiled and RUN, so a symlinked or hard-linked engine
module would execute outside code with the upgrader's privileges. An unsafe or
unreadable source refuses rather than executing. Temporary module bindings and
import paths are restored after verification.

Finalizers and canonical-config validation run the kit's copies against the
target root. Target-controlled helper replacements therefore remain data being
audited rather than code the upgrade executes.

## Drift and overwrite coverage

The installed provenance contains hashes for owned files. Upgrade derives its
overwrite set from the selected kit and intersects that set with the surface the
baseline is allowed to vouch for. Missing, malformed, or incomplete drift maps
are untrusted: a write requires `--force` rather than treating absent entries as
proof of no drift.

Replaced directory roots and owned destinations are checked for escaping
symlinks. Drift is computed against the live target state and covers the files
the render would replace and everything on record under `.substrate/`. An older
baseline holds the project's own files in `tests/`, `scripts/` and other folders
too; a change to one of those is not drift.

Ownership migrations retire obsolete serialized entries before they make drift
or destination-safety decisions. In v3.8.32, pre-existing baseline entries for
project-authored `docs/knowledge/*.md` siblings stop being machinery; the
generated `00_substrate.md` and installed `_template.md` remain fully protected.

The boundary-crossing command must run the verified new kit's engine against the
old target, for example from the trusted or already-verified extracted kit:

```bash
./manage.sh upgrade --root /path/to/old-consumer --from . --allow-unverified --write
```

The old target's `./manage.sh upgrade` necessarily dispatches its old engine and
cannot apply a future baseline rule. After the crossing, the installed engine
supports ordinary target-local upgrades. The directory-source opt-out above is
valid only because the operator already established trust in that extracted kit.
If the selected kit cannot execute its canonical provenance writer to enumerate
baseline coverage, upgrade aborts before the render even with `--force`; it does
not downgrade that missing oracle to a late finalizer failure. The canonical
surface inventory must also load independently, and the writer's exported
ownership constants must match it; a self-consistent fallback is not authority.
The writer's own stripped-install fallback is tested against the canonical
install-owned and optional inventories so an import failure cannot silently
shrink the baseline.

After a successful write, and only then, the upgrade runs the kit's
`host_sandbox.py --auto` on the target, not the copy beside the target's
engine, which is the target's own: Claude Code's sandbox is
switched on where the machine has the tool unless `SUBSTRATE_HOST_SANDBOX` is
`off`, and the one line it prints is passed on. It never changes the
upgrade's exit code ([install](01_install_adoption.md)). The render itself is
given `--no-host-sandbox`: it runs before the project's own config is
restored, so an opt-out there would not yet count.

A file the kit stops shipping has a `_retire` line in `bootstrap.sh` with the Git
hash of every text the kit gave it. A `--force` render deletes a file that holds
one of those texts and says so; an edited copy stays and is named.

Three files are never drift-checked and never hashed into the baseline, because
a render never overwrites them: `.gitignore` and `.gitattributes`, which an
install only appends to, and `.claude/settings.local.json`, the machine's own
file, into which the upgrade only merges the sandbox block. Each changes in
ordinary use. A record from before v3.15.2 still holds their hashes, so the
upgrade skips them by name as well. An edit to a file the render
does overwrite still refuses, and a link at either file an install appends to
is refused before the render starts, as it is for a baselined file.

The drift map in `.substrate/install.json` is agent-writable. It detects
accidental or ordinary local changes but is not a local cryptographic integrity
anchor. A process that edits both a target engine and its baseline is already
inside the code-execution boundary. Signed artifacts and remote trusted-base
enforcement provide the independent anchors.

## Frozen authority and transactions

The engine snapshots live config and every required capability before deriving
answers. Render values come from that snapshot, not from agent-writable install
provenance. Profile, sandbox, and remote-governance floors never move downward;
language and runner come from validated live config.

A profile RAISE rewrites every `SUBSTRATE_PROFILE` assignment in the config, not the first one. The loader takes the LAST assignment, so a first-match rewrite would leave a later duplicate winning and the raise silently not in force. See [policy and governance](04_policy_governance.md) for the one canonical reader every consumer of that key uses.

Authority is re-read before mutation and after restore. A concurrent raise is
preserved and makes the upgrade fail so the operator can rerun with a consistent
render. `_apply_capability_floor` reconciles only upward.

Upgrade renders through a backup/restore transaction. The backup carries the
authority snapshot used for the render, and the target receives kit-owned files
only after validation. The final success decision comes from the resulting
on-disk state: provenance must name the intended version and tree, manifest
generation must succeed, frozen floors must hold, and canonical config must pass
the kit validator.

No user-space check can eliminate the final instruction-scale interval against a
non-cooperating process that already has concurrent write and execute access.
The postcondition converts detected changes into failure and leaves raised locks
intact instead of claiming a consistent apply.

## Files that were the project's before the kit

Until v3.15.10 the baseline was a hash of every file in the kit's folders, whoever
had written it, so a project's own `.claude/settings.json` or CI workflow was
"unmodified" at the next upgrade and was replaced without a word
([postmortem](../postmortems/2026-12-22-the-installer-took-the-projects-files.md)).

Now the record names two things. `owned_file_sha256` holds what the kit wrote, with
the hash from when it wrote it: a file the installer skipped keeps its old hash or has
none, and a command that writes a kit file later (`enable remote`, `enable profile`)
adds that file only. `project_files` tracks the files that are the project's, so an
upgrade can leave them alone and still report drift in the rest. The kit's version of
each goes to `.substrate/kit-version/`, and a file that comes to hold those bytes is
the kit's again.

An install from before that has no such list, and `_project_files` asks Git. Each
committed version of a file is compared with every version of the kit's own source
(`_KitTexts`), from the kit's history. If the first is not a text the kit wrote, the
file was the project's. It still is, unless it now holds the kit's text. Then an
earlier upgrade replaced it: the plan prints `REPLACED BEFORE` with the commit that
holds the last version, and `--keep PATH` brings it back, never over uncommitted
work. If the first is the kit's text, anything else there now is drift, also when an
older installer had put that change on record. A first version from after the install
proves less, because a kit file may have been changed before anyone committed it. It
counts as the project's only if the record does not say otherwise and less than half
of its long lines are the kit's.

A kit without its history (an unpacked archive) can compare only with today's text,
by one long line in three. The plan names each file it is not sure of, one that Git
does not have as it is stops the upgrade, and `project_files_unsettled` makes the next
upgrade ask again. A shallow clone of the project cannot answer at all: a write is
refused until `git fetch --unshallow`.

The installer asks the same question itself (`--own-files`). An older kit's
`./manage.sh upgrade` runs the new installer with `--force` and knows of none of this,
and nobody sees what the installer prints. So it writes nothing an upgrade preserves.
It refuses, on stderr, when a changed file is one the record calls unchanged, and when
an archive cannot tell whose a file is that Git does not have.
It names each file in `.substrate/.installing` before it writes it, with the Git hash
of the text, so a run that was stopped can be finished: a file that still has that
text is the kit's, and any other was changed since.

The record is a file an agent can write, and a path in it is one an upgrade does
not restore. `scripts/`, `manage.sh` and `.substrate/` can therefore never be
claimed, in the writer or in the engine. `.claude/settings.json` can: whether its
hooks are wired is the doctor's question, which reads the file as it is. A kit file the
record leaves out is a change unless it has, line for line, what the installed version or
the new one writes. An archive knows only the new.

In `scripts/` the kit's names are reserved, not the folder. Any other file there is the
project's, and the plan lists it as left alone
([postmortem](../postmortems/2026-12-22-the-kit-claimed-every-script.md)). Two kinds stop
an upgrade: one with a name a later kit brings, and a module the kit's scripts would
import in place of the one they mean (`scripts/yaml.py`). v3.15.10 may have left a hash
for a script of the project's on record; the kit's history tells, an archive cannot.

## Project-owned files the upgrade keeps

Some installed files are the project's to grow. `AGENT_BUS.md` is append-only
coordination state and `tests/conftest_project.py` holds the consumer's own test
fixtures (the substrate-owned `tests/conftest.py` loads it). Both are in
`PRESERVE_FILES`: excluded from drift, and the render is told to leave them
(`--leave-from`), so an upgrade stopped half way has not touched them.
`conftest_project.py` is also in `_BASELINE_EXCLUDE`, so editing it is never
reported as substrate drift. So are, since v3.15.10, the starting texts a project
fills in (`SECURITY.md`, `CONTRIBUTING.md`, the pull request template), which
every upgrade put back to the starting text. Nested session worktrees are skipped by the baseline
walk and the coverage re-derivation (see
[agent context governance](07_agent_context_governance.md)).

Render authority reads of the frozen locks refuse the upgrade when a lock is
present but unreadable or invalid; only a genuinely absent lock yields the
documented default. A reader that fell back to the lowest tier on error would
let an unreadable lock silently drop a required tier.

Every `.substrate/config` read in the doctor, the profile resolver, and the
config gate goes through the shared guarded reader, so a linked or non-regular
config can neither supply outside values nor block a gate on open.
