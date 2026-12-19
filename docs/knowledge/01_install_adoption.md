---
purpose: Installation and adoption across new and existing repositories.
asserts:
  - bootstrap.sh::_safe_mkdir_p
  - bootstrap.sh::wappend
  - scripts/host_sandbox.py::def opted_out(root: Path) -> bool:
  - scripts/host_sandbox.py::def auto_hold(root: Path, home: Path | None = None) -> str:
  - scripts/run_python_gate.sh::_ruff_args
  - bootstrap.sh::AGENTS.md.kit
  - scripts/agent_instructions.py::KIT_COPY
  - scripts/agent_instructions.py::TOKEN_BUDGET
  - scripts/host_sandbox.py::settings.local.json
  - scripts/host_sandbox.py::def read_denied(deny: list, rel: str) -> bool:
  - scripts/substrate_doctor.py::def _env_exposure():
last_human_reviewed: 2026-12-19
covers:
  - bootstrap.sh
  - manage.sh
  - scripts/_substrate_config.sh
  - scripts/_substrate_root.py
  - scripts/agent_instructions.py
  - scripts/check_substrate_config.py
  - scripts/host_sandbox.py
  - scripts/lang_gate.sh
  - scripts/new_validator.py
  - scripts/run_python_gate.sh
  - scripts/substrate_doctor.py
  - scripts/substrate_profile.py
  - scripts/update_manifest.py
  - scripts/write_install_json.py
---

# Install and adoption

[Back to the substrate map](00_substrate.md).

Bootstrap installs the substrate into a new or existing repository. It renders
profile, language, runner, workflow, UI, sandbox, and remote-governance choices
as data in `.substrate/config`; the config parser validates a fixed key and value
grammar and never sources that file as shell.

## Write safety

Bootstrap creates directories through `_safe_mkdir_p` and routes file writes
through guarded helpers. Owned destinations and their real parents must remain
inside the target root. Write helpers replace leaves instead of following
symlinks or hard links, preserve the intended normal-dotfile modes, and verify
that the provenance finalizer produced a non-empty owned-file baseline that
vouches for the rendered `manage.sh`.

The shell installer still has a narrow check-to-write interval because it cannot
impose a mandatory OS lock on every process with repository access. It checks at
startup and again at each write. A non-cooperating writer may make installation
abort, but `--force` does not authorize an external write.

`--install-tools` runs the rendered `manage.sh setup` and fails the bootstrap if
setup fails. Interpreter selection falls back from `python3` to `python` only
where the installer explicitly supports that path.

Bootstrap seeds `AGENT_BUS.md` from its template only when none exists, and
adds `AGENT_BUS.md merge=union` to `.gitattributes` once, so two agents'
appends merge instead of conflicting. A consumer's own pytest fixtures go in
`tests/conftest_project.py`, which upgrades preserve; `tests/conftest.py` is
substrate-owned and replaced.

Bootstrap copies every `tests/*.py` except the kit self-tests named by
`_substrate_surfaces.py --consumer-strip-tests`. Those shipped files must pass the
kit's own ruff rule set with no local config, because a consumer may lint `tests/`
even though the kit's default `pyproject.toml` excludes it.

## Existing repositories

The substrate reserves `scripts/`. Project automation belongs in `tools/`,
`bin/`, or `project-scripts/`. Bootstrap warns when an existing project already
uses the reserved directory and refuses unsafe ownership conflicts unless the
operator chooses the documented force path.

Existing project configuration remains authoritative. Bootstrap does not
replace a pre-existing `pyproject.toml`. The Python gate filters substrate-owned
`scripts/` and `extras/` arguments before Ruff runs, while keeping consumer-owned
tests in scope. If every explicit Ruff path is substrate-reserved, the adapter
exits successfully instead of invoking a bare whole-repository scan.

Substrate runtime memory, the work-receipt store (`.substrate/receipts/`) and the
hooks' usage log (`.substrate/usage/`) are ignored in consumer Git state so hook
activity and receipts do not make commits perpetually dirty. Setup supports the project runner selected in
config and installs both substrate tools and the relevant project development
toolchain. Every package setup installs with pip is constrained by
`scripts/substrate-requirements.txt`, so a run gets the versions the kit was
tested with; without the pin file setup refuses to install anything. A failed
`uv sync` of the project toolchain does not stop setup, but it prints a warning
naming `SUBSTRATE_RUNNER` instead of passing unnoticed.

Bootstrap writes `.github/dependabot.yml` for the project's package ecosystem
and for GitHub Actions, with every action bump grouped into one weekly pull
request. The project entry excludes `scripts/`: the substrate's tool pins arrive
with kit upgrades, and a pip entry at `/` would otherwise propose bumps to
`scripts/substrate-requirements.txt`, which the strict trusted-base audit refuses
and which, once merged, makes upgrade refuse the drifted file. Bootstrap writes
that file only once, so `doctor` warns an install whose pip entry still scans
`scripts/` and names the line to add.

## Instruction text and the host sandbox

`AGENTS.md` is the project's file and an upgrade never overwrites it, so the
kit's part of it stays as old as the install. Bootstrap also renders the kit's
current text to `.substrate/AGENTS.md.kit`. `./manage.sh instructions` compares
the two above the line `## Project-specific instructions`. `--plan` prints the
difference. `--write` takes the kit's part, keeps everything from that line
down, and leaves the replaced file at `.substrate/AGENTS.md.previous`. An
earlier backup with other content is never overwritten: the next one is
`.previous.2`, then `.3`, up to 20, after which nothing is written. A slot that
holds something other than a plain file (a folder, a file with a second hard
link) is skipped. A line the project added above the heading counts as
kit text and is dropped; the plan shows it as removed. The doctor warns when the kit's part is older than the
copy, and when the whole file passes the 1,500-token estimate that
`context-report --budget` also uses. The template's own part stays 500 tokens
under that estimate.

Since v3.15.0 install and a written upgrade switch the sandbox on by default:
they run the kit's own `host_sandbox.py --auto`, which writes the block below
unless someone chose otherwise or the machine cannot run it. A choice is
`SUBSTRATE_HOST_SANDBOX="off"` in `.substrate/config` (what
`bootstrap.sh --no-host-sandbox` writes; the flag also skips the step on a
re-run that keeps an existing config), a config that is there but cannot be
read, or a settings file (local, project or user) that sets `sandbox.enabled`
to false or cannot be read (a link, or not plain JSON). A machine without the
tool (Seatbelt on macOS; bubblewrap and socat on Linux and WSL2) gets a line on
how to install it. Nobody reviews `.substrate/sandbox.json` at that point, so
`--auto` takes no network hosts and no `!` carve-out from it and keeps the
kit's own read-deny entries whatever it lists;
`enable host-sandbox --write` applies the file as written. It never fails the
install or the upgrade. The local settings file is this machine's: install
lists it in `.gitignore`, and a write adds it to `.git/info/exclude` when Git
answers that it would offer it for a commit. An exclude file that is a link,
a second hard link or over 1 MB is someone's own list and is left alone.

`./manage.sh enable host-sandbox` builds Claude Code's `sandbox` settings block
from `.substrate/sandbox.json` (`deny_read`, plus `allowed_domains` when the
network policy is an allowlist) and merges it into
`.claude/settings.local.json`. The vault's shared store
(`~/.agent-substrate/vault`, [the vault](13_vault.md)) and each secret dotenv
file the project holds join `denyRead`, a file by its path; `--check` and the doctor name one made since
([the shell guard](12_shell_guard.md)). It writes the local file because an upgrade
replaces `.claude/settings.json` whole. The merge only adds: it never removes
an entry or reopens a retry. The strict profile, or `--strict`, also sets
`allowUnsandboxedCommands: false` and `failIfUnavailable: true`. After writing,
`--write` reads the settings back as `--check` does and exits 1 when the block
is in the file and the sandbox is still off (the user's own settings say so)
or not strict where strict was asked for: the retry open, an
`excludedCommands` entry (the merge keeps one), or `failIfUnavailable` not
true. The shell guard reads strict by the same three keys. Both also exit 1 when this machine lacks the sandbox tool
(bubblewrap, or Seatbelt on macOS), and list entries already in a settings
file that the checks below would refuse; under strict those fail too.
`--allow-write` judges a path by where it leads: `~` is
expanded, links are followed before `..` is applied, and a leading `/` is read
as the disk root, the project and the settings folder in turn. It refuses the
disk root, the home folder and anything above it, anything above the project,
a path that overlaps a read-denied one or the user's Claude settings (their
folder, the settings file and `~/.claude.json`, each where it leads if it is
a link), and a path it cannot check (a glob, a `$VARIABLE`, `~name`, a space
at either end). A read-denied entry that starts with a glob names no one
place, so no path is compared with it; `--allow-write` prints each such entry.
An `allowed_domains` entry must be a host name: letters, digits, hyphens and
dots, with no port, path, space or address range. A wildcard is accepted only
as one `*.` in front of a full domain; there is no public-suffix list, so
`*.co.uk` passes. The sandbox covers shell commands on the Claude host only, and `go-live`
reports it in a `host_sandbox` row that never fails. When the project root holds
a `.env` file (the example files do not count) and the sandbox is not on, that
row is a warning and the doctor's security checks say the same: the shell guard
reads command text, so the file is one unnamed read away
([the shell guard](12_shell_guard.md)). The doctor lists the folder, reads no
file and prints only a plain file name; a folder called `.env` is not counted. `host_sandbox.read_denied` judges a `permissions.deny` list by the
`Read(...)` rule syntax Claude Code documents, the `!` carve-out included, and
the doctor uses it to tell a list that denies `.env` from one that only
mentions it.

## Source and installed layouts

Source-only assets under `templates/` and `extras/` are staged into consumer
locations under `.substrate/`. Code that can run in either layout resolves both
locations explicitly and treats an absent required asset as an error rather than
silently skipping work.

The source kit holds fourteen functional knowledge documents. A consumer install
gets one generated `docs/knowledge/00_substrate.md` with a live inventory of its
installed scripts. Upgrade preserves consumer-authored sibling knowledge docs
and does not add the thirteen source-only documents to the owned overwrite set.
The generated `00_substrate.md` and installed `_template.md` are provenance-owned;
additional project knowledge siblings remain governed context but stay outside
the upgrade drift baseline.

`doctor` reports operational readiness, integrity, hook wiring (each Claude
hook by its event, the tools its matcher covers as a pattern, and a command
that runs its script), and configured governance; it warns when the pre-push hook that runs the test suite is missing. Offline doctor and go-live checks do not claim live remote protection
or a sandbox backend that the host cannot prove. Its stripped-install ownership
fallback is parity-checked against the canonical surface inventory so a missing
helper import cannot silently remove newly governed files from the readiness
scan.

The same refusal to overclaim applies to its memory row, which delegates to
`memory_log verify --anchor` and reports what that actually proved: `pass` for an
anchor confirmed against the remote, `pass` for a local anchor in a repo with no
remote (offline-complete is the documented base, so local is then the strongest
anchor obtainable), `warn` when an origin exists but does not publish it, and
`fail` for a strict repo with an unpublished anchor or a local note that
disagrees with the remote.


A present-but-unusable `.substrate/config` is tampering, not an absent config.
`is_file()` is false for a FIFO, a socket, and a dangling symlink, so treating
such a file as missing would let every default through; the gate distinguishes
absent from unreadable and fails closed on the latter, matching how the frozen
`required_*` locks behave.

`manage.sh enable profile <tier>` rewrites EVERY `SUBSTRATE_PROFILE` line in `.substrate/config`. Rewriting only the first would leave a later duplicate winning, so the command would print success over a config that still resolves to the old tier; the doctor's reported profile comes from the same canonical parser every other reader uses.
