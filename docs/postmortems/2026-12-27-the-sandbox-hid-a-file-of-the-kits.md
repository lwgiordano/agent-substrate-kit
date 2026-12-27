---
date: 2026-12-27
severity: high
caught_by: operator
related_commits:
  - WORKING (a commit passes inside Claude Code's sandbox)
gates_added:
  - tests/test_existing_projects.py::test_no_file_the_kit_installs_is_one_its_own_read_rules_hide
  - tests/test_existing_projects.py::test_git_commits_in_the_sandbox_of_a_mac
  - tests/test_existing_projects.py::test_a_file_the_kit_no_longer_ships_is_taken_out
  - tests/test_existing_projects.py::test_a_retired_file_that_is_not_the_kits_text_stays
  - tests/test_host_sandbox.py::test_the_sandbox_lets_shell_commands_read_the_dotenv_templates
  - tests/test_host_sandbox.py::test_a_template_that_somebody_denies_stays_hidden
  - tests/test_host_sandbox.py::test_a_link_with_a_templates_name_is_not_let_through
  - tests/test_host_sandbox.py::test_tracked_files_the_sandbox_hides_are_counted_and_not_named
  - tests/test_nested_worktrees.py::test_a_path_the_sandbox_holds_empty_is_left_out_and_said
  - tests/test_nested_worktrees.py::test_a_device_over_a_surface_is_still_refused
---

# The sandbox hid a file of the kit's

## What happened

An install or an upgrade since v3.15.0 switches Claude Code's OS sandbox on. In a
project on v3.15.12, on a Mac, Claude could not commit: Git and pre-commit
stopped at `scripts/check_secrets.py` with "Operation not permitted". Claude had
to ask to run each commit outside the sandbox.

Claude Code hands every `Read(...)` deny rule to its sandbox as a hidden path.
The kit's rule `Read(./**/*secret*)` matches that file, a shim of two lines left
from v3.9.1 for configs that still named the old path of the leak scanner. The
real sandbox was then run on Linux, on fresh installs and on a copy of a project
like the reported one. Three more things came up:

- The sandbox does not get the `!` exceptions of the rules, so a tracked
  `.env.example` stops a commit in the same way.
- On Linux it lays `/dev/null` over settings paths that a command must not
  create, `.mcp.json` among them. The agent check refuses devices, so it blocked
  every commit there.
- The generated page `docs/knowledge/00_substrate.md` lists what is in
  `scripts/`. Deleting the shim by hand made the drift check fail.

## Why it happened

v3.9.1 found that the scanner's name matched the kit's own rules, renamed it and
kept the old name as a shim. A test looked for files with protected names and
made an exception for the shim. That was harmless while the rules only held
Claude's own file reads. v3.15.0 made the sandbox the default, and from then on
the same rules held Git as well.

## Why our tooling didn't catch it

The sandbox tests read the settings block and ran a probe command. None ran a
commit in the sandbox in a project with the kit installed.

## Preventative gate added

- The shim is gone. The installer takes it out of a project when its text is one
  the kit shipped, before it writes the page that lists `scripts/`. An edited
  copy stays and is named, and so is a project's config that still calls it.
- The sandbox block lists the exact path of each dotenv template in the root or
  tracked by Git that no rule or list denies. The first version used a wildcard.
  The rules Anthropic's sandbox package generates for a Mac showed that it left
  the root's own template hidden, and a security read found that it opened the
  name inside folders the rules hide. A link with such a name is left out.
- `--check` compares `allowRead` entries with the Read rules, the vault's store and
  absolute patterns too, and prints an entry only when it is short and plain.
- The agent check leaves out a `/dev/null` device that Git does not track. A
  tracked path hidden the same way is still a BLOCK.
- `./manage.sh doctor` and `enable host-sandbox --check` count the project's own
  tracked files that the rules hide.
- A test installs each profile and applies the rules without their exceptions to
  every file. Another commits in Seatbelt, the Mac's sandbox, and runs in the
  macOS job.

Four rules about session worktrees had no test: the code shape report, the
CODEOWNERS list (with and without an answer from Git) and the upgrade's file
list. They have one each now.

What this does not close:

- A project's own tracked file with "secret" or "credential" in its name still
  stops a commit in the sandbox. The kit cannot tell whether it holds one.
- With unstaged edits beside the staged ones, pre-commit saves a patch under
  `~/.cache`, which the sandbox does not let it write. Claude then asks.
- On Linux `git add -A` in the sandbox stops at the empty devices. Adding files
  by name, or `git add -u`, works.

## Carry-forward rule

When a protection becomes the default, do a day's ordinary work under it: install
the kit, change a file and commit, with the protection on.
