---
date: 2026-12-22
severity: high
caught_by: self-audit
related_commits:
  - WORKING (the install record lists the project's own files, an upgrade leaves them alone, and names those an earlier one replaced)
gates_added:
  - tests/test_existing_projects.py::test_an_install_keeps_the_projects_files_says_so_and_records_them
  - tests/test_existing_projects.py::test_an_upgrade_leaves_the_projects_own_files_alone
  - tests/test_existing_projects.py::test_an_upgrade_of_an_older_install_finds_them_in_git
  - tests/test_existing_projects.py::test_files_an_earlier_upgrade_replaced_are_named_and_keep_brings_one_back
  - tests/test_existing_projects.py::test_every_file_the_kit_writes_is_kept_when_it_was_there_before
  - tests/test_existing_projects.py::test_a_route_that_does_not_know_whose_a_file_is_replaces_none_and_does_not_say_none
  - tests/test_existing_projects.py::test_a_clone_with_part_of_the_history_is_asked_about_and_not_guessed
  - tests/test_existing_projects.py::test_an_install_that_stopped_half_way_still_knows_whose_files_they_were
  - tests/test_existing_projects.py::test_a_file_not_committed_before_an_older_install_is_told_by_its_text
  - tests/test_existing_projects.py::test_the_record_cannot_claim_a_file_the_kit_reserves
  - tests/test_existing_projects.py::test_running_the_installer_again_does_not_put_a_change_on_record
  - tests/test_existing_projects.py::test_a_weakened_kit_file_is_not_called_the_projects
  - tests/test_existing_projects.py::test_a_text_is_the_kits_when_some_version_of_the_kit_wrote_it
  - tests/test_existing_projects.py::test_a_path_the_kit_ships_from_now_on_is_still_the_projects
  - tests/test_existing_projects.py::test_a_kit_file_changed_before_its_first_commit_is_not_the_projects
  - tests/test_existing_projects.py::test_an_older_engine_is_stopped_before_it_replaces_what_nobody_was_told_of
  - tests/test_existing_projects.py::test_the_installer_run_again_with_force_keeps_what_an_upgrade_keeps
  - tests/test_existing_projects.py::test_a_file_of_the_projects_at_a_reserved_path_stops_the_install
  - tests/test_existing_projects.py::test_a_kit_file_changed_after_a_stopped_install_is_not_put_on_record
  - tests/test_existing_projects.py::test_a_file_an_upgrade_keeps_stops_no_older_engine
  - tests/test_existing_projects.py::test_an_older_engine_with_a_release_archive_replaces_nothing_git_does_not_have
  - tests/test_existing_projects.py::test_a_file_with_the_kits_text_is_no_change_where_the_record_is_short
  - tests/test_existing_projects.py::test_an_install_that_stopped_inside_a_skill_folder_is_finished
  - tests/test_existing_projects.py::test_a_weakened_file_that_was_taken_off_the_record_is_named
  - tests/test_existing_projects.py::test_a_run_that_was_stopped_lowers_no_lock
  - tests/test_existing_projects.py::test_an_upgrade_after_enable_remote
  - tests/test_existing_projects.py::test_a_profile_change_asks_before_it_takes_the_projects_hooks
  - tests/test_existing_projects.py::test_an_upgrade_that_is_stopped_loses_nothing_and_can_be_run_again
  - tests/test_existing_projects.py::test_a_last_line_without_a_newline_is_still_a_rule_after_the_install
  - tests/test_existing_projects.py::test_an_upgrade_takes_apart_the_lines_an_older_install_joined
  - tests/test_existing_projects.py::test_a_changed_test_of_the_projects_own_is_not_drift_and_a_kit_file_is
  - tests/test_existing_projects.py::test_the_starting_texts_a_project_fills_in_survive_an_upgrade
  - tests/test_existing_projects.py::test_commit_hooks_lint_the_projects_files_and_not_the_kits
  - tests/test_existing_projects.py::test_a_folder_inside_a_repository_is_refused
  - tests/test_existing_projects.py::test_doctor_says_when_the_projects_own_config_runs_none_of_the_kits_checks
---

# The installer took the project's files for its own

## What happened

The installer never overwrites a file that is already there. It prints `SKIP`
and goes on. At the end it hashes every file at a path the kit owns into
`.substrate/install.json`, as the baseline a later upgrade compares with.

The skipped files were hashed too. So the record said that a project's own
`.claude/settings.json`, `.pre-commit-config.yaml` and CI workflow were files
the kit had written. The next upgrade found them equal to the baseline, took
them for unmodified kit files, and replaced them with the kit's. It printed
nothing about it. The project's version was left in Git history, for anyone
who noticed.

Three more defects sat on the same line between the kit's files and the
project's:

- `SECURITY.md`, `CONTRIBUTING.md` and the pull request template are starting
  texts for the project to fill in. Every upgrade put the starting text back.
- The baseline covers whole folders, `tests/` among them. A change to a test
  of the project's own counted as "locally-modified machinery", and every
  later upgrade refused.
- The commit hooks handed the kit's own files to the project's linter and
  formatter. In a project with its own `pyproject.toml` the first commit failed
  on them, or reformatted them, after which the upgrade refused those as well.

An install into a folder of a monorepo ran `git init` there. The hooks went
into that new repository, a commit in the real one ran none of them, and the
doctor passed.

A project's `.gitignore` whose last line had no newline lost that rule. The
installer added its lines with `>>`, so `private.txt` became
`private.txtdocs/CURRENT_SESSION.md`, which ignores neither file. The next
`git add -A` took `private.txt`.

## Why it happened

Ownership was decided by path alone. The kit's inventory says which paths it
writes to, and every later step read "a file at one of those paths" as "a file
the kit wrote". The one moment at which the two can be told apart is the first
install, and it threw the answer away.

The first version of this fix repeated the mistake one step later. It taught the
new upgrade engine to ask Git, and wrote an empty list wherever nobody had asked.
An independent review then lost the same files by four ordinary routes: the
project's own older `./manage.sh upgrade`, which runs the new installer and record
writer but not the new engine; a second run of the installer; a shallow clone; and
an install that had stopped half way. Each left a record that said the project
had no files of its own, which switched the question off for good.

The second version asked everywhere and still kept the old baseline: a hash of the
kit's whole folders, with the project's files subtracted. A second review found
thirteen more faults, and most had that one cause. A list made by subtraction is wrong
for every file nobody thought to subtract. Running the installer again put a weakened
settings file on record as the kit's own text. A path the kit began to ship later was
the kit's from the start. `enable remote` installed a workflow that was on no list, and
the next upgrade refused over it. The guess by common lines called a short CI file of
the project's the kit's, and a weakened file of the kit's the project's.

A third review, of that version, found the question answered too quickly. A kit file
changed before its first commit has no kit text in Git, so every version there read as
the project's, and a security workflow with its jobs taken out was "yours, left as it
is". And where the answer was "changed", the older upgrade command, which prints nothing
of what the installer says, replaced the file unnamed. The same review found that the
installer run again with `--force` put starting texts over `AGENTS.md` and the history,
and lowered a strict project to standard.

A fourth review found that the refusal added for this was too wide and too narrow. It
stopped every ordinary upgrade of a project that had edited `AGENTS.md`, which no
upgrade writes over. And with a release archive, which cannot tell whose a short file
is, it said nothing: the older command replaced a file that Git did not have.

A fifth review found that a file with "the kit's text" and no entry in the record was
excused, and that the kit's text meant any set of the kit's lines, from any version. A
guard script with `return 0` as its first line has only such lines. The text now has to
be the installed version's or today's, line for line. It also found that a run after a
stopped one took a strict project's lock, because the rule that keeps the options left
stopped runs out.

## Why our tooling didn't catch it

Every install and upgrade test started from an empty folder. There the two
readings agree. The release matrix installs into fresh projects in several
languages, and none of those had a file of its own at a path the kit uses.

## Preventative gate added

- The record names what the kit wrote (`owned_file_sha256`), with the hash from when
  it was written, and the files the project had (`project_files`). Nothing is hashed
  because of where it lies. The kit's version of a kept file is put in
  `.substrate/kit-version/`, and the installer says `KEPT` and where that is.
- An install from before this release has no such record. The upgrade compares each
  committed version of a file with every version the kit's own history has of it,
  keeps what is still the project's, and prints `REPLACED BEFORE` with the commit that
  holds each file an earlier upgrade replaced. `--keep PATH` brings one back.
- The installer asks the same question before it writes, so an older engine that
  runs it with `--force` replaces none of them. A route that could not be sure marks
  its answer as not settled, and the next upgrade asks again. A shallow clone is
  refused, with the command that completes it.
- When a changed file is one the record calls unchanged, that older engine is stopped
  with a message, because nobody would see the name otherwise.
- The installer notes each file and the hash of its text before it writes it, so a
  stopped run is finished by the next. An upgrade no longer writes the texts it means
  to keep, and neither does the installer when it is run again.
- A file of the project's at a reserved path that the kit needs stops the install.
- The kit's commands that write a file of its own afterwards record that file, and
  `enable profile` asks before it takes the project's commit config.
- A last line without a newline is ended before anything is added, and the next
  upgrade takes the joined lines apart and names files that got into Git meanwhile.
- One test puts a file of the project's at every path the kit writes and takes it
  through an install and an upgrade, so a path written by a line of its own in the
  installer is not left to a list of examples.
- The record is a file an agent can write, so `scripts/`, `manage.sh` and
  `.substrate/` cannot be claimed in it.
- Lint, format and drift ask one function which files are the project's.
- The release matrix has a project with files of its own.
- The doctor reads what a commit would run: the project's commit config, the
  hook that is installed, and `core.hooksPath`.

What this does not close. A kit unpacked from an archive has no history to compare
with, so there a short file of the project's can pass for the kit's. The plan says
that it cannot be sure, and it replaces nothing that Git does not have. A project's own
older upgrade command shows no such plan: with an archive it can replace a committed
file unnamed, and `git diff` afterwards is where that shows. An archive also knows no
older text of the kit's, so it asks about a workflow that `enable remote` of an older
kit wrote. A file that was never committed and holds only lines of the kit's is asked
about, because it may as well be the kit's with a line taken out. And the record is a
file an agent can write: whoever puts a weakened file's own hash there has it taken for
the kit's until the next upgrade restores it.

## Carry-forward rule

Record what you wrote when you write it. A path says where a file is, not who
wrote it, and a list made by taking things away is wrong for whatever was
forgotten. When something is not known, say so in the record: an empty answer is
read as "none" by everything that comes after.
