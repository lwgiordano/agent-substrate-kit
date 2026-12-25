---
date: 2026-12-25
severity: medium
caught_by: operator
related_commits:
  - WORKING (the file rule reads the kit's own scripts)
gates_added:
  - tests/test_existing_projects.py::test_a_projects_own_scripts_are_not_held_to_the_kits_file_rule
  - tests/test_existing_projects.py::test_the_kits_scripts_in_a_project_are_still_held_to_it
  - tests/test_existing_projects.py::test_a_tree_not_known_to_be_a_project_has_every_script_read
  - tests/test_existing_projects.py::test_a_kit_script_the_record_leaves_out_is_still_read
  - tests/test_hook_scripts.py::test_the_list_of_the_kits_scripts_is_the_folder
  - tests/test_existing_projects.py::test_the_kits_evals_pass_in_a_project_with_scripts_of_its_own
---

# The kit's coding rule held a project's script

## What happened

A project upgraded to v3.15.11 and could not commit. One of its own scripts read
a file in its own repository with `ROOT.read_text()`, and `check_raw_file_io.py`
refuses that. The message told the owner to use the kit's guarded helper, or to
add an exception to a file of the kit's that the next upgrade replaces.

The same check read a project's own `extras/` folder. Two evals run it on a copy
of `scripts/`, so `./manage.sh evals` failed in such a project as well.

## Why it happened

The rule is about how the kit's code is written: its scripts run on a repository
that somebody else may have prepared. The check took every `.py` file in
`scripts/` for the kit's. It also reads `extras/`, because the kit's files there
become `scripts/` in some profiles. That is true in the kit's own repository. In
an installed project that folder is the project's.

This is the fault of the
[v3.15.11 postmortem](2026-12-22-the-kit-claimed-every-script.md) in a second
place. That release fixed the upgrade and did not look for other readers of the
folder.

## Why our tooling didn't catch it

The tests ran the check on the kit's own scripts and on copies with a planted
fault. None ran the checks of an installed project that has a script of its own.

## Preventative gate added

- In an installed project the check reads the scripts named in `KIT_SCRIPTS`,
  a list that a test compares with the folder. When it passes it counts the
  files it left out, and `--list-unresolved` names them.
- It reads every file in the kit's own checkout and in a tree with no install
  record.
- Every commit hook that runs a script of the kit's was run on six kinds of
  project script, in both profiles. This was the only one that applied a rule of
  the kit's own.

The first version took the names from the install record. The security review of
this change found two ordinary states where that leaves a file of the kit's out.
A kit script that was edited gets no hash when the record is lost and the
installer runs again, and a kit installed into its own checkout has a record that
names nothing in `extras/`.

What this does not close:

- `check_python_syntax.py` still fails on a project's script that the kit's
  Python cannot parse.
- A project whose install record was deleted still has its own scripts read. Its
  commits are refused until the installer or an upgrade writes the record again.
- Running a later kit's installer over an older install without `--force` adds
  the new scripts and keeps the old list, so a script the later kit brings is
  taken for the project's until an upgrade replaces the list.

## Carry-forward rule

When a check reads a folder, decide whose files the rule is about, and run it in
a project that has files of its own there.
