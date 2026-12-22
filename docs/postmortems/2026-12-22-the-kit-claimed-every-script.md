---
date: 2026-12-22
severity: medium
caught_by: operator
related_commits:
  - WORKING (only the kit's own names in scripts/ are the kit's)
gates_added:
  - tests/test_existing_projects.py::test_a_script_of_the_projects_own_stops_no_upgrade
  - tests/test_existing_projects.py::test_a_script_the_kit_would_import_by_mistake_stops_the_upgrade
  - tests/test_existing_projects.py::test_a_script_v3_15_10_left_on_record_is_named_when_the_kit_brings_one
  - tests/test_existing_projects.py::test_the_scripts_of_a_higher_profile_stay_on_record
  - tests/test_existing_projects.py::test_a_file_name_starts_no_line_of_its_own_in_the_plan
---

# The kit claimed every script in the folder

## What happened

An upgrade of a real project from v3.7.24 to v3.15.10 stopped with "1
locally-modified machinery file(s) would be overwritten" and named a `.jsx`
file the project had written itself. The kit has no such file and the upgrade
would not have touched it. The advice was `--force`, or to move the file.

The same held for any `.py` or `.sh` file a project added to `scripts/`, on a
fresh install of the newest version too. `./manage.sh new-validator` writes one
there, so using that command stopped every later upgrade.

## Why it happened

v3.15.10 taught the upgrade which files are the project's, and left `scripts/`
out, because a path there may not be claimed as the project's in the install
record. That rule is about the kit's own files. It was applied to the folder:
whatever was recorded there was compared by hash, and whatever was not recorded
was called unverifiable. Older installs hashed the whole folder, and the upgrade
to v3.15.10 took those entries over.

## Why our tooling didn't catch it

The tests put a project's own script at a name the kit has, or one a later kit
brings. None had an ordinary script and then upgraded. The comment beside the
scan said that project files never live there.

## Preventative gate added

- What an upgrade asks about in `scripts/` is what it would write. The plan
  lists the other files there as left alone.
- A module or package that the kit's scripts would import in place of the one
  they mean still stops it, under a heading of its own. The security review of
  this change found the first version let a package named after a kit module
  through when that module is imported by a name in a string.
- The install record no longer holds a hash for a script the kit does not have.
  What v3.15.10 left there is compared with the kit's history.

What this does not close. A release archive has no history. If a later kit in
that form brings a script with the name of one that v3.15.10 left on record,
and the project never changed it, it is replaced without being named.

## Carry-forward rule

Reserve the names you use, not the folder they are in. Before a check says a
file would be overwritten, have it ask the code that writes.
