---
date: 2026-12-17
severity: high
caught_by: external-audit
related_commits:
  - 6638444 (v3.15.0: an install switches Claude Code's sandbox on where the machine has the tool)
  - WORKING (the three never-overwritten files leave the baseline; both Mac failures fixed; a Mac job in CI)
gates_added:
  - tests/test_hook_scripts.py::test_upgrades_survive_what_ordinary_use_changes
  - tests/test_hook_scripts.py::test_upgrade_overwrite_set_parity_with_bootstrap
  - tests/test_hook_scripts.py::test_a_system_folder_is_protected_where_it_is_a_link
  - tests/test_hook_scripts.py::test_upgrade_refuses_a_link_at_a_file_it_never_overwrites
  - .github/workflows/macos.yml
---

# Green on Linux, red on every Mac, and an upgrade that refused ordinary use

## What happened

An independent audit ran `./manage.sh check` on a Mac at v3.15.0. It failed with
two of the kit's own tests, on a commit whose Linux CI was green:

1. `test_upgrade_overwrite_set_parity_with_bootstrap` found one file the upgrade
   did not account for, `.claude/settings.local.json`. Since v3.15.0 an install
   writes it wherever the machine has the sandbox tool. Every Mac has it. The
   Linux runner has neither bubblewrap nor socat at that point, so the file was
   never written there.
2. `test_more_deletes_of_protected_folders` expected `rm -rf /etc` to be
   refused. The rule counted the parts of the resolved path, and on macOS `/etc`
   is a link to `/private/etc`, which has one part more.

The first was not only a test. The install record hashed that file, and it also
hashed `.gitignore` and `.gitattributes`. Claude Code writes the settings file
each time a permission is saved; the vault and people add lines to
`.gitignore`. After the first such change every later upgrade refused with
"locally-modified machinery files". Replaying the operator's own path (install
3.14.0, upgrade to 3.15.0, save a permission, upgrade, save another, upgrade)
refused at the third upgrade.

## Why it happened

The sandbox default was tested with stand-ins for the tool in the tests written
for it, and nowhere else. Every other test that runs an install took whatever
the machine had, and the only machines that ran the suite had nothing. The
delete rule was written and tested on Linux, where no system folder is a link.

The baseline treated every file under an owned folder as kit machinery. Three
files are not: the render only appends to two of them and never touches the
third. The bus file had been taken out of the baseline for the same reason in
v3.9.1 (lesson L39), one file at a time.

## Why our tooling didn't catch it

CI ran on one operating system. The local runs before each release were in a
Linux container without the tool. The upgrade tests ran one upgrade, or two with
nothing changed between them, so no test held a baselined file that had since
changed in ordinary use.

## Preventative gate added

- `.gitignore`, `.gitattributes` and `.claude/settings.local.json` are never
  hashed into the install record and never drift-checked
  (`substrate_upgrade.NEVER_OVERWRITTEN`). A test runs three upgrades with a
  saved permission and an added line between them, with an old record that
  still holds the hashes, and checks that an edit to a script the render does
  overwrite still refuses.
- The parity test runs both cases on every machine: stand-ins for the tool, and
  `--no-host-sandbox`.
- A system folder is judged as typed and as resolved, and `/private/<name>`
  counts as one. A test stands in for the links, so Linux runs the Mac case.
  A wildcard that takes every entry of a system folder named by its own path
  (`/etc/*`), or a top-level folder (`/e*`), is refused like the folder. A
  review of the first version of that rule found it also refused `rm -rf *`
  in a project that sits right under the root, as `/app` does in a container,
  and `/tmp/*`: both pass now, and a test holds each.
- A link at `.gitignore` or `.gitattributes` is refused before the render
  starts. A link at the machine's settings file is not: the render never
  writes it.
- `.github/workflows/macos.yml` runs setup, the doctor and the full check on a
  Mac for every pull request.

## Carry-forward rule

A test that takes what the machine happens to have passes where the machine
lacks it and proves nothing about the machines that have it. Stand in for the
tool, run the case with and without it, and run the suite on each operating
system the kit claims to support.

A file belongs in a drift baseline only if a render overwrites it.
