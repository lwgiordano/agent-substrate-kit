---
date: 2026-12-17
severity: high
caught_by: external-audit
related_commits:
  - cb4c862 (v3.15.0, the audited commit; the behaviour is as old as the packager and was reproduced on the v3.11.0 tag)
  - WORKING (the archive is built from the tracked files and read back before signing)
gates_added:
  - scripts/release_inventory.py
  - tests/test_project_status.py::test_release_package_really_leaves_out_local_state
  - tests/test_project_status.py::test_a_package_holds_tracked_files_and_refuses_private_names
  - tests/test_project_status.py::test_the_source_identity_names_paths_and_modes_not_only_contents
  - tests/test_project_status.py::test_the_finished_archive_is_checked_against_the_tracked_files
  - tests/test_project_status.py::test_a_signed_build_of_uncommitted_changes_is_refused
  - tests/test_hook_scripts.py::test_package_release_excludes_local_venv_end_to_end
  - tests/test_project_status.py::test_a_private_name_never_ships
  - tests/test_project_status.py::test_the_archive_is_a_new_file_not_a_link_someone_left
---

# A release archive held whatever was in the folder

## What happened

An independent audit of v3.15.0 built two smoke packages from two clones of one
commit and put four harmless marker files in one clone: `.env`, `.env.local`,
`.claude/settings.local.json` and `.substrate/vault-index.json`. All four were in
that clone's zip. The hygiene check said clean, the smoke test passed, and the
manifest named the same commit as the control with no `-dirty` suffix. The same
happened on the v3.11.0 tag. The audit also renamed a file between two builds
and got the same `source_tree_sha256` for both.

No private file was published. The seven archives attached to GitHub releases
(v3.7.18 to v3.7.24) were each compared with the tree at their tag on
2026-12-18, and each holds exactly the tracked files.

## Why it happened

`package_release.sh` built the zip with `zip -r` over the kit's folder and a
list of paths to leave out. A list of what to leave out is complete only for
the files its author thought of. It named caches and the kit's own state
stores. It did not name a dotenv file, because the kit's folder never had one
until the vault could write one there, nor the machine's Claude settings,
which v3.15.0 began writing by default.

The dirty check asked Git about tracked files only (`--untracked-files=no`), so
a file that was never committed could not make the label dirty. The source hash
was built by hashing each file, keeping the digests, sorting them and hashing
the list: the paths and modes were thrown away before the final hash.

## Why our tooling didn't catch it

`test_release_package_really_leaves_out_local_state` planted a receipt, a usage
log and a planning note, which are the three stores the leave-out list names,
and found them left out. It tested the list against itself. It also built from
a copy of the kit without `.git`, so nothing compared the archive with what Git
tracks. A second end-to-end packaging test looked for the zip under the kit's
old folder name, did not find it, and returned without asserting anything; it
had been passing that way in every checkout.

## Preventative gate added

- `scripts/release_inventory.py` is the one place that decides what a release
  holds. `build` writes the zip from `git ls-files`; a folder that is not the
  top of a Git checkout is refused. A tracked file on the never-ship list
  stops the build.
- `verify` reads the finished zip back and requires exactly the tracked files,
  each with its mode and content. `package_release.sh` runs it before signing.
- The source identity is one line per file, `<git mode> <sha256>  <path>`,
  sorted by path, hashed. A rename or a mode change changes it and a timestamp
  does not; two builds of one commit are the same bytes.
- A signed build of a tree with uncommitted changes is refused.
- The audit's own experiment is the test: the four marker files and four more
  are planted in a checkout of the kit, and the second build must equal the
  first in members, identity and bytes.
- The test that asserted nothing now reads the folder's name and fails when
  the build fails.

## What a security review of the fix found

No way for an untracked file to enter, and every tampered archive it tried was
refused. Four points were fixed before release. The dirty check asked
`git status`, which says nothing about a changed file marked skip-worktree or
assume-unchanged, so a signed archive could differ from the commit it named:
each file's bytes are now compared with the commit's tree. The never-ship list
missed common credential names (a direnv file, Git's stored credentials, a
Terraform state file, a kube config) and matched the machine's own files at the
top level only. The archive's temporary file could be a link someone left. And
the zip could be swapped between the check and the signature: the script now
signs only bytes whose hash is the one the check reported.

A second review found one more disguise and two places where the fix
over-reached. A Git replace ref on HEAD made a changed tree read as the
commit's own: the comparison now runs with replace refs off. The checksum and
the manifest were written through a link left at their names: each output is
now removed first and written as a new file. And the widened never-ship list
refused ordinary names (`docs/secrets.md`, a module named `secrets.py`, any
nested `dist/` folder), which would have stopped a later release for no
reason: a store of secrets is now told by its whole name, and `dist/` means
the packager's own folder at the top.

## Carry-forward rule

What goes into something that leaves the machine is chosen from a reviewed list
of what belongs, never from everything present minus a list of what does not.
A test of a filter plants what the filter does not name.
