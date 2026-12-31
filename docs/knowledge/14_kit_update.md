---
purpose: The kit-update command, which updates the kit's own copy and every project it is installed in.
asserts:
  - kit-update.sh::KIT_UPDATE_TERMINAL
  - scripts/kit_update.py::def _at_a_terminal
  - scripts/kit_update.py::def read(where: Path, *args: str) -> str:
  - scripts/kit_update.py::--no-overwrite-ignore
  - scripts/kit_update.py::def _account_home
  - scripts/kit_update.py::def notice(project: Path, home: Path | None = None) -> str:
  - scripts/kit_update.py::CHECK_EVERY = 24 * 3600
  - scripts/session_handoff.py::def _newer_kit
last_human_reviewed: 2026-12-31
covers:
  - kit-update.sh
  - scripts/kit_update.py
  - tests/test_kit_update.py
---

# kit-update

[Back to the substrate map](00_substrate.md).

`bash kit-update.sh --setup`, run once in the kit's own clone, adds the command
`kit-update`. From then on that one word updates the clone and every project
below the home folder that has the kit. It is a wrapper around
`substrate_upgrade.py --write` ([upgrade integrity](02_upgrade_integrity.md)),
which still decides what an upgrade may touch. `kit-update.sh` only finds a
Python the kit can run on. Projects get `scripts/kit_update.py` too, for the
notice below. Started there as a command, it exits 2.

## One run

1. The clone must have no uncommitted change (a `.DS_Store` does not count). It
   is switched to `main` and fast-forwarded. If that changed it, the version
   that arrived takes over the process, so a fix to this command is used by the
   run that brings it.
2. Projects are folders with `.substrate/install.json`, at most five levels
   below home. Hidden folders, `Library`, `AppData`, `node_modules` and virtual
   environments are not searched. Other clones of the kit count too, when they
   are on `main` and have the same origin.
3. Everything found is listed with what would happen to it, and one question
   covers all of it. Git runs commands that a repository's config names, and
   anything that can write below home can plant a repository. So until the
   answer, `read()` is the only way Git is used on what was found: commands that
   start nothing of the kind, with every transport refused. Whether a project has
   unsaved work, or GitHub has something newer, is looked up after the yes.
4. For each project: a full copy goes to `~/.substrate-backups/<time>/`, commits
   GitHub has that the project lacks come in by fast-forward, and the upgrade
   runs. A fast-forward that would replace a file Git ignores there, or touch
   unsaved work, is refused. Git is told to start no upkeep of its own, which
   newer versions run in the background while the copy is made.
   The files that were unsaved before are compared with the copy. If one differs,
   nothing is committed.
5. The commit holds only paths that had no unsaved change before. With files
   already staged, or no first commit, nothing is committed.
6. A second question covers the pushes and names the commits that would go. It
   is asked again on the next run if the answer was no. The push names the
   commit that was listed, the one branch, and the commit the list began at. So
   it is refused when GitHub is somewhere else by then, and a commit made while
   the question waits stays here. A bare `git push` would send what the project's
   config says. A
   branch that follows one of another name is upgraded and not offered.

A second clone of the same remote branch, and a project whose branch on GitHub
has the upgrade already, take it from GitHub. Upgrading them as well would leave
two histories for one branch. When Git cannot fast-forward, the project is left
as it is and the run says what to tell Claude.

A yes counts only from a terminal. Without one each question is a no, so an
agent's or a schedule's run updates the clone and lists what it found. This stops
a mistake, not an attack: a program that makes a terminal of its own can type,
and on Windows `KIT_UPDATE_TERMINAL` stands for one. The lists are cut to
characters that cannot move the cursor, so no name or commit subject hides a line
before a question. What `git push` and the project's hooks print is not filtered.
One yes covers every folder listed.

## The notice at session start

After the set-up, a session that starts fresh in a project with an older kit
gets one line that asks the agent to tell the person about `kit-update`. A
resumed or compacted session gets none.

- The version comes from the clone's `origin/main`, so nothing waits for the
  network. At most once a day a `git fetch` of the clone is started in the
  background for the next session
  ([ADR 0006](../decisions/0006-session-start-may-fetch-the-kit.md)).
- `~/.agent-substrate/kit-update.json` names the clone. A project's settings can
  set variables for its hooks, so the home folder comes from the account database
  and Git gets no `GIT_*` variable of the project's. A clone inside the project is
  not used. `PATH` is taken as it is: a project trusted to set that can run its
  own hooks anyway.
- Only three numbers with dots between them reach the agent.
- Deleting that file stops the notice and the fetch.

## Known limits

- On Windows it needs Git Bash or WSL. No test in the kit's CI runs on Windows.
- A project deeper than five levels, or on another disk, is not found. Its own
  `./manage.sh upgrade` still works.
- The copies in `~/.substrate-backups` are never deleted by the kit. Each is the
  whole folder, dotenv files included, in a place only the account can read.
- The clone follows `main` unverified, as `git pull` does. A signed release
  still needs `scripts/verify_release.py`
  ([release and distribution](06_release_distribution.md)).
