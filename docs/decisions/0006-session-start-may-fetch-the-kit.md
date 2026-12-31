# 0006: After its set-up, session start may fetch the kit once a day

**Status:** Accepted (the operator asked for `kit-update`, with a notice when a newer kit is out, on 2026-12-31)
**Date:** 2026-12-31
**Deciders:** operator, claude
**Related:** [kit-update](../knowledge/14_kit_update.md),
[ADR 0002](0002-anchor-threat-model-boundary.md)

## Context

Nothing told a person that a newer kit existed. Each release since v3.15.10 was
announced in a chat, and the upgrade was a script to download again each time.
To say that a version is out, something has to ask GitHub. `docs/INTENT.md`
promises that the kit's local work needs no network, and a session start that
waits for a slow connection would be felt every day.

## Decision

1. Session start asks GitHub only on a computer where the person ran
   `kit-update.sh --setup`. An install alone never does.
2. It is a `git fetch` of the kit's own clone, started in the background at most
   once in 24 hours. The session reads what the last one brought and does not
   wait. It asks for no password.
3. The agent gets one line with two version numbers and is told not to run the
   update. The questions in it are the person's.
4. Nothing is upgraded without the person starting it.

## Consequences

- **Positive:** a person hears about a release in the project they are working
  in, and one word brings it everywhere.
- **Negative:** the notice can be a day late, and one session later than that,
  because each fetch serves the next session.
- **Neutral:** the clone's `origin/main` moves without a command from the
  person. No file of the clone changes until `kit-update` runs.

## Alternatives considered

- **Upgrade every project on a schedule.** Rejected: an upgrade can need a
  decision about an edited file, and it commits in repositories somebody may be
  working in. `./manage.sh enable auto-upgrade` stays available per repository.
- **Ask GitHub's release API from the hook.** Rejected: it would wait for the
  network, or need a cache of its own, and Git already has one.
- **Ship the notice switched on.** Rejected: an install would start to contact
  GitHub without the person having asked for it.
