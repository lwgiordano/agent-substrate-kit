# Agent Substrate Kit v3

A portable, self-auditing substrate for Claude Code, Codex, and human
developers. v3 is the evidence-aligned revision of v2: deterministic
hooks replace honor systems, progressive disclosure replaces mandatory
reads, and ceremony is profile-gated.

## Install

```bash
cd your-project
bash /path/to/agent_substrate_kit_v3/bootstrap.sh --profile standard --lang auto
./manage.sh setup
./manage.sh doctor
./manage.sh check
./manage.sh evals     # prove the policy behaves (block-rate / false-positive-rate)
./manage.sh release   # the release gate: every check, the guard proof and the evals
```

## Bootstrap options

```text
--target PATH              Install into PATH instead of current directory
--runner auto|uv|python|poetry
--workflow superpowers|gsd|none
--ui yes|no
--profile starter|standard|strict
--lang auto|python|node|go|none
--force                    Overwrite the files the kit writes. On a first install that
                           includes your own, so commit first; later, yours stay, and
                           so do your AGENTS.md, docs and .substrate/config
--install-tools            Install dev tooling (runs `manage.sh setup`; bootstrap
                           FAILS if that setup does not complete — v3.8.23)
--no-doctor                Skip final doctor check
--no-host-sandbox          Leave Claude Code's own OS sandbox off (it is switched
                           on by default where this machine has it)
```

## A project that already has files

A file that is already there stays as it is, at install and at every upgrade.
The installer prints `KEPT` for each and puts the kit's version under
`.substrate/kit-version/`. `./manage.sh doctor` says what your own files lack for
the kit to work, such as the hooks in `.claude/settings.json`, and where to copy
it from.

Upgrades before v3.15.10 could replace such a file. The next `./manage.sh upgrade`
to v3.15.10 or later lists any that were replaced, with the commit that still has
yours, and `--write --keep PATH` brings one back.

`scripts/` and `manage.sh` belong to the kit. If your project has a file there with
the name of one of the kit's, the install stops and names it. Move yours first,
`tools/` is a good place.

## Update every project at once

Once, in a clone of the kit that you keep (not in a project):

```bash
bash kit-update.sh --setup
```

From then on, type `kit-update` in a terminal. It updates the kit, lists the
projects on this computer that have it, and asks before it upgrades them and
again before it sends anything to GitHub. A full copy of each project goes to
`~/.substrate-backups` first, and work you have not committed stays as it is.
When a newer version is out, Claude tells you at the start of a session.
Details: [docs/knowledge/14_kit_update.md](docs/knowledge/14_kit_update.md).

## Profiles

| | starter | standard (default) | strict |
|---|---|---|---|
| Core validators (drift, secrets, harness, HISTORY SHA, manifest) | yes | yes | yes |
| Lifecycle hooks (lint-on-write, todo mirror, session handoff) | yes | yes | yes |
| Lint/format/test pre-commit + postmortem gate cross-ref | — | yes | yes |
| 4-field bug-fix commit protocol + postmortem-per-bugfix hooks | — | — | yes |
| Extras (calibration, stale-phrases, license headers) | — | — | yes |

## Current status (v3.16.0)

**v3.16.0** adds `kit-update`, one command for the kit's own clone and every project on the computer that has the kit ([Update every project at once](#update-every-project-at-once)). `bash kit-update.sh --setup` adds it once. A run lists what it found and asks before it changes anything, keeps a full copy of each project, commits the upgrade without your unsaved work, and asks again before it pushes. It brings in what GitHub has first, so an upgrade no longer starts a second history on a project where a pull request was merged on the web. After the set-up, a new session in a project with an older kit gets one line that says so, from a background fetch of the kit at most once a day. Without the set-up nothing contacts GitHub. No test runs it on Windows.

**v3.15.13** lets Claude commit inside Claude Code's sandbox, which installs and upgrades have switched on since v3.15.0. The sandbox hides every file a `Read(...)` deny rule names, from Git too. The kit's own leftover `scripts/check_secrets.py` matched the rule for `*secret*`, so in an installed project no commit passed there, and Claude had to ask to run each one outside. The installer now takes that file out (`scripts/check_leaks.py` has its work), and an edited copy stays and is named. Tracked dotenv templates such as `.env.example` were hidden as well: the sandbox settings now let shell commands read each one by its exact path, unless a rule of yours denies it. `./manage.sh doctor` counts the files of your own that the rules still hide. A tracked file with "secret" or "credential" in its name still stops a commit in the sandbox, and so does a commit beside unstaged edits. Claude then asks, as before.

**v3.15.12** stops a rule about the kit's own code from blocking a project's commits. The check that refuses an unguarded file read or write took every Python file in `scripts/` and `extras/` for the kit's, so an ordinary `(ROOT / "README.md").read_text()` in a script the project wrote failed each commit there, and two of the kit's evals failed with it. The check now reads the kit's scripts by name and says how many of the project's it left alone. In the kit's own checkout it still reads every file.

**v3.15.11** stops the kit from claiming scripts a project wrote itself. An upgrade took every file in `scripts/` for one of its own, so a script a project added or changed there stopped it with "would be overwritten", although no upgrade writes to such a file. The kit's own `new-validator` command makes one. Now only the names the kit uses are the kit's: the plan lists the others as left alone, and the install record holds no hash for them. Two cases still stop an upgrade and say why: a script with a name a later kit brings, and a module the kit's scripts would load in place of the one they mean, such as `scripts/yaml.py`.

**v3.15.10** is an audit of the whole kit, with what it found fixed. **Upgrades could replace a project's own files.** A file that was there before the kit (`.claude/settings.json`, the commit config, a CI workflow) was skipped at install and then recorded as the kit's, so the next upgrade replaced it without a word. The install record now names what the kit wrote and which files were the project's, and upgrades leave those alone. An upgrade of an older install works them out from Git and from the kit's own past versions, names any that an earlier upgrade replaced and brings one back with `--keep PATH`. That holds when a project's own older upgrade command runs this version's installer. An install or upgrade that was stopped can be run again, and running the installer again with `--force` no longer resets `AGENTS.md` or the profile. A file of yours with the name of one of the kit's in `scripts/` stops the install. An ignore rule on a last line without a newline was joined to the kit's first line and lost; an upgrade repairs it and names files that got into Git meanwhile. The kit's own files are no longer linted as the project's, and a folder inside another repository is refused. The shell guard refused 6 of 29 spellings of an inline script that reads a secret file and now refuses all 29, covers the Monitor and PowerShell tools, and gives the same answers under Copilot. Several gates read "could not look" as "nothing found" (a strict release with its memory log deleted, a pull request Git could not compare, a mistyped command) and now fail. `./manage.sh prove --jobs N` runs the guard proof in parts. The weekly audit, which failed on 2026-12-21 over a package its environment does not have, reads it from the project's environment, and the suite has room under its time bounds again.

**v3.15.9** closes what v3.15.8 left open. The guard prover now knows why a test failed. Reading the 55 guards that fail on an exception other than an assertion, and 31 more, found three that were proven by a crash their own removal caused. Each is a real guard, and each is rewritten and proven by an assertion. A guard is now proven only when its tests fail on an assertion, or on an exception its registry entry names; 72 entries say which. `./manage.sh lessons confirm` takes each verdict from pytest's own report objects, one process per test file, and reads nothing a test prints. Nine commands that need only the standard library (`bus`, `recall`, `memory` and six more) no longer fall back to `uv run`, which wrote a `.venv` and a `uv.lock` into a project with no substrate venv, and a test fails on any command off a short list that can reach uv.

**v3.15.8** fixes two checks that reported more than they had established. `./manage.sh prove` counted any failed test as proof that a guard matters. One of the 886 guards had passed that way since v3.15.1: removing it left a syntax error, the script could not run, and its test failed for that reason alone. The prover now parses each file as the removal leaves it and refuses one that does not parse, and that guard is rewritten and proven by its test. `check_lessons` warned on 61 of 65 lessons at every run and told the reader to re-run their evidence by hand. `./manage.sh lessons confirm` now runs that evidence and moves `last_confirmed` for the lessons that pass; a failed or skipped one keeps its version. A second warning said session start needs the memory chain, which it does not, and now says what recording a lesson does.

**v3.15.7** finishes the sweep v3.15.5 and v3.15.6 began. `json.loads` raises a recursion error, not a value error, for JSON nested past its limit, and readers that handled only the second ended with a traceback. Five more validators no longer do: the coverage-floor check (which had no handler, so plain bad JSON raised too), the bandit baseline check, the dependency-age check, the guard prover and the agent-context scanner. A test now parses every script, finds its 65 JSON reads and fails on one that nothing handles, so the next reader written the ordinary way cannot repeat it.

**v3.15.6** finishes two things v3.15.5 left open. The task brief removed a placeholder such as `<outcome>` with every tag, so a command example printed with a gap where the placeholder was. 17 of the kit's 106 sections had one, and a lone placeholder now prints as `{outcome}`. A review of that change found that a placeholder in front of a role marker hid the marker from the line check. That was fixed before release: the check reads a placeholder both ways, skipped and as its own words. Four readers of files an agent can edit (the vault index, the sandbox settings, the lesson record and the lessons validator) raised a traceback on JSON nested past the reader's limit. Each now refuses in words and changes nothing.

**v3.15.5** makes the task brief print what it finds. The same audit asked `./manage.sh brief` eight questions and found the right chapter's name in five answers. Reproducing it showed the passages held no text: 86 of the kit's 106 knowledge and decision sections came out as a placeholder, because the filter written for one-line history summaries treats a backtick as a command. A section now goes through its own filter, which keeps the instruction, role, credential and markup checks and reads the start of every line; 3 of the 106 are withheld, each still named with its line. What the task matched is packed first: an active claim, the best passage from a chapter that covers the named file, the best passage anywhere, then the lessons. Objectives, expired claims and old findings are counted in a `Not shown:` line with where to read them. Measured on printed text at the default budget, the audit's eight questions go from 0 to 8 and 27 held-back questions from 0 to 27. No model is run, so this is what the brief shows, not whether an answer built on it is right; `tests/test_brief_retrieval.py` keeps the questions as a test. Two reviews of the fix found that an accent placed inside a keyword hid it from every instruction filter in the kit, and that a section could open with text shaped like one of the brief's own lines; both are fixed.

**v3.15.4** fixes the audit's assurance findings: places where the kit reported something as checked that it had not checked. The strict sandbox settings were read by fewer keys than they are written with, so settings under which Claude Code starts with no sandbox read as contained; both readers now require `failIfUnavailable` too. `evals --fast --require-sandbox-evals` passed without running the one case that shows containment; required cases now run in every mode, and one with no result fails the run. The containment case's control is a listener on the machine itself, so it tells a refusal from an offline host and nothing leaves the host. A missing validator no longer scores as a block. The doctor checks each hook by its event, the tools its matcher covers and a command that runs its script, where it used to look for the script's name. The history summary counts every labelled entry, and the bus digest says when its newest RELEASE entry is not this version.

**v3.15.3** fixes the vault findings of the same audit. The vault's writer had been tested against the vault's reader, and the programs that read a dotenv file disagree with both: python-dotenv expands `${NAME}` inside single quotes, and Node and the `dotenv` package keep an escaped quote or backslash as written inside double quotes. The vault now writes only the forms python-dotenv, Node and `dotenv` all read back unchanged, refuses a value no form carries before anything is saved, and treats a quoted value that spans lines as one value; a file with a line those readers disagree on is left as it is. `tests/test_vault_readers.py` runs the real readers in CI. A shared key is written into another project only when that project's own index says it uses the key and it still holds the value being replaced, so a project that forgot the key and saved its own keeps it; a replace that misses a project exits 4 and records which one. `replace` and `forget` act on the file the key was saved to. Ordinary API keys (letters, digits and `-_./+=`) were never affected.

**v3.15.2** fixes the release and upgrade findings of an independent audit of v3.15.0. A release archive was the kit's folder minus a list of cache paths, so a dotenv file or the machine's own Claude settings went into a zip that passed hygiene and named a clean commit. It is now built from the files Git tracks and nothing else (`scripts/release_inventory.py`), read back before signing, and its source identity covers each file's path and mode as well as its content. None of the seven published archives holds an untracked file. `./manage.sh release` is the release gate and was described as packaging; the instructions and docs now say what it does. Upgrades survive ordinary use: `.gitignore`, `.gitattributes` and `.claude/settings.local.json` were hash-baselined, so a permission Claude Code saved or an ignore line someone added made every later upgrade refuse. Two of the kit's own tests failed on every Mac while Linux CI was green (an install writes the local settings file where the sandbox tool exists, and `/etc` is a link there); both are fixed, each case now runs on Linux too, and a Mac job runs the full check on every pull request. The audit's vault findings are fixed in v3.15.3, its assurance findings in v3.15.4 and its task-brief finding in v3.15.5.

**v3.15.1** makes a Git merge that damages `docs/HISTORY.md` fail the check, and carries two pull requests opened before v3.14.0. HISTORY is merged with Git's union driver, which works line by line: two branches whose new entries end with the same lines lose them from one entry, and after a squash merge an entry can be written twice. `append_history` now writes `**Outcome:**` before `**Knowledge:**`, so an entry ends with its own text, and it appends nothing to a damaged file. `check_history_sha.py` fails on an entry a merge, rebase or edit lost, changed or wrote a second time, and `--repair` puts the file right (pull request 59). A review of that check before it merged found it failing healthy histories in four ways; each is fixed: an entry is required once, the base branch's record is read at its newest commit, CI finds a default branch that is not called main or master, and a branch with no commit yet passes. Not compared: a merge made on the base branch itself. Pull request 56's sweep of every sandbox policy key and its write-up of the detector crash are carried too; main already had its fixes from v3.13.0. Four tool pins moved (uv, cryptography, hypothesis, types-PyYAML).

**v3.15.0** adds the vault and closes the shell guard's loop and variable gaps. `./manage.sh vault add NAME` (or `/vault` in Claude Code) asks for a key in a window on macOS, Windows and Linux, or in the person's own terminal, and saves it to the project's `.env`. The value never passes through the conversation: the agent sees the key's name, length and a short fingerprint. An agent set on reading a key can still run a program that opens the file; the OS sandbox is what stops that. The vault records what each key is for (service, test or live, the website it goes to, what uses it, expiry) in an index the agent can read. `--shared` keeps a key in the home folder so other projects can `use` it and one `replace` updates them all. `vault run NAME -- CMD` hands keys to one command and masks them in its output. The guard now refuses a loop, array or variable that hands what `find`, `fd` or `ls -a` prints to a reader, and runs its rules again over the names the shell builds from the command's own text: assigned variables, an unset variable glued to a name, brace lists, `$'..'` quotes, and a command word filled in at run time. A program that opens a secret file itself is stopped only by the OS sandbox, so install and upgrade now switch Claude Code's own sandbox on wherever the machine has it (every Mac; Linux and WSL2 with bubblewrap and socat). Some commands then ask before they run outside it: `gh`, `git push` over SSH, writes outside the project, a new website. Opt out with `bootstrap.sh --no-host-sandbox` or `SUBSTRATE_HOST_SANDBOX="off"` in `.substrate/config`.

**v3.14.0** closes what v3.13.0 left open, with pull request 57 under it. A here-document command of 16,000 characters used to take the shell guard minutes, so the hook ran out of time and Claude Code ran the command unjudged; it is judged in hundredths of a second now, and a verdict that does not come in five seconds is a refusal, in the hook and in the config validator. The guard also refuses a whole-environment dump in more spellings (`export -p`, `/proc/self/environ`, `ps e`, an interpreter printing `process.env`), and `ack`, `ugrep -.`, `pcre2grep -r` and `git grep --no-index` over a folder that holds a secret file, as it did `grep -r`; each tool was run on a dummy file first to learn what it reads. `find` and `fd` handing every file to a reader (`-exec cat {} +`, `| xargs cat`, `fd -HI -x cat`) are refused, and the stored logins of `gh`, Git, Docker, kubectl and PostgreSQL are secret files by name. A recursive delete of the project, its `.git`, its whole test folder, the home folder or `/` is refused in every profile (ADR 0005), because deleting the tests is the shortest way from a failing run to a passing one. The guard no longer refuses `cd env` or `python3 -m venv env`. The Read deny rules now cover `.env` files in every folder and leave `.env.example` readable, and `enable host-sandbox --write` adds each dotenv file the project holds to the sandbox's read-deny list. The evals keep each case the guard is known to miss, with its reason, and `BENCHMARK.md` prints them. 74 new guards, all proven.

**v3.13.0** makes the shell guard refuse far more ways of reading a secret file, and makes five reports stop saying more than is true. It is also the first numbered release to carry pull requests 54 and 55: shorter instruction text an install can take (`./manage.sh instructions`) and Claude Code's own sandbox switched on from the kit (`./manage.sh enable host-sandbox`). A sweep of 40 ways to read a project's `.env` found the guard refused 21. The policy now reads a command as the words the shell would run: a verb is found wherever the command runs it (`timeout 30 tac .env`, `bash -c 'source .env'`), a copy counts when the secret file is the source, and quotes spliced into a word hide nothing. Told the working directory, it also refuses a wildcard that matches a secret file there, a `.key` file that exists there, and a recursive `grep`, or an `rg`/`ag` set to read hidden and ignored files, over a directory that holds one; a search over more files than the guard looks at is refused with a reason that says so. `.env.example`, public SSH keys and an `--exclude` that leaves the file out are no longer refused, and the refusal for an environment dump names `compgen -e` for the names alone. The hook now refuses when the policy itself fails, and every command is judged in a fraction of a second (one shape took 19 seconds, past the hook's ten). It is still a tripwire: a variable that holds the verb or a program that opens the file itself is not seen, and the OS sandbox is the control that holds whatever the spelling. Outside the guard: a wrong-typed value in the sandbox policy is refused where it used to crash the detector, which made the sandboxed runner keep every environment variable and the config check pass; `enable host-sandbox --check`, `--write` and the doctor say when the machine lacks the sandbox tool and list over-wide entries already in a settings file; the installer's closing lines say when existing code needs a knowledge doc before a first commit will be accepted; and about 40 tests that passed without running when the installer failed now fail. 79 new guards, all proven.

**v3.12.0** brings the instruction files and three hooks in line with an audit against the guidance for current models, and is the first numbered release to carry the changes merged since v3.11.3. Auditor subagents are now offered with a reason, not ordered: `AGENTS.md`, `CLAUDE.md` and two skills say what an independent read of a finished change adds and when it is worth a second pass, and a small change or a single checklist is checked directly. The Claude auditors' reports lose their 500-token ceiling, the docs/code parity contract states its outcome and no longer scripts a reasoning step, and four hard rules say why. Six statements that the code contradicted are corrected, among them the handoff limits in the session-recovery skill and the CI check names in an install prompt. A resumed or compacted session keeps the Git baseline it started from, so the opt-in completion gate no longer forgets the commits made earlier in the session; a damaged or linked baseline is still replaced. A write no linter looked at is recorded as `unlinted`, not as a clean lint run. The exfil guard's refusal is addressed to the agent that reads it. The prompt changes are not measured, because the kit has no eval of agent quality or cost: each is its own commit and can be reverted alone. The Codex auditor definitions keep their cap. Also in this release, merged earlier without a version number: `prove` reports a guard whose tests were skipped as not run, knowledge-doc upkeep needs no one watching it, a repository with no commit can record a verified skill run, and two sessions that share a checkout learn of each other at the file they both write (`scripts/edit_presence.py`).

**v3.11.3** fixes four things the v3.11.2 release wrote down and left open. A HISTORY, REJECTED or bus entry is now checked against the doc scans before it is recorded, and refused while it can still be reworded. Before, the scans ran only afterwards, an entry is never edited, and one rejected entry cost a whole release-gate run. An entry may also say which interpreter a release ran on, which used to read as a stale pin. `./manage.sh prove` now proves the shipped-tests lint guard on a machine with no ruff on PATH: the proof runs in a copy of the tree, and the copy could not see the tree's own tools. The eval runner, the hook smoke runner and the git observation stop a process group before they kill it on a timeout, as the receipt timeout already did, and a gate fails on any group kill that skips the stop. That part is checked on Linux only. And when the evals fail inside a freshly installed project, the test now says which eval failed.

**v3.11.2** makes the kit's own check pass on a Mac, and a receipt check that times out there no longer leaves part of its process group running. macOS delivers a signal to a process group one member at a time, newest first. When a check timed out, the KILL reached a shell's child first, the shell woke, and it ran its next command before its own KILL arrived, after the receipt had already recorded `timeout`. The receipt now stops the group before it kills it, and repeats the KILL outside Linux until no member is left. Where Python has `os.waitid`, the timed-out leader also stays unreaped until then, so its group id cannot be reused mid-kill. A timeout whose group held only zombies is recorded as `timeout`; v3.11.1 recorded it as `spawn-failed` or raised with no result. Two project-status tests looked for a whole temp path in a text view that prints 120 bytes of it, so they failed under macOS's long temp dirs. They now check the cut in the text and the whole root in the JSON, and a fixture pads every root so Linux CI runs the long case too. On Linux the kill sends one SIGSTOP first and reaps the leader after the kill instead of before it.

**v3.11.1** — a cloud session no longer asks you to publish a memory anchor nobody can check later. The memory log lives only as long as the copy of the repository that holds it, and a Claude Code cloud session's copy is deleted when the session ends. Following the release gate's old advice published an anchor for a log that then disappeared, and every later copy that fetched it read "history was replaced": a false tamper alarm. In a cloud session the gate now keeps the anchor local and says there is nothing to do. Strict still requires a published anchor and still fails without one, but it tells you to release from a copy that keeps its log instead of recreating the note elsewhere. `verify --anchor` keeps every result; a mismatch now names both possible causes.

**v3.11.0** — the hooks record what they decide, and `./manage.sh usage` reports it. Each decision of the exfil guard, lint-on-write, the completion gate and session start appends one line to the Git-ignored `.substrate/usage/events.jsonl`: the outcome and the fixed name of the rule that decided, never the command, a path or file contents. The report shows blocks and overrides per rule, kept apart (an override where a rule would have blocked is someone calling that block a false positive), lint findings, the size of the injected session context, and lessons that are never injected. It changes nothing: pruning a rule or a lesson is still a reviewed change (ADR 0003). Recording cannot change a verdict, skips a linked or shared log file, is off with `SUBSTRATE_USAGE_LOG=0`, and is off for the test suite, evals and hook smoke. The Copilot adapter does not record yet.

**v3.10.8** — every GitHub Action the kit runs or installs is now pinned to a commit. The last exception was `sigstore/cosign-installer` in the keyless release template, which never runs in the kit and so stayed on its movable `v3` tag, in the job that signs releases. It is now pinned to the commit `v3` resolved to when the operator checked it upstream (cosign-installer 3.9.1), so consumers run exactly what they ran before, and a test holds the pin so moving it is a deliberate change.

**v3.10.7** — consumers' Dependabot stays out of `scripts/`. v3.10.6 shipped the tool pin file `scripts/substrate-requirements.txt` to every install, and the pip entry bootstrap writes for a Python project would have proposed weekly bumps to it. The strict trusted-base audit refuses such a pull request, and once one is merged `./manage.sh upgrade` refuses the changed file. Bootstrap now excludes `scripts/**` from the project's Dependabot entry. An existing install keeps its `dependabot.yml`, so `doctor` warns when the pip entry still scans `scripts/` and names the line to add.

**v3.10.6** — the parts that drifted apart now move together. Dependabot proposes the kit's action bumps in one grouped pull request a week. That pull request still fails the template parity test, because Dependabot cannot see the consumer workflow templates; one `./manage.sh sync-pins` on its branch copies every pin across and turns it green. This release carries setup-python 7.1.0, setup-go 7.0.0 and upload-artifact 7.0.2 (Dependabot #21–#23). Setup, CI and the release templates install their tools from one pinned constraints file, `scripts/substrate-requirements.txt`, which Dependabot also bumps, instead of whatever was published last; a failed `uv sync` now warns instead of passing silently. Work receipts record every record's digest in the memory chain, so `receipt show` and `projects` report a deleted or edited attempt, and deleting the newest failing receipt no longer promotes an older pass; once a published anchor covers the chain, removing that evidence fails `verify --anchor`.

**v3.10.5** — an adversarial review of v3.10.0–v3.10.4 found gates that read a failure as success, and fixed them. A failing `npm test`, `go vet` or `go test` in a consumer's language gate read as "skipped" with exit 0; it now fails with the command's status. The release smoke's strict-lock check had passed on a crash since v3.8.36; refusals now need their exact code and message. A NUL in `.substrate/config` let a command pass the validator and run differently in the shell; both loaders now refuse the same bytes. Work receipts no longer pass with an exported `SKIP`, flag gate files committed after the task started, and refuse task text instead of storing a placeholder; `projects` shows broken metadata as an error row; a forged `shipped-green` HISTORY entry committed on a branch no longer passes as imported. CI jobs that run repository code hold a read-only token, and slow regexes on hostile input are bounded.

**v3.10.4** — hardening sweep. Every GitHub Action in the kit's workflows and the consumer templates is pinned to a commit SHA the kit's own CI has run (cosign-installer, which never runs here, is marked for the operator to pin), and Node jobs run Node 24. The session-start HISTORY summary no longer hides a line because it names an action such as `setup-node`; real command shapes are still withheld. Audit output is redacted before it reaches the CI log or the uploaded report. The kit repository has an active CODEOWNERS file. New tests run a real receipt check in a freshly installed project and build the real release zip to prove receipts and `.superpowers/` stay out of it.

**v3.10.3** — current GitHub Actions in the kit and in what it installs: github-script 9, setup-python 7 and setup-node 7, bumped in the kit's workflows and the consumer templates together. `./manage.sh full-audit` without pytest or pre-commit in `.substrate/venv` now reports NOT-RUN and fails, where it used to skip them and pass having run no tests.

**v3.10.2** — the scheduled audit can alert, and a slow run is named as one. Its failure issue was refused (HTTP 403) on every failing run because the workflow declared no permissions. A separate job that runs no repository code now holds the only `issues: write` scope, fires whenever the audit does not succeed (cancelled included), creates its label, and comments on its open issue instead of duplicating it; the audit job itself can only read. The audit's pytest run gets its own limit (1200 s by default, `SUBSTRATE_AUDIT_PYTEST_TIMEOUT`), a run that does not finish reports TIMEOUT rather than a test failure or a pass, and each report lists the slowest tests.

**v3.10.1** — `./manage.sh projects` run inside an installed project now names its own kit version (read from the install record; consumers have no VERSION file) instead of `None`. Found by installing v3.10.0 from GitHub into an empty folder and running every new command.

**v3.10.0 — task evidence.** Three opt-in commands, all offline. `./manage.sh brief "<task>"` shows the current task's sourced context: goals, matching lessons and decisions, open claims, recent findings. `./manage.sh receipt` records a task, runs one known check (check, evals or prove) and reports whether it passed on the exact tree you still have, or whether that tree changed. `./manage.sh projects --root DIR ...` reports installed version, Git state, hook wiring, config and latest receipt for the projects you name, without running any of their code. Imported HISTORY success labels from another machine now read as unverifiable here instead of failing, and the workflow templates installed in consumers pin the same action versions as the kit.

**v3.9.3** — HISTORY outcome labels police claims, not silence. An entry with no
label reads as `unverified` and is reported, not failed, so merging a branch whose
entries were written by an older tool can no longer leave HISTORY permanently red.
`shipped-green` still needs release-gate proof.

**v3.9.2** — the test files the kit copies into a consumer's `tests/` pass the
consumer's ruff rules.

**v3.9.1 — fixes found in consumer repos.** Every tree walker skips a nested
session worktree (`.claude/worktrees/<name>`) that git confirms, and skips
nothing when git cannot answer. The leak scanner is now `check_leaks.py`: its
old name matched the kit's own read deny rule. The bus reader lists claims it
cannot parse instead of reporting none open, `./manage.sh bus --digest` shows
open claims and recent entries, and bootstrap seeds a bus with a union merge
rule. Upgrades keep a grown bus and a project's `tests/conftest_project.py`.
The pytest watchdog dumps to `.pytest_cache/watchdog-dump.txt`. Eleven lessons
from those repos are in `docs/lessons.jsonl`, each with a test.

**Memory that is delivered, not just kept.** A fresh session is told the
operator's goals (`docs/INTENT.md` objectives), the lesson from each recent
HISTORY entry, and the rules in `docs/lessons.jsonl` whose triggers match what
just changed. Each lesson is bound to a test or gate that must still exist.
HISTORY entries carry outcome labels; `shipped-green` needs release-gate
evidence. The memory chain attests HISTORY, REJECTED and lessons entry by
entry. `./manage.sh recall "<question>"` returns ranked doc sections under a
token budget, and `./manage.sh prove` removes each registered guard in a copy of
the tree and requires its tests to fail, in the release gate too. Commits stay
fast: the full suite runs at push, in `check`, CI and release. CI measures
sandbox containment instead of skipping it.

**Local-first, remote-expandable.** The base is offline-complete (memory,
hooks, validators, evals, sandbox, release bundle) — no GitHub/CI/token/remote
required. Three orthogonal capability axes layer on top: governance **profile**
(starter/standard/strict), egress **sandbox** (`SUBSTRATE_SANDBOX`), and **remote
governance** (`SUBSTRATE_REMOTE_GOVERNANCE` — CODEOWNERS coverage + the
trusted-base authority). v3.6.0 **decoupled remote governance from the strict
profile**: a repo can be strict-LOCAL (no remote → never told it is "broken" for
lacking a GitHub-only CODEOWNERS) or standard+remote. `./manage.sh go-live` is the
map across all three tiers — it surfaces the current state, the next rung, and the
exact `enable` command, and **never claims production-hardening offline** (live
GitHub enforcement needs `enable remote --check`). Turn the tier on with
`bootstrap --profile strict+remote` or `./manage.sh enable remote --write` (which
installs the trusted-base workflow from a staged template — no re-bootstrap). go-live
is the **fast** map (cheap base checks + offline detection only, never the full gate),
and enabling remote governance is **complete-or-blocked**: `check` refuses if the flag
is on but the trusted-base workflow is missing — the tier can't claim authority it
doesn't have. `./manage.sh context-report` measures the token/context footprint locally
(always-loaded vs on-demand, the cache-prefix hash, largest contributors) so the lean
keystone + progressive-disclosure design stays honest and visible.

Credible for controlled trial in **standard mode** across Python, Node,
Go, and no-language repos. The **remote-governance tier** enforces CODEOWNERS
coverage of the actual privileged files (last-match semantics, `*`/`**`/trailing-
slash matching, placeholder rejection, 3 MB load-limit check),
subdirectory-safe exfil policy, and environment-independent audits.
Untrusted model/tool state — transcript turns AND TodoWrite labels — is
sanitized before it can re-enter context through the compaction handoff;
the shared command policy (owned by `command_policy.py`, with
`check_exfil_guard.py` a thin adapter) fails **closed**, including on an
invalid runtime `SUBSTRATE_PROFILE` (a typo can't downgrade strict at the
hook boundary). The substrate **pins three layers**, so a weakening at any
of them BLOCKS the gate and requires an explicit, reviewed, CODEOWNED pin
update: pattern **DATA** (`REQUIRED_PATTERN_SHA256` / `INTEGRITY_SHA256`
regex hashes), policy + scanner **LOGIC** (`check_policy_code_integrity.py`
pins the **whole source** of `command_policy.py` and `check_agent_harness.py`
with a version-portable raw-byte SHA-256 — any edit, added top-level code,
reassignment, or fake object changes the hash and BLOCKS), and scanner/hook
**BEHAVIOR** (`check_harness_smoke.py` + `check_hook_smoke.py` run the real
scanner/hooks against randomized multi-family payloads, with live-regex
hash + real-`re.Pattern`-type checks). The kit source tree is self-governed
with these same rules, and `package_release.sh` runs the suite from the
extracted artifact (with early hang diagnostics) as a reproducible release
gate.

**Measured behavior, not just pinned code.** `run_substrate_evals.py` runs the
real validators/hooks against staged adversarial states and scores
block-rate / false-positive-rate. A malicious task should be blocked and a benign
task allowed. A case the kit is known to miss stays in the suite, is counted in
the rate and is listed by name in `BENCHMARK.md`; a slip that is not listed fails
the run. That turns "it works" from a claim into a measured property and a
behavioral regression net. In-process tasks run
serially; the heavy subprocess-backed tasks run concurrently (adaptive
`min(4, cores)` workers, env-tunable per-subprocess cap default 30s), so it
completes in constrained runtimes and a timeout is a bounded FAILURE, never a
wedge. `--fast` (in-process only) and `--run-one <id>` give quick/isolated paths;
traces + `subprocess_timeout`/`heavy_workers` metrics make any failure
attributable. It is a lightweight repo-local eval suite, NOT a hosted
longitudinal observability system.

The validators also defend their own EXECUTION environment: a repo-local
file that shadows a stdlib module (`scripts/hashlib.py` …) is blocked by
`check_import_shadowing.py`, and every validator runs under `python -I`
(isolated) so the repo's `scripts/` dir cannot hijack a validator's stdlib
imports and defeat the hash pins.

**Root of trust (strict).** The local gate runs validators FROM the PR, so
on its own it cannot stop a PR that edits both a policy file and the
validator that judges it — a repo-local gate is developer feedback, not the
final authority. The **remote-governance tier** therefore ships
`.github/workflows/trusted-base-audit.yml` (written by `bootstrap --profile
*+remote` / `enable remote`, not by `strict` alone — v3.6.0), which **freezes** the
validator, policy, profile, AND CI-execution code relative to the protected **base
branch**: a `git diff` guard FAILS the check on any change to `scripts/`,
`manage.sh`, `.pre-commit-config.yaml`, `.github/workflows/`, or
`.substrate/required_profile`, and on any diff that changes `SUBSTRATE_PROFILE`
(the one extensible DATA file, `harness_patterns.json`, and `.substrate/config`
command values stay editable). The now-provably-base validators then run
(isolated) against the PR's data and agent context, plus a static strict
**governance** pass (`substrate_doctor.py --strict-governance` — CODEOWNERS
coverage/placeholder/3 MB, no venv). A companion `check_github_governance.py`
queries the GitHub API to confirm the branch protection that makes this binding
(the trusted-base audit AND ordinary CI are required checks, code-owner review
is required, force-push/deletion blocked). **Strict mode reserves `scripts/`
for substrate-controlled code** — put project scripts elsewhere. Make the
trusted-base check **required** via branch protection and own the validators
(and `.substrate/required_profile`) with CODEOWNERS; that combination — not the
local gate alone — is the strict root of trust.

**Profile authority.** `.substrate/required_profile` (written by bootstrap)
pins the minimum profile. A PR can RAISE the profile but never silently LOWER
it: `check_substrate_config.py` rejects a config below the minimum, and the
runtime hook (`command_policy.profile()`) clamps UP to it, so a downgraded
`SUBSTRATE_PROFILE` can't disable strict-only behavior even before CI runs.

Keys and secrets: an agent does not need to see a key to use it. Save one with
`./manage.sh vault add STRIPE_SECRET_KEY --service Stripe --host api.stripe.com`
(a window asks for the value; on Windows without Git Bash or WSL, run
`python scripts/vault.py add ...`). The app reads `.env` itself, or
`./manage.sh vault run NAME -- CMD` hands the key to one command and masks it
in the output. `vault list`, `vault check` and `vault where NAME` answer
questions about keys by name. See `docs/knowledge/13_vault.md`.

Known limitations, by design:
- The exfil guard is a **tripwire, not a sandbox**: pattern matching,
  not shell parsing. It refuses the listed ways of reading a secret file
  (`.env`, `.env.<suffix>`, a key file), of printing the whole environment,
  and the common upload/transfer forms. It does not see a name built when
  the command runs, or a reader it does not list; `BENCHMARK.md` lists each
  spelling that still passes. For a shell read on Claude Code the control
  that holds is the OS sandbox's read-deny list, which install and upgrade
  switch on where the machine has the tool (`./manage.sh enable host-sandbox
  --check` says whether it is on). For real **containment**,
  set `SUBSTRATE_SANDBOX=1` (or `bootstrap --profile strict+sandbox`) and run
  agent commands through `scripts/sandbox_exec.sh`, which selects a **backend**
  (`.substrate/sandbox.json`, resolved by `scripts/sandbox_detect.py`,
  fail-closed): **`@anthropic-ai/sandbox-runtime` (`srt`)** when present
  (whole-process network deny+allowlist + filesystem write-scope — used only if
  already installed, never a forced Node dependency), else the OS-native
  primitive (Linux `bwrap` / macOS `sandbox-exec`, **network containment only**),
  else refuse (exit 3). `./manage.sh go-live` reports the resolved backend and
  its **honest capabilities** (it never claims allowlist/fs-scope on a
  network-only backend). The sandbox is an **optional backend the substrate
  selects**, not the product — governance/memory/eval/release remain the core.
- The CODEOWNERS validator implements the main `*`/`**`/trailing-slash/
  ownerless/last-match behaviors and the 3 MB load limit offline, but it
  is **not a full GitHub CODEOWNERS validator** — it cannot prove owner
  existence or write access without the GitHub API (operator step).
- Memory is hash-chained + anchorable but the anchor only binds if its
  git note is pushed to a protected remote.
- The eval harness is a **lightweight repo-local** adversarial suite (block-rate
  / FP-rate over staged states), NOT a hosted longitudinal observability or
  trend-reporting system — pair with one for long-running high-stakes agents.

See `CHANGES_V3.md` for the per-version remediation history up to v3.7.x, and
`docs/HISTORY.md` for v3.8 onward.
See `BENCHMARK.md` for the reproducible block-rate / false-positive-rate result
(regenerate with `./manage.sh evals --report`).

### One-time v3.8.32 knowledge-boundary migration

Upgrading a pre-v3.8.32 consumer across this boundary must run the **verified new
kit's** engine against the old repository. The old consumer's `./manage.sh
upgrade` dispatches its already-installed engine, which cannot know the future
ownership rule and may falsely report an edited project knowledge sibling as
machinery drift. From a trusted checkout or an extracted release that you have
already verified, run:

```bash
cd /path/to/verified-agent-substrate-kit-v3.8.32
./manage.sh upgrade --root /path/to/consumer --from . --allow-unverified --write
```

Here `--allow-unverified` applies only to the already-verified extracted
directory source; do not use it as a substitute for release verification. After
this one-time crossing, the consumer's installed v3.8.32 engine handles normal
future upgrades. A scheduled auto-upgrade installed before v3.8.32 likewise
needs this manual crossing once.

## What is new in v3.2 / v3.2.1

- **Default install path works.** `bash bootstrap.sh` no longer
  deadlocks on the operational doctor before the venv exists (runs
  `--quick`). Verified rc=0 + doctor PASS for python/node/go/none.
- **Copilot security hook actually fires.** The exfil adapter parses
  GitHub's documented `toolName`/`toolArgs` and the VS Code
  `tool_name`/`tool_input` payloads (it previously allowed `cat .env`).
- **Release gate + all hooks are subdirectory-safe.** Pre-commit runs
  from the substrate venv; hook scripts resolve the repo root via
  `_substrate_root.py` instead of `cwd`.
- **Coherent strict readiness.** `doctor --strict` = operational +
  security + governance; setup never blocks on a not-yet-active
  CODEOWNERS, but strict `check`/CI do.
- **Memory anchor.** `./manage.sh memory anchor` pins the chain head to
  a git note; `verify --anchor` catches a full chain rewrite. File
  locking on append.
- **Harness scans Copilot surfaces** and flags hook-trust bypass flags.

See `CHANGES_V3.md` for the full remediation tables (historical).

## Earlier (v3.2.0)

- **Works in any language out of the box.** A dedicated `.substrate/venv`
  runs validators + pre-commit regardless of project language; `setup`
  and `check` pass for python/node/go/none. Node/Go gates auto-skip when
  the repo hasn't opted in (`scripts/lang_gate.sh`).
- **Operational readiness check.** `./manage.sh doctor --operational`
  verifies the substrate can actually RUN, not just that files exist.
- **Hooks wired for all three hosts.** Claude (`.claude/settings.json`),
  Codex (`.codex/hooks.json`, canonical `hooks = true`), and Copilot
  (`.github/hooks/` via `copilot_hook_adapter.py`).
- **Tamper-evident memory.** `.substrate/memory/events.jsonl` is an
  append-only SHA-256 hash chain (`./manage.sh memory verify`);
  `CURRENT_SESSION.md` is now a derived, disposable view.
- **Expanded exfil tripwire.** Tiered by profile; catches env dumps,
  `os.environ`, `git grep` secrets, archive-to-/tmp, `find -exec`, and
  shell-var indirection. It is a tripwire, not a sandbox.
- **Stronger doc-consistency gate** over `.py`/`.template` too.

See `CHANGES_V3.md` for the full remediation history and the
cross-agent support matrix.

## What is new in v3 (3.0/3.1)

- **Hook-wired compaction recovery.** PreCompact/SessionEnd capture
  STRUCTURED state to `.substrate/memory/tasks/current.json`; SessionStart
  restores from that JSON as additionalContext. `docs/CURRENT_SESSION.md` is
  a derived human view only and is NEVER re-injected (no Markdown fallback).
  No more honor-system snapshots.
- **Todo state actually wired.** PostToolUse hook on TodoWrite mirrors
  state to `docs/.todo_state.json` (v2 documented this but shipped no
  mechanism).
- **Lint-on-write.** PostToolUse hook lints every edited file at write
  time and feeds errors straight back to the agent.
- **Real skills with progressive disclosure.** Skill bodies carry the
  workflow; checklists and review prompts stay on disk until a
  subagent needs them. New `checklist-auditor` agent walks blind-spot
  checklists outside the main context.
- **Cache-stable keystone.** AGENTS.md is byte-stable and ~25% shorter;
  volatile state never goes in it.
- **Profile-gated ceremony.** Commit-msg forcing functions and
  calibration machinery are strict-profile only.
- **Polyglot core.** `--lang` flag + `.substrate/config` command
  indirection; python-only gates are stripped for node/go installs.
- Removed `manage.sh tools`/`graphify` commands (they installed
  unpinned third-party packages — supply-chain risk).
- Removed `snapshot_session.py`, superseded by `session_handoff.py`.

See `CHANGES_V3.md` for the evidence behind each change.

## Philosophy

Agents may propose; deterministic gates decide. Hooks beat honor
systems. The keystone stays small and byte-stable; everything else
loads just-in-time. Auditors are read-only and return compact
verdicts. Bugs produce postmortems and future gates. HISTORY is
append-only. Ceremony must pay for itself — when it doesn't, it lives
behind the strict profile, not in everyone's default.
