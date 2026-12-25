---
purpose: Release packaging, signing, manifests, and artifact verification.
last_human_reviewed: 2026-12-25
covers:
  - manage.sh
  - package_release.sh
  - scripts/_minisign.py
  - scripts/_verify_backends.py
  - scripts/build_review_bundle.py
  - scripts/release_gate.sh
  - scripts/release_inventory.py
  - scripts/setup_release_key.sh
  - scripts/sync_action_pins.py
  - scripts/update_manifest.py
  - scripts/verify_release.py
  - scripts/write_install_json.py
asserts:
  - workflows/release-keyless.yml.template::operator-verified
  - scripts/release_inventory.py::def never_ships(path: str) -> str:
  - package_release.sh::release_inventory.py" verify
---

# Release and distribution

[Back to the substrate map](00_substrate.md).

A release is four separate things, and each says only what it did.

1. **The source gate.** `./manage.sh release` runs `scripts/release_gate.sh` on
   the checkout: every validator, the tests, the guard proof and the evals, and
   it records a release-pass for the commit in the local memory chain. It does
   not build an archive. Until v3.15.2 the instructions called it "package +
   verify from the built artifact".
2. **The archive.** `package_release.sh` (kit source only) builds the zip and
   runs its checks from the extracted archive, never the checkout. `--smoke`
   runs a static validator chain and spot checks; `--full` adds the test suite.
3. **The signature.** With `SUBSTRATE_RELEASE_SECKEY` set, the packager signs
   the zip and verifies it against the committed trust key. It refuses to sign
   a build with uncommitted changes.
4. **Publication.** Nothing here uploads anything. An archive is published when
   a person attaches it to a GitHub release, and the last ones attached are
   v3.7.18 to v3.7.24. A consumer upgrades from a kit checkout
   (`--allow-unverified`) or from a signed zip it was given.

`RELEASE_MANIFEST.json` keeps them apart: `source_gate` says whether this
checkout holds a verified release-pass for the commit, `verification_mode` and
`test_summary` say what ran from the archive, `signed` says whether it was
signed, and `published` is always false.

## What the archive holds

The zip is the files Git tracks, as they stand in the working tree, and nothing
else (`scripts/release_inventory.py`, v3.15.2). A walk of the folder minus a
list of cache paths takes in whatever nobody committed and the list does not
name: a dotenv file, the machine's own `.claude/settings.local.json`, the
vault's index. A hygiene check that looks for cache paths passes that archive,
and its manifest names a clean commit. So:

- A file Git does not track cannot enter. Packaging a folder that is not the top
  of a Git checkout is refused: there is no reviewed list of files.
- A tracked file on the never-ship list stops the build: local state
  (`.substrate/memory/`, `receipts/`, `usage/`, `traces/`, `.superpowers/`), a
  secret dotenv file, the machine's settings, a key or credential file by name.
- The finished zip is read back before anything is signed and must hold exactly
  the tracked files, each with its mode and content.
- `source_tree_sha256` is the SHA-256 of one line per file sorted by path,
  `<git mode> <sha256 of content>  <path>`. It was the hash of the sorted
  content hashes, so a renamed file or a changed mode kept it. A changed
  timestamp does not change it, and two builds of one commit are the same bytes.
- Tracked files with uncommitted changes are packaged as they stand and the
  manifest's `git_commit` ends in `-dirty`. Whether the files are the commit's
  is decided by hashing each one as Git hashes a blob and comparing it with the
  commit's tree, with replace refs off. `git status` is not asked: it skips a
  file marked skip-worktree or assume-unchanged.
- The zip is hashed and signed only if its bytes are the ones that were read
  back.

All seven published archives were compared with the tree at their tags on
2026-12-18: each holds exactly the tracked files.

## Artifact contents

The package includes substrate-owned scripts, templates, trust configuration,
workflows, and compact install assets. Consumer-heavy self-tests and source-only
knowledge siblings are not installed by default. Cheap installed-file and smoke
tests remain in consumer repositories; `--dev-tests` opts into the full source
self-test suite. Local state never ships: the memory chain, traces, work
receipts (`.substrate/receipts/`), the hooks' usage log (`.substrate/usage/`) and
execution scratch (`.superpowers/`) are untracked, are on the never-ship list,
and are named in the zip-hygiene check.

The kit's workflows and the consumer workflow templates pin every action to a
full commit SHA, with its version as a comment (`uses: actions/checkout@<sha>
# v7`), so moving a tag cannot change what a consumer's CI runs; Dependabot
still proposes the bumps, grouped into one pull request a week. It edits only
`.github/workflows/`, so `./manage.sh sync-pins` copies each pin from there into
the templates (`--check` reports drift, and a test fails while they differ; a
kit that pins nothing to copy from is an error, not "in sync").
Each pinned SHA is one the kit's own CI has run, except
`sigstore/cosign-installer` in the keyless release template, which never runs in
the kit. Its pin is operator-verified: the commit the floating `v3` tag resolved
to when the operator checked it upstream, which is cosign-installer's 3.9.1
release, and a test holds it there, so moving it means repeating that check. Node jobs run Node 24.
Jobs that run repository code hold a read-only token and check out without
persisting credentials; workflow expressions reach scripts through `env`, never
the script text. Every `pip install` in the kit's workflows and the templates,
including the one next to the signing key or OIDC identity, takes its versions
from `scripts/substrate-requirements.txt`, the same constraints file setup uses,
and a test rejects an install of a tool that file does not pin. In the kit
repository Dependabot bumps that file in one grouped pull request a week, and
only to versions published at least seven days earlier, since `cryptography` signs
releases; consumers receive new pins with each kit upgrade.

`docs/manifest.json` is generated from source knowledge docs and ADRs. It is not
hand-edited. `.substrate/install.json` is generated after render and records the
installed answers, owned-file hashes, version, and source tree used by later
drift checks.
Its stripped-install inventory fallback mirrors the canonical install-owned
surface lists exactly while deliberately excluding governed project-authored
knowledge directories from provenance, so a missing helper import does not
silently shrink the upgrade drift baseline.

## Verification

Release verification supports the configured signature backends and pins their
trusted material. The verifier executes the source bytes it checks and includes
the local dependency closure. A missing or malformed pin refuses verification;
the operator must choose the explicit unverified path for local development.

The release manifest binds the commit, source-tree identity, and artifact
SHA-256. `BENCHMARK.md` carries measured behavior but delegates exact artifact
provenance to that manifest. Review bundles include the evidence required for a
human or another agent to reproduce the decision.

The gate also verifies the tamper-evident memory chain, and in the strict
profile requires the log and its git-note anchor unconditionally: a deleted log
or an absent anchor is a named failure, never a silent downgrade to the unanchored check (that hedge was
the v3.8.50 self-audit's P1: a trust anchor failing open on absence). Once every
other gate has passed, each profile's release writes a fresh anchor for that
commit, so each release re-ties the chain to a known-good state; the first
strict release in a repo needs a one-time `./manage.sh memory anchor`.

The success line comes AFTER that, not before. The gate certifies the state it
LEAVES: the anchor is written, published, and re-verified, and only then is the
release called passed. The re-verification asks no shell variable — branching on
the profile loaded at gate start let a config raised to strict mid-run be
certified by the standard-tier check, so `verify --anchor` runs unconditionally
and reads the live profile itself. The gate also pins `.substrate/config` with a
fingerprint taken before its first validator and refuses to announce success if
that file changed while it ran: a run cannot certify a configuration the
repository no longer has. That pin is taken BEFORE the config is loaded, and the
load is proved not to have changed it — fingerprinting afterwards left the
already-cached profile, lang and test command outside what was pinned. Whether
the memory log is part of the release is likewise decided once, at the chain
check, and any change to that afterwards is a refusal rather than a skipped
verification. See [the memory trust anchor](08_memory_anchor.md).

The gate's own trusted inputs are SNAPSHOTTED, not re-read. Comparing
`.substrate/config` before and after the load still admitted A-B-A — swap the
file for exactly as long as the loader reads, restore it, and both fingerprints
match while the run carries the swapped values — so the gate copies the config to
a private directory and loads FROM the copy. There is no window rather than a
checked one. The config LOADER is treated the same way, because a loader sourced before
any validator attests it could act during the trusted release and restore itself
before integrity checks look. It is copied, the validators run over the live
tree, the live file is re-hashed to prove it is the one they saw, and the COPY is
sourced. Memory presence is tested
with `-e`, not `-f`: `-f` is false for a FIFO, so a non-regular `events.jsonl`
read as absent at both ends and every memory check was skipped while the gate
passed. Present-but-not-regular is a refusal, as is a symlinked config.

The runner array is expanded as `${RUN[@]+"${RUN[@]}"}`. On Bash 3.2 — still
`/bin/bash` on macOS — expanding an empty array under `set -u` aborts, so the
no-venv fallback was unreachable on exactly the hosts that needed it.

The gate PUBLISHES that anchor itself rather than delegating it. Git does not
transport `refs/notes/*` on a normal push, clone, or fetch, so a different clone
never receives the ref and cannot push it — v3.8.51 asked an operator to do
exactly that, which was impossible anywhere but the producing clone. When the
push is refused (no remote, no permission, an egress policy) the gate prints the
note payload and the `git notes --ref=substrate-memory add -f -m` command that
recreates it on any clone, because the payload travels in text where the ref
does not. A clone whose Git-ignored log ends with its session (a Claude Code
cloud session, or `SUBSTRATE_EPHEMERAL_CLONE=1`) is the exception: an anchor
published from it would outlive the only log it fits. There a base-tier gate
keeps the anchor local and says so, and a strict gate still tries to publish but
never suggests recreating the note on another clone.

The release gate runs deterministic validators, project tests, the guard proof
(`prove`, when `tests/guards.json` exists), policy evals, and artifact
verification in sequence, then records a `release-pass` memory event for the
commit it started on before writing the anchor (see
[lessons, records, and recall](10_lessons_recall.md)). A finalizer or verifier failure is a release
failure. Published HISTORY entries refer to real immutable commit objects, so
published release commits must merge without squash rewriting.

Signature strength depends on protection of the configured key or identity and
the remote trusted-base boundary. A local agent-writable install manifest is not
a substitute for the signed release. Hosts without a verification backend must
report that limitation instead of labeling an artifact verified.


`manage.sh check` runs `check_raw_file_io.py` alongside the other structural
pins: it fails the chain when the kit's own code does raw file I/O on a
repo-derived path, which is
the mechanized form of the link/TOCTOU class the earlier rounds fixed by hand.
