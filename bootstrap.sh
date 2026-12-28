#!/usr/bin/env bash
set -euo pipefail
KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="$(pwd)"; RUNNER="auto"; WORKFLOW="superpowers"; UI_ENABLED="no"; PROFILE="standard"; LANG_PRIMARY="auto"; FORCE="no"; INSTALL_TOOLS="no"; RUN_DOCTOR="yes"; SANDBOX="0"; REMOTE_GOVERNANCE="0"; OWN_FROM=""; LEAVE_FROM=""; DEV_TESTS="no"; HOST_SANDBOX="auto"; GIVEN=" "
usage(){ cat <<'HELP'
Agent Substrate Kit v3 bootstrap
Options:
  --target PATH
  --runner auto|uv|python|poetry
  --workflow superpowers|gsd|none
  --ui yes|no
  --profile starter|standard|strict[+sandbox][+remote]   (+sandbox = egress containment; +remote = remote governance)
  --lang auto|python|node|go|none
  --force           (overwrite the files the kit writes. On a first install that includes your
                     own, so commit first; later, yours stay, and so do your AGENTS.md, docs and
                     .substrate/config)
  --install-tools   (runs `manage.sh setup`; bootstrap FAILS if setup does not complete)
  --no-doctor
  --no-host-sandbox   (leave Claude Code's own OS sandbox off; by default it is switched
                       on wherever this machine has it: Seatbelt, or bubblewrap and socat)
  --dev-tests   (vendor the kit's FULL self-test suite for dogfooding; default
                omits the heavy behavioral self-tests from the install)
HELP
}
while [[ $# -gt 0 ]]; do case "$1" in --target) TARGET="$2"; shift 2;; --runner) RUNNER="$2"; GIVEN="$GIVEN runner "; shift 2;; --workflow) WORKFLOW="$2"; GIVEN="$GIVEN workflow "; shift 2;; --ui) UI_ENABLED="$2"; GIVEN="$GIVEN ui "; shift 2;; --profile) PROFILE="$2"; GIVEN="$GIVEN profile "; shift 2;; --lang) LANG_PRIMARY="$2"; GIVEN="$GIVEN lang "; shift 2;; --force) FORCE="yes"; shift;; --no-host-sandbox) HOST_SANDBOX="off"; shift;; --own-files-from) OWN_FROM="$2"; shift 2;; --leave-from) LEAVE_FROM="$2"; shift 2;; --install-tools) INSTALL_TOOLS="yes"; shift;; --no-doctor) RUN_DOCTOR="no"; shift;; --dev-tests) DEV_TESTS="yes"; shift;; -h|--help) usage; exit 0;; *) echo "Unknown option $1"; usage; exit 1;; esac; done
case "$RUNNER" in auto|uv|python|poetry) ;; *) echo "invalid runner"; exit 1;; esac
case "$WORKFLOW" in superpowers|gsd|none) ;; *) echo "invalid workflow"; exit 1;; esac
# `+`-separated suffixes are CLI ALIASES, not new config enums: `strict+sandbox`,
# `strict+remote`, `strict+remote+sandbox` expand to the base governance profile PLUS
# orthogonal flags (SUBSTRATE_SANDBOX=1 egress containment, SUBSTRATE_REMOTE_GOVERNANCE=1
# remote governance). Capabilities are orthogonal to the governance level, so they are
# flags — NOT a combinatorial profile matrix. (v3.5.0 sandbox; v3.6.0 remote.)
if [[ "$PROFILE" == *+* ]]; then
  _base="${PROFILE%%+*}"; _flags="${PROFILE#*+}"; PROFILE="$_base"
  IFS='+' read -ra _flag_list <<< "$_flags"
  for _f in "${_flag_list[@]}"; do
    case "$_f" in
      sandbox) SANDBOX="1";;
      remote)  REMOTE_GOVERNANCE="1";;
      *) echo "invalid profile flag: $_f (allowed: sandbox, remote)"; exit 1;;
    esac
  done
fi
case "$PROFILE" in
  starter|standard|strict) ;;
  *) echo "invalid profile"; exit 1;;
esac
case "$LANG_PRIMARY" in auto|python|node|go|none) ;; *) echo "invalid lang"; exit 1;; esac
case "$UI_ENABLED" in yes|no|true|false|ui|no-ui) ;; *) echo "invalid ui"; exit 1;; esac
[[ "$UI_ENABLED" == "true" || "$UI_ENABLED" == "ui" ]] && UI_ENABLED="yes"; [[ "$UI_ENABLED" == "false" || "$UI_ENABLED" == "no-ui" ]] && UI_ENABLED="no"
mkdir -p "$TARGET"; cd "$TARGET"; REPO_ROOT="$(pwd)"; REPO_ROOT_REAL="$(pwd -P)"
# v3.8.14 (P1): refuse if ANY symlink in the target ESCAPES it — copy()/render()/`mkdir -p`
# would follow a symlinked ANCESTOR and write outside the repo (the v3.8.13 leaf-only rm -f
# did not cover a symlinked PARENT dir). Guards DIRECT bootstrap too, not just via upgrade.
if command -v python3 >/dev/null 2>&1; then
  python3 - "$REPO_ROOT" <<'PYEOF' || exit 2
import os, sys
root = os.path.realpath(sys.argv[1])
bad = []
for dp, dns, fns in os.walk(root):
    dns[:] = [d for d in dns if d not in (".git", "venv", ".venv", "node_modules")]
    for n in list(dns) + fns:
        p = os.path.join(dp, n)
        if os.path.islink(p):
            rp = os.path.realpath(p)
            if rp != root and not rp.startswith(root + os.sep):
                bad.append(p + " -> " + rp)
if bad:
    sys.stderr.write("bootstrap: refusing — symlink(s) escape the repo (a render would "
                     "write outside it):\n" + "\n".join(bad) + "\n")
    sys.exit(2)
PYEOF
fi
# `.git` is a folder, or a file in a linked worktree or a submodule. With neither, this may
# still be a folder INSIDE a repository (a package in a monorepo). `git init` there made a
# second repository: the hooks went into it, a commit in the real one ran none of them, and
# doctor passed (v3.15.10). The kit's hooks and checks run at the top of a repository.
if [ ! -e .git ]; then
  _outer="$(git rev-parse --show-toplevel 2>/dev/null || true)"
  if [ -n "$_outer" ]; then
    echo "bootstrap: refusing — $REPO_ROOT is a folder inside the Git repository at $_outer." >&2
    echo "  The kit's hooks and checks run at the top of a repository, so installed here they would never run." >&2
    echo "  Install it at the top:  --target \"$_outer\"" >&2
    echo "  Or, if this folder is meant to be a repository of its own, run \`git init\` in it first." >&2
    exit 2
  fi
  echo "==> Initializing git repository"; git init >/dev/null
fi
# Run again, an option that is not given stays as it was installed, and a lock is never lowered
# without being asked: `--force` alone took a strict project down to standard (v3.15.10).
# Without --force a finished install keeps its options, whatever is given: the config and the locks
# stay as they are, and the record and the last line must not say otherwise. That holds for one a
# later run was stopped on, too: it took a strict project's lock and gates. Only a first install
# that was stopped has no options yet.
if [ -f .substrate/config ] && [ ! -L .substrate/config ]; then
  if [ "$FORCE" != "yes" ] && [ -f .substrate/install.json ] && [ "$(head -n 1 .substrate/.installing 2>/dev/null)" != "first install" ]; then
    _gave="$GIVEN"; _p="$PROFILE"; _l="$LANG_PRIMARY"; _r="$RUNNER"; _x="$SANDBOX"; _g="$REMOTE_GOVERNANCE"; _u="$UI_ENABLED"; _w="$WORKFLOW"
    GIVEN=""; PROFILE="standard"; LANG_PRIMARY="auto"; RUNNER="auto"; SANDBOX="0"; REMOTE_GOVERNANCE="0"
  fi
  # These two are in the install record alone.
  _said(){ if [ -f .substrate/install.json ]; then sed -n "s/^[[:space:]]*\"$1\": \"\([a-z]*\)\".*/\1/p" .substrate/install.json | head -n 1; fi; }
  case "$GIVEN" in *" ui "*) ;; *) _v="$(_said ui)"; case "$_v" in yes|no) UI_ENABLED="$_v";; *) UI_ENABLED="no";; esac;; esac
  case "$GIVEN" in *" workflow "*) ;; *) _v="$(_said workflow)"; case "$_v" in superpowers|gsd|none) WORKFLOW="$_v";; *) WORKFLOW="superpowers";; esac;; esac
  _was(){ sed -n "s/^[[:space:]]*$1=[\"']\{0,1\}\([A-Za-z0-9]*\).*/\1/p" .substrate/config | tail -n 1; }
  _lock(){ if [ -f ".substrate/$1" ]; then tr -d '[:space:]' < ".substrate/$1"; fi; }
  _rank(){ case "$1" in starter) echo 1;; standard) echo 2;; strict) echo 3;; *) echo 0;; esac; }
  case "$GIVEN" in *" profile "*) ;; *) for _v in "$(_was SUBSTRATE_PROFILE)" "$(_lock required_profile)"; do
      if [ "$(_rank "$_v")" -gt 0 ] && { [ "$_v" = "$(_was SUBSTRATE_PROFILE)" ] || [ "$(_rank "$_v")" -gt "$(_rank "$PROFILE")" ]; }; then PROFILE="$_v"; fi
    done;; esac
  case "$GIVEN" in *" lang "*) ;; *) _v="$(_was SUBSTRATE_LANG)"; case "$_v" in python|node|go|none) LANG_PRIMARY="$_v";; esac;; esac
  case "$GIVEN" in *" runner "*) ;; *) _v="$(_was SUBSTRATE_RUNNER)"; case "$_v" in uv|python|poetry) RUNNER="$_v";; esac;; esac
  if [ "$(_was SUBSTRATE_SANDBOX)" = "1" ] || [ "$(_lock required_sandbox)" = "1" ]; then SANDBOX="1"; fi
  if [ "$(_was SUBSTRATE_REMOTE_GOVERNANCE)" = "1" ] || [ "$(_lock required_remote_governance)" = "1" ]; then REMOTE_GOVERNANCE="1"; fi
  if [ -n "${_gave:-}" ]; then
    _not=""
    case "$_gave" in *" profile "*) if [ "$_p" != "$PROFILE" ]; then _not="$_not --profile $_p (it is $PROFILE)"; fi
      if [ "$_x" = "1" ] && [ "$SANDBOX" != "1" ]; then _not="$_not +sandbox"; fi
      if [ "$_g" = "1" ] && [ "$REMOTE_GOVERNANCE" != "1" ]; then _not="$_not +remote"; fi;; esac
    case "$_gave" in *" lang "*) if [ "$_l" != "auto" ] && [ "$_l" != "$LANG_PRIMARY" ]; then _not="$_not --lang $_l (it is $LANG_PRIMARY)"; fi;; esac
    case "$_gave" in *" runner "*) if [ "$_r" != "auto" ] && [ "$_r" != "$RUNNER" ]; then _not="$_not --runner $_r (it is $RUNNER)"; fi;; esac
    case "$_gave" in *" ui "*) if [ "$_u" != "$UI_ENABLED" ]; then _not="$_not --ui $_u (it is $UI_ENABLED)"; fi;; esac
    case "$_gave" in *" workflow "*) if [ "$_w" != "$WORKFLOW" ]; then _not="$_not --workflow $_w (it is $WORKFLOW)"; fi;; esac
    if [ -n "$_not" ]; then
      echo "    note: an install that is here already keeps its options, so this was not applied:$_not"
      echo "          \`./manage.sh enable profile NAME --write\` raises the profile. Any of them can be set by running this again with --force."
    fi
  fi
fi
# Language auto-detect: existing project markers win; empty repo defaults to python.
if [[ "$LANG_PRIMARY" == "auto" ]]; then
  if [ -f pyproject.toml ] || [ -f setup.py ]; then LANG_PRIMARY="python"
  elif [ -f package.json ]; then LANG_PRIMARY="node"
  elif [ -f go.mod ]; then LANG_PRIMARY="go"
  else LANG_PRIMARY="python"; fi
fi
RUN_PREFIX=""; if [[ "$RUNNER" == "uv" ]]; then RUN_PREFIX="uv run"; elif [[ "$RUNNER" == "poetry" ]]; then RUN_PREFIX="poetry run"; elif [[ "$RUNNER" == "auto" && "$LANG_PRIMARY" == "python" ]]; then if command -v uv >/dev/null 2>&1; then RUN_PREFIX="uv run"; elif command -v poetry >/dev/null 2>&1; then RUN_PREFIX="poetry run"; fi; fi
PROJECT_SLUG="$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9._-' '-' | sed 's/^-//; s/-$//')"; [ -n "$PROJECT_SLUG" ] || PROJECT_SLUG="agent-substrate-project"; TODAY="$(date +%F)"
# Per-write no-follow guard (v3.8.15): the startup escaping-symlink scan is check-then-write;
# a symlink planted AFTER it would still be followed. Re-resolve the destination's real parent
# dir immediately before EACH write. v3.8.20 (bootstrap:85): "inside the repo" is NOT enough —
# an in-repo-POINTING symlinked ancestor (`.substrate -> .git`) aliased a write into protected
# git internals while staying under root. The invariant is now EXACT-PARENT: the destination's
# REAL parent must equal its LOGICAL parent ($REPO_ROOT_REAL/<dirname>), so ANY symlinked
# ancestor — escaping, aliasing, or .git-internal — is refused. Bootstrap mkdir -p's its own
# real dirs, so a legit install never trips this. (Residual: a symlink planted between this
# `pwd -P` and the cp/sed is a sub-ms window a shell installer cannot fully close without
# OS-level locking.)
# What `dirname` prints, in $DIR. A process for each of 600 took a quarter of an install (v3.15.10).
_dir(){ case "$1" in */*) DIR="${1%/*}"; DIR="${DIR:-/}";; *) DIR=".";; esac; }
_safe_dest(){ local d="$1" pd ld ex; _dir "$d"; pd="$(cd "$DIR" 2>/dev/null && pwd -P)" || { echo "bootstrap: refusing — cannot resolve destination dir for ${d#./}" >&2; exit 2; }
  ld="${DIR#./}"
  case "$ld" in .|"") ex="$REPO_ROOT_REAL" ;; /*) ex="$ld" ;; *) ex="$REPO_ROOT_REAL/$ld" ;; esac
  case "$ex" in "$REPO_ROOT_REAL"|"$REPO_ROOT_REAL"/*) : ;; *) echo "bootstrap: refusing write outside the repo: ${d#./} (expected parent $ex)" >&2; exit 2 ;; esac
  [ "$pd" = "$ex" ] || { echo "bootstrap: refusing — parent dir of ${d#./} is aliased/outside the repo (real: $pd, expected: $ex)" >&2; exit 2; }; }
# Create a directory path component-by-component, refusing any EXISTING symlink ancestor BEFORE
# creating anything (v3.8.21 / bootstrap:274). `mkdir -p` FOLLOWS a symlinked ancestor and would
# create dirs THROUGH it (e.g. `.github -> .git` -> `.git/workflows`) before _safe_dest could
# refuse — so the exact-parent guard was not mutation-free. This validates each ancestor first.
_safe_mkdir_p(){ local dir rest comp cur
  for dir in "$@"; do dir="${dir#./}"
    case "$dir" in ""|.|/) continue ;; esac
    cur=""; rest="$dir"
    while [ -n "$rest" ]; do
      comp="${rest%%/*}"; case "$rest" in */*) rest="${rest#*/}" ;; *) rest="" ;; esac
      [ -z "$comp" ] && continue
      cur="${cur:+$cur/}$comp"
      if [ -L "$cur" ]; then echo "bootstrap: refusing — path ancestor $cur is a symlink (would create dirs through it)" >&2; exit 2; fi
      if [ ! -e "$cur" ]; then mkdir "$cur" || { echo "bootstrap: cannot create $cur" >&2; exit 2; }
      elif [ ! -d "$cur" ]; then echo "bootstrap: refusing — path ancestor $cur exists and is not a directory" >&2; exit 2; fi
    done
  done; }
# rm -f the destination BEFORE writing (v3.8.13): plain `cp`/`sed >` FOLLOW a symlinked
# destination, so a symlink planted at a render target would write through it to an external
# file. Removing the link first makes cp/sed create a fresh regular file (no-follow write).
# Optional 3rd arg = a chmod mode applied ONLY on write (v3.8.21 / bootstrap:152): chmod'ing a
# SKIPPED pre-existing leaf could flip an external hard-linked inode's bits — so mode changes
# happen only to the fresh file we just wrote, never to a preserved/aliased one.
# Whose a file is (v3.15.10). A file that was here before the kit was skipped, and then hashed
# into the install record as the kit's own, so the next upgrade found it "unmodified" and replaced
# it without a word: a project's .claude/settings.json, its .pre-commit-config.yaml, its CI
# workflow. Now the record names what this script WROTE and nothing else, and:
#   First install: a file already here is the project's. It is recorded (`project_files`) and left
#     alone, and the kit's version is put beside it under .substrate/kit-version/.
#   Later: the record says which are, and for an install older than the record, Git does. That
#     holds with --force too: an older kit's `./manage.sh upgrade` runs this script with --force and
#     knows nothing of any of it. Any other file that stays keeps the hash it had on record.
# Never a reserved path: a file under scripts/ is the kit's or a collision, refused elsewhere.
KIT_VERSION_DIR=".substrate/kit-version"
# What this run writes, named before it is written and with the Git hash of its text (`-` for what
# this script makes up): the record comes last, so a run that stopped half way has none. The next
# run takes a file that still has that text for the kit's own, and writes it again. Without it the
# second run took the project's files for the kit's, or the kit's for the project's.
INSTALL_MARK=".substrate/.installing"; STAGED="$INSTALL_MARK.new"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK" "$STAGED"' EXIT
for _l in own leave had taken half edited changed loose drifted again; do : > "$WORK/$_l"; done
_listed(){ [ -s "$WORK/$2" ] && LC_ALL=C grep -Fxq -- "${1#./}" "$WORK/$2"; }
_here(){ [ -e "$1" ] || [ -L "$1" ]; }       # a dangling link is something, too
_oid(){ git hash-object --no-filters -- "$1"; }
_head=""; if [ -f "$INSTALL_MARK" ] && [ ! -L "$INSTALL_MARK" ]; then IFS= read -r _head < "$INSTALL_MARK" || true; fi
FIRST_INSTALL="yes"
if { [ -e .substrate/config ] || [ -e .substrate/install.json ]; } && [ "$_head" != "first install" ]; then FIRST_INSTALL="no"; fi
if [ -n "$_head" ]; then
  _last="$(tail -n 1 "$INSTALL_MARK")"
  while IFS= read -r _l; do
    _h="${_l%% *}"; _f="${_l#* }"
    if [ "$_h" = "~" ]; then printf '%s\n' "$_f" >> "$WORK/edited"; continue; fi
    if [ ! -f "$_f" ] || [ -L "$_f" ]; then continue; fi
    # One this script makes up is told by its date. The last of them may be half written.
    if [ "$_h" = "-" ]; then if [ "$_l" != "$_last" ] && [ "$_f" -nt "$INSTALL_MARK" ]; then _h="~"; fi
    elif [ "$(_oid "$_f")" != "$_h" ]; then _h="~"; fi
    if [ "$_h" = "~" ]; then printf '%s\n' "$_f" >> "$WORK/edited"
    else printf '%s\n' "$_f" >> "$WORK/half"; printf '%s\n' "$_l" >> "$WORK/again"; fi
  done < <(sed 1d "$INSTALL_MARK")
fi
# What cannot be done beside the files that are here is refused before anything is written.
for _f in .gitignore .gitattributes; do
  if [ -L "$_f" ]; then echo "bootstrap: refusing — $_f is a symlink (would append outside the repo). Nothing was changed." >&2; exit 2; fi
done
_py="$(command -v python3 || command -v python)"
if [ "$FIRST_INSTALL" = "yes" ] && [ "$FORCE" != "yes" ] && [ -e docs/manifest.json ] && ! grep -Fxq docs/manifest.json "$WORK/half" \
   && ! "$_py" -c 'import json, sys
try: d = json.load(open("docs/manifest.json", encoding="utf-8"))
except Exception: sys.exit(1)
sys.exit(0 if isinstance(d, dict) and {"decisions", "knowledge_docs"} <= set(d) else 1)'; then
  echo "bootstrap: refusing — docs/manifest.json is a file of yours, and the kit generates one at that path. Move or rename yours first, or pass --force to give it up. Nothing was changed." >&2; exit 2
fi
# scripts/ and manage.sh are the kit's by name, so a file of the project's there cannot stay beside
# the kit's. It was skipped, and the next upgrade replaced it. And `--install-tools` runs manage.sh:
# it replaced one that was not the kit's, which nobody had asked for (v3.15.10).
_rendered(){ sed -e "s/{{PROJECT_SLUG}}/$PROJECT_SLUG/g" -e "s/{{WORKFLOW}}/$WORKFLOW/g" -e "s/{{UI_ENABLED}}/$UI_ENABLED/g" -e "s/{{RUNNER}}/$RUNNER/g" -e "s/{{PROFILE}}/$PROFILE/g" -e "s/{{LANG}}/$LANG_PRIMARY/g" -e "s#{{RUN_PREFIX}}#$RUN_PREFIX#g" "$1" > "$WORK/stage"; }
_clash(){ if [ -e "$2" ] && [ ! -L "$2" ] && ! cmp -s "$1" "$2" && ! _listed "$2" half && ! _listed "$2" edited; then printf ' %s' "$2"; fi; }
_rendered "$KIT_DIR/templates/manage.sh.template"
if [ "$FIRST_INSTALL" = "yes" ] && [ "$FORCE" != "yes" ]; then
  _taken="$(_clash "$WORK/stage" manage.sh; for _f in "$KIT_DIR"/scripts/* "$KIT_DIR"/extras/*.py; do if [ -f "$_f" ]; then _clash "$_f" "scripts/${_f##*/}"; fi; done)"
  if [ -n "$_taken" ]; then
    echo "bootstrap: refusing — the kit has files of its own at:$_taken" >&2
    echo "  Move or rename yours first (tools/ is a good place). Or pass --force to have the kit's instead, which is also" >&2
    echo "  right when an earlier install of the kit left them: commit first, --force replaces your other files too. Nothing was changed." >&2; exit 2
  fi
fi
if [ "$INSTALL_TOOLS" = "yes" ] && [ "$FORCE" != "yes" ] && _here manage.sh && { [ -L manage.sh ] || ! cmp -s "$WORK/stage" manage.sh; } \
   && ! _listed manage.sh half && ! "$_py" -c 'import hashlib, json, os, sys
try: want = json.load(open(".substrate/install.json", encoding="utf-8"))["owned_file_sha256"]["manage.sh"]
except Exception: sys.exit(1)
sys.exit(0 if not os.path.islink("manage.sh") and want == hashlib.sha256(open("manage.sh", "rb").read()).hexdigest() else 1)'; then
  echo "bootstrap: refusing — --install-tools runs manage.sh, and the one here is not as the kit wrote it. Look at it, then pass --force to have the kit's, or leave out --install-tools. Nothing was changed." >&2; exit 2
fi
OWN_RECORDED="yes"
if [ -n "$LEAVE_FROM" ]; then cat "$LEAVE_FROM" > "$WORK/leave"; fi
if [ -n "$OWN_FROM" ]; then OWN_RECORDED="no"; cat "$OWN_FROM" > "$WORK/own"      # the upgrade records it
elif [ "$FIRST_INSTALL" = "no" ]; then
  _rc=0
  "$_py" -I "$KIT_DIR/scripts/substrate_upgrade.py" --root . --from "$KIT_DIR" --own-files --into "$WORK" > "$WORK/own" || _rc=$?
  case "$_rc" in 0) ;; 4) OWN_RECORDED="no" ;;
    3) OWN_RECORDED="no"
      if [ "$FORCE" = "yes" ]; then
        echo "bootstrap: refusing — this clone has only part of the Git history, so which files were the project's before the kit cannot be told, and --force would replace them. Run \`git fetch --unshallow\` first." >&2; exit 2
      fi ;;
    *) echo "bootstrap: FAILED — could not work out which files are the project's own (rc=$_rc); nothing was changed." >&2; exit 2 ;;
  esac
  # An older kit's upgrade runs this with --force, and prints nothing of what this script says. It
  # has asked about each file that is not as the record has it, and knows of no other.
  _first8(){ head -n 8 "$1" | while IFS= read -r _f; do printf '%q ' "$_f"; done; if [ "$(wc -l < "$1")" -gt 8 ]; then echo "..."; fi; }
  _with(){ case "$KIT_DIR" in
      */tmp*/extract|*/tmp*/extract/*)      # an older upgrade unpacked a release here, and removes it now
        echo "    unpack the release you upgraded from, and with KIT for the folder in it that has bootstrap.sh:" >&2
        echo "    python3 KIT/scripts/substrate_upgrade.py --root . --from THE-RELEASE.zip $1" >&2
        echo "    (add --allow-unverified for a release that is not signed)" >&2 ;;
      *) echo "    python3 \"$KIT_DIR/scripts/substrate_upgrade.py\" --root . --from \"$KIT_DIR\" --allow-unverified $1" >&2 ;;
    esac; }
  if [ "$FORCE" = "yes" ] && [ -s "$WORK/changed" ]; then
    echo "bootstrap: refusing — $(wc -l < "$WORK/changed" | tr -d ' ') file(s) hold a text that is not the kit's, and the install record does not say so. --force would replace them without a word: $(_first8 "$WORK/changed")" >&2
    echo "  Nothing was changed. The new kit's own upgrade names them and asks. Run it from this project:" >&2
    _with --plan; exit 2
  fi
  if [ "$FORCE" = "yes" ] && [ -s "$WORK/loose" ]; then
    echo "bootstrap: refusing — --force would replace $(wc -l < "$WORK/loose" | tr -d ' ') file(s) whose text Git does not have, and this copy of the kit has no history to tell whose they are: $(_first8 "$WORK/loose")" >&2
    echo "  Nothing was changed. Commit them first (\`git add -f\` for one your .gitignore names). Doing the same again then replaces them, and Git keeps your text." >&2
    echo "  To keep one that is yours, run the new kit's own upgrade instead, with --keep for each:" >&2
    _with "--write --keep FILE"; exit 2
  fi
fi
_over(){ local h; if [ "$FORCE" != "yes" ] || [ ! -f "$1" ] || ! _listed "$1" drifted; then return 0; fi
  h="$(git hash-object -w --no-filters -- "$1" 2>/dev/null)" || h=""
  echo "    OVER $1  (changed since the kit wrote it, and replaced now.${h:+ Your text: git cat-file -p ${h:0:12}})"; }
_safe_mkdir_p .substrate; _safe_dest "$INSTALL_MARK"; rm -f "$INSTALL_MARK"
{ if [ "$FIRST_INSTALL" = "yes" ]; then echo "first install"; else echo "again"; fi
  cat "$WORK/again"; sed 's/^/~ /' "$WORK/edited"; } > "$INSTALL_MARK"
# One Git process hashes them all: one for each file made an install a third slower.
# Not on Windows: its Git is no program of the shell's, and a named pipe is.
_ask=""
case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) ;;
  *) if mkfifo "$WORK/ask" "$WORK/told" 2>/dev/null; then _ask="yes"
    git hash-object --no-filters --stdin-paths < "$WORK/ask" > "$WORK/told" &
    exec 8> "$WORK/ask" 9< "$WORK/told"
    trap 'echo "bootstrap: FAILED — git hash-object stopped, or what was reading this output did. Run this again to finish." >&2; exit 2' PIPE
  fi;; esac
_note(){ local h="-"
  if [ -n "${2:-}" ]; then
    if [ -n "$_ask" ]; then printf '%s\n' "$2" >&8; IFS= read -r h <&9 || h=""; else h="$(_oid "$2")" || h=""; fi
    if [ -z "$h" ]; then echo "bootstrap: FAILED — git hash-object gave no answer for $2. Run this again to finish." >&2; exit 2; fi
  fi
  printf '%s %s\n' "$h" "${1#./}" >> "$INSTALL_MARK"; }
# A re-run fills this folder again. On a first install with --force nothing is kept beside.
if [ "$FORCE" = "yes" ] && [ -d "$KIT_VERSION_DIR" ]; then _safe_dest "$KIT_VERSION_DIR/x"; rm -rf "$KIT_VERSION_DIR"; fi
# A file name as it is printed: plain ASCII, because an older engine reads this output as UTF-8.
# Under a UTF-8 locale the bash of a Mac quotes half the bytes of a character and leaves the rest.
_shown(){ ( LC_ALL=C; case "$1" in *[!\ -~]*) printf '%q' "$1" | LC_ALL=C tr -c ' -~' '?';; *) printf '%s' "$1";; esac ); }
# Whether the file that is here stays.
_keep(){ _here "$1" || return 1
  if _listed "$1" leave; then return 0; fi
  if _listed "$1" half; then return 1; fi
  if [ "$FORCE" != "yes" ]; then return 0; fi
  if [ "$FIRST_INSTALL" = "yes" ]; then return 1; fi
  [ -L "$1" ] || _listed "$1" own; }
# A file that stays: say whose it is, and put the kit's version beside the project's.
_beside(){ local s="$1" d="$2" m="$3" k
  if _listed "$d" leave && ! _listed "$d" own; then echo "    SKIP $d"; return 0; fi
  if [ -L "$d" ]; then echo "    LINK $d  (left as it is. The kit does not write through links: an upgrade stops until this is a regular file)"; return 0; fi
  # A file with the very bytes the kit would write is the kit's, whoever put it there.
  if cmp -s "$s" "$d" 2>/dev/null; then printf '%s\n' "$d" >> "$WORK/taken"; echo "    SKIP $d"; return 0; fi
  if _listed "$d" edited; then    # on record goes what the kit wrote, so the next upgrade sees the change
    mkdir -p "$WORK/as-written/$(dirname "$d")"; cp "$s" "$WORK/as-written/$d"
    echo "    SKIP $d  (changed since the kit wrote it)"; return 0
  fi
  case "$d" in scripts/*|manage.sh|.substrate/*) echo "    SKIP $d"; return 0;; esac
  if [ "$FIRST_INSTALL" != "yes" ] && ! _listed "$d" own; then echo "    SKIP $d"; return 0; fi
  k="$KIT_VERSION_DIR/$d"; _dir "$k"; _safe_mkdir_p "$DIR"; _safe_dest "$k"; rm -f "$k"; cp "$s" "$k"; [ -z "$m" ] || chmod "$m" "$k"
  printf '%s\n' "$d" >> "$WORK/had"; echo "    KEPT $d  (yours; the kit's version is $k)"; }
# put FILE DEST [MODE]: the one way a finished file gets into the project.
QUIET="no"
put(){ local s="$1" d="${2#./}" m="${3:-}"; _dir "$d"; _safe_mkdir_p "$DIR"; _safe_dest "$d"
  if _keep "$d"; then _beside "$s" "$d" "$m"; return 0; fi
  _over "$d"; _note "$d" "$s"
  if [ -e "$STAGED" ] || [ -L "$STAGED" ]; then rm -f "$STAGED"; fi
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -f "$d" ]; }; then rm -f "$d"; fi    # `mv` replaces a file itself
  cp "$s" "$STAGED"; [ -z "$m" ] || chmod "$m" "$STAGED"
  mv -f "$STAGED" "$d"          # in one step: a file is here whole or not at all
  if [ "$QUIET" != "yes" ]; then echo "    +    $d"; fi; }
copy(){ put "$1" "$2" "${3:-}"; }
render(){ _rendered "$1"; put "$WORK/stage" "$2" "${3:-}"; }
# Whether a file this script writes itself is to be written.
_need(){ _here "$1" || return 0; if _listed "$1" leave; then return 1; fi; [ "$FORCE" = "yes" ] || _listed "$1" half; }
# wprep / wappend: the SAME per-write no-follow invariant copy()/render() inline, for the
# DIRECT redirection sites below (render_precommit + the config/lock/sandbox/docs/metadata
# `>`/`>>` writes). v3.8.13's _safe_dest guard was wired only into copy()/render(), so these
# raw redirections followed a PERSISTENT symlinked destination straight out of the repo — a
# deterministic external write, not the documented sub-ms race (v3.8.18 / bootstrap:136).
#   wprep  (truncating `>`): validate the real parent is in-repo, then unlink any leaf so `>`
#          creates a fresh regular file instead of following a planted link.
#   wappend (`>>` to .gitattributes/.gitignore, which must KEEP existing content): validate the
#          parent and REFUSE if the leaf is a symlink (a legit tracked dotfile is a regular file).
wprep(){ _dir "$1"; _safe_mkdir_p "$DIR"; _safe_dest "$1"; _over "$1"; _note "$1"; rm -f "$1"; }
# Portable hard-link count / permission bits (GNU `stat -c` else BSD `stat -f`; fallbacks are safe).
_nlink(){ stat -c %h "$1" 2>/dev/null || stat -f %l "$1" 2>/dev/null || echo 1; }
_pmode(){ stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null || echo ""; }
# wappend prepares an APPEND target: validate the parent, refuse a symlink leaf, and break a
# HARD LINK ONLY when one actually exists (v3.8.21 / bootstrap:110; refined v3.8.22 / bootstrap:137).
# `>>` on a hard-linked .gitignore/.gitattributes would grow an external same-inode victim; when
# nlink>1 we copy the content to a fresh same-dir temp and mv it over (new inode, external file
# untouched), PRESERVING the original mode. The v3.8.21 version rewrote EVERY existing target,
# which dropped a normal 0644 dotfile to mktemp's 0600 — so a non-hard-linked file is now left
# completely untouched and the subsequent `>>` appends to it directly.
wappend(){ _safe_dest "$1"; if [ -L "$1" ]; then echo "bootstrap: refusing — $1 is a symlink (would append outside the repo)" >&2; exit 2; fi
  if [ -e "$1" ] && [ "$(_nlink "$1")" -gt 1 ]; then
    local t m; m="$(_pmode "$1")"; t="$(mktemp "$(dirname "$1")/.wa.XXXXXX")" || { echo "bootstrap: cannot stage $1" >&2; exit 2; }
    cat "$1" > "$t"; [ -n "$m" ] && chmod "$m" "$t"; mv -f "$t" "$1"; fi
  # A last line without a newline is ended first. It ran into the kit's line (v3.15.10):
  # `private.txt` became `private.txtdocs/CURRENT_SESSION.md`, which ignores neither.
  if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then echo >> "$1"; fi; }
# Take apart the two lines an earlier install joined that way: FILE, and the first line it added.
# `packages/a/docs/CURRENT_SESSION.md` and `*docs/CURRENT_SESSION.md` may be rules of the project's
# own. Sure is only what Git has: the file with that last line and no newline after it. Without that,
# a line is taken apart when it reads as two (`private.txt` + `docs/...`), and else it is named.
_part_lines(){ local f="$1" add="$2" l own c hit one asked="no"
  if grep -Eq '^  "schema": 2,' .substrate/install.json 2>/dev/null && ! grep -Fq '"project_files_unsettled": true' .substrate/install.json; then asked="yes"; fi
  if [ "$FIRST_INSTALL" = "yes" ] || [ ! -f "$f" ] || [ -L "$f" ] || ! LC_ALL=C grep -Fq -- "$add" "$f"; then return 0; fi
  : > "$WORK/parted"; hit=""
  while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in "$add"|"#"*) ;; ?*"$add")
      own="${l%"$add"}"
      for c in $(git log --format=%H -- "$f" 2>/dev/null) ""; do
        if [ -n "$c" ] && [ "$(git show "$c:./$f" 2>/dev/null | tail -n 1; echo x)" = "${own}x" ]; then break; fi
      done
      if [ -z "$c" ]; then case "$own" in */|*"!") own="";; *[.\ ]*[A-Za-z0-9]) ;;
        *) if [ "$asked" = "no" ] && [ ! -d "${l%/*}" ]; then echo "    LOOK $f: \`$l\` may be two rules that an earlier install joined. If it is, put \`$add\` on a line of its own."; fi; own="";; esac; fi
      if [ -n "$own" ] && [ ! -d "${l%/*}" ]; then
        printf '%s\n%s\n' "$own" "$add" >> "$WORK/parted"; hit="$hit$own
"; continue; fi;;
    esac
    printf '%s\n' "$l" >> "$WORK/parted"
  done < "$f"
  if [ -z "$hit" ]; then return 0; fi
  wappend "$f"; cat "$WORK/parted" > "$f"
  while IFS= read -r one; do
    [ -n "$one" ] || continue
    echo "    FIX  $f: an earlier install wrote its first line onto the end of your last one, so \`$one\` did not count. It is a line of its own again."
    if [ "$f" != ".gitignore" ]; then continue; fi
    c="$(git ls-files -c -i -x "$one" 2>/dev/null | head -n 5 | tr '\n' ' ')"
    if [ -n "$c" ]; then echo "    FIX  $f: these are in Git although \`$one\` ignores them: ${c}(to take one out and keep the file: git rm --cached FILE)"; fi
  done <<< "$hit"; }
# render_precommit: render + strip profile/lang marker blocks.
#   starter  -> strip standard + strict blocks
#   standard -> strip strict blocks
#   strict   -> keep all
#   lang != python -> strip python-only blocks
render_precommit(){ local s="$1" d="$2" tmp="$WORK/precommit"
  # {{PY}} = substrate-venv python (always present after `manage.sh setup`,
  # has PyYAML + stdlib — runs validators in any language repo).
  sed -e "s#{{RUN_PREFIX}}#$RUN_PREFIX#g" -e "s#{{PY}}#.substrate/venv/bin/python#g" "$s" > "$tmp"
  if [[ "$PROFILE" == "starter" ]]; then
    awk '/^ *# >>> standard$/{skip=1} /^ *# <<< standard$/{skip=0; next} !skip' "$tmp" > "$tmp.2" && mv "$tmp.2" "$tmp"
  fi
  if [[ "$PROFILE" != "strict" ]]; then
    awk '/^ *# >>> strict$/{skip=1} /^ *# <<< strict$/{skip=0; next} !skip' "$tmp" > "$tmp.2" && mv "$tmp.2" "$tmp"
  fi
  if [[ "$LANG_PRIMARY" != "python" ]]; then
    awk '/^ *# >>> python-only$/{skip=1} /^ *# <<< python-only$/{skip=0; next} !skip' "$tmp" > "$tmp.2" && mv "$tmp.2" "$tmp"
  fi
  grep -v '^ *# >>> \|^ *# <<< ' "$tmp" > "$WORK/stage"; put "$WORK/stage" "$d"
}
echo "==> Installing Agent Substrate Kit v3 into $REPO_ROOT (profile=$PROFILE lang=$LANG_PRIMARY)"
# scripts/ is RESERVED by the substrate. If the target already has a scripts/ with the
# project's OWN files, warn + guide migration (advisory — never moves/clobbers anything;
# the copy below is SKIP-if-exists, so a name collision would otherwise silently leave
# the project's file shadowed by/mixed with substrate code). Real-repo trial #1.
if [ -d scripts ]; then
  _preexisting=""
  for _pf in scripts/*; do
    [ -f "$_pf" ] || continue
    _bn="${_pf##*/}"
    if [ -f "$KIT_DIR/scripts/$_bn" ] || [ -f "$KIT_DIR/extras/$_bn" ]; then continue; fi   # substrate-owned
    _preexisting="$_preexisting $_bn"
  done
  if [ -n "$_preexisting" ]; then
    echo "    !!   scripts/ is reserved by the substrate; found pre-existing project files:$_preexisting"
    echo "    !!   move them to tools/ or bin/ to avoid mixing project + substrate code (advisory; nothing was changed)."
  fi
fi
_safe_mkdir_p scripts .substrate
for f in "$KIT_DIR"/scripts/*; do [ -f "$f" ] || continue; copy "$f" "scripts/${f##*/}" +x; done
# Extras (heavier ceremony) install only at strict profile.
if [[ "$PROFILE" == "strict" ]]; then for f in "$KIT_DIR"/extras/*.py; do [ -f "$f" ] || continue; copy "$f" "scripts/${f##*/}" +x; done; fi
# _retire FILE NOW OID...: take out a file the kit no longer ships, which nothing here did before
# v3.15.13. Only a text the kit shipped goes, told by its Git hash (OID...); any other is somebody's
# work and stays, named. NOW is what to use instead. Before docs/knowledge/00_substrate.md is
# written, because that page lists what is in scripts/.
_retire(){ local d="$1" now="$2" h o used; shift 2
  if [ "$FORCE" != "yes" ] || [ ! -f "$d" ] || [ -L "$d" ] || _listed "$d" own; then return 0; fi
  h="$(_oid "$d")" || h=""
  for o in "$@"; do
    [ "$h" = "$o" ] || continue
    _dir "$d"; _safe_mkdir_p "$DIR"; _safe_dest "$d"; rm -f "$d"
    echo "    FIX  $d: taken out. The kit no longer ships it ($now took its place), and its name stopped Claude from committing inside the sandbox."
    used="$(git grep -lF -e "$d" -- '*.yml' '*.yaml' '*.json' '*.toml' '*.sh' '*.mk' '*Makefile' '*justfile' '*package.json' ':!scripts' ':!.substrate' ':!docs' 2>/dev/null | LC_ALL=C grep -E '^[A-Za-z0-9._/-]{1,60}$' | head -n 5 | tr '\n' ' ')" || used=""   # plain names only: an agent reads this
    if [ -n "$used" ]; then echo "    LOOK ${used}still names $d, which is gone: put $now there."; fi
    return 0
  done
  echo "    LOOK $d: the kit no longer ships it, and the one here is not as the kit wrote it, so it stays. Its name stops Claude from committing inside the sandbox: move what you need into a file with another name."; }
_retire scripts/check_secrets.py scripts/check_leaks.py c095075bbd62e4f31590b4f23b35503e43f12c8d 6c984e7c5bee49bc44b5c0df36e04faba3947f8e
# Substrate config: manage.sh + doctor read this. Operator may edit LINT/TYPECHECK/TEST commands.
# It holds commands and choices of the project's too, so a later run sets only the values it is for.
_set(){ local v; v="$(_was "$1")"; if [ "$v" = "$2" ]; then return 0; fi
  if [ -n "$v" ]; then sed "s/^\([[:space:]]*$1=\)[\"']\{0,1\}[A-Za-z0-9]*[\"']\{0,1\}/\1\"$2\"/" .substrate/config
  else cat .substrate/config; if [ -n "$(tail -c 1 .substrate/config)" ]; then echo; fi; printf '%s="%s"\n' "$1" "$2"; fi > "$WORK/config"
  _safe_dest .substrate/config; rm -f "$STAGED"; cp "$WORK/config" "$STAGED"; mv -f "$STAGED" .substrate/config
  echo "    ~    .substrate/config: $1=\"$2\""; }
if [ "$FIRST_INSTALL" = "no" ] && [ -f .substrate/config ] && [ ! -L .substrate/config ] && ! _listed .substrate/config half; then
  if [ "$FORCE" = "yes" ] && ! _listed .substrate/config leave; then
    _set SUBSTRATE_PROFILE "$PROFILE"; _set SUBSTRATE_LANG "$LANG_PRIMARY"; _set SUBSTRATE_RUNNER "$RUNNER"
    _set SUBSTRATE_SANDBOX "$SANDBOX"; _set SUBSTRATE_REMOTE_GOVERNANCE "$REMOTE_GOVERNANCE"
    if [ "$HOST_SANDBOX" = "off" ]; then _set SUBSTRATE_HOST_SANDBOX off; fi
  fi
elif _need .substrate/config; then
  wprep .substrate/config
  { echo "# Written by bootstrap.sh; parsed as DATA by scripts/_substrate_config.sh."; echo "# Do NOT source this file as shell."
    echo "SUBSTRATE_PROFILE=\"$PROFILE\""
    echo "SUBSTRATE_LANG=\"$LANG_PRIMARY\""
    echo "SUBSTRATE_RUNNER=\"$RUNNER\""
    echo "SUBSTRATE_HOST_SANDBOX=\"$HOST_SANDBOX\"   # auto = install and upgrade switch the Claude Code sandbox on where this machine has it; off = leave it alone"
    echo "SUBSTRATE_SANDBOX=\"$SANDBOX\"   # 1 = contain agent egress via scripts/sandbox_exec.sh (backend resolved from .substrate/sandbox.json)"
    echo "SUBSTRATE_REMOTE_GOVERNANCE=\"$REMOTE_GOVERNANCE\"   # 1 = enforce remote governance (CODEOWNERS coverage + trusted-base authority); needs a GitHub remote"
    case "$LANG_PRIMARY" in
      python) echo 'LINT_CMD=""        # ruff runs via pre-commit'; echo 'TYPECHECK_CMD=""   # e.g. "uv run mypy src/"'; echo 'TEST_CMD=""        # pytest runs via pre-commit';;
      node|go) # gates run through the adapter, which detects opt-in and skips cleanly.
              echo 'LINT_CMD="bash scripts/lang_gate.sh lint"'; echo 'TYPECHECK_CMD="bash scripts/lang_gate.sh typecheck"'; echo 'TEST_CMD="bash scripts/lang_gate.sh test"';;
      *)      echo 'LINT_CMD=""'; echo 'TYPECHECK_CMD=""'; echo 'TEST_CMD=""';;
    esac
    echo '# SUBSTRATE_CODE_SUFFIXES=".rs,.kt"   # extend doc-drift code suffixes'
  } > .substrate/config; echo "    +    .substrate/config"
fi
# Profile LOCK: the minimum profile this repo may run at. check_substrate_config
# and the runtime hook refuse to go BELOW it, so a PR can't flip strict->standard
# to disable strict-only behavior. CODEOWNED + frozen by the trusted-base guard;
# lowering it is a deliberate, reviewed act. (Re)written to match the install.
if _need .substrate/required_profile; then wprep .substrate/required_profile; echo "$PROFILE" > .substrate/required_profile; echo "    +    .substrate/required_profile"; fi
# Sandbox LOCK: the minimum containment requirement, frozen like required_profile.
# `--profile strict+sandbox` pins this to 1, so a PR can RAISE but never silently
# DISABLE containment (check_substrate_config + trusted-base enforce it). v3.5.1.
if _need .substrate/required_sandbox; then wprep .substrate/required_sandbox; echo "$SANDBOX" > .substrate/required_sandbox; echo "    +    .substrate/required_sandbox"; fi
# Remote-governance LOCK: the minimum remote-governance requirement, frozen like
# required_profile/required_sandbox. `--profile *+remote` pins this to 1 so a PR can
# RAISE but never silently DISABLE remote governance (check_substrate_config +
# trusted-base enforce it). Orthogonal to the profile — decoupled from strict. v3.6.0.
if _need .substrate/required_remote_governance; then wprep .substrate/required_remote_governance; echo "$REMOTE_GOVERNANCE" > .substrate/required_remote_governance; echo "    +    .substrate/required_remote_governance"; fi
# Release/upgrade TRUST ANCHOR (v3.7.13): copy the kit maintainer's minisign public key so
# this repo can VERIFY the authenticity of a kit release before applying an upgrade
# (scripts/verify_release.py / `./manage.sh verify-release`). Public key only — no secret.
if [ -f "$KIT_DIR/.substrate/trust/minisign.pub" ]; then
  _safe_mkdir_p .substrate/trust; copy "$KIT_DIR/.substrate/trust/minisign.pub" .substrate/trust/minisign.pub
fi
# Sandbox backend policy (DATA, validated fail-closed by scripts/sandbox_detect.py).
# Written always so it's discoverable + editable; only ENFORCED when SUBSTRATE_SANDBOX=1.
# backend=auto prefers @anthropic-ai/sandbox-runtime (srt) if present, else the OS-native
# primitive (Linux bubblewrap / macOS seatbelt), else none (fail-closed in strict+sandbox).
if _need .substrate/sandbox.json; then
  wprep .substrate/sandbox.json
  { echo '{'
    echo '  "backend": "auto",'
    echo '  "network": "deny",'
    echo '  "allowed_domains": [],'
    echo '  "write_scope": "repo",'
    echo '  "deny_read": ["~/.ssh", "~/.aws", "~/.config/gh", ".env"]'
    echo '}'
  } > .substrate/sandbox.json; echo "    +    .substrate/sandbox.json"
fi
render "$KIT_DIR/templates/AGENTS.md" AGENTS.md; render "$KIT_DIR/templates/CLAUDE.md" CLAUDE.md
# The kit's current instruction text, kept beside the project's AGENTS.md (which an upgrade
# never overwrites) so `./manage.sh instructions` can show and apply what changed.
render "$KIT_DIR/templates/AGENTS.md" .substrate/AGENTS.md.kit
if [[ "$LANG_PRIMARY" == "python" ]]; then render "$KIT_DIR/templates/pyproject.toml.template" pyproject.toml
  # An EXISTING pyproject.toml is operator-owned and never clobbered — but then it lacks the
  # kit's `[tool.ruff] extend-exclude`, so a direct `ruff check .` (or an editor integration)
  # will lint the vendored substrate in scripts/. The pre-commit gate is already safe without it
  # (run_python_gate.sh excludes the reserved dirs itself, v3.8.26), so this is ADVISORY only —
  # we tell the operator instead of editing their file.
  if [ -f pyproject.toml ] && ! grep -q '^\[tool\.ruff' pyproject.toml; then
    echo "    note: pyproject.toml is yours (kept as-is) and has no [tool.ruff] section."
    echo "          The kit's commit hooks skip the kit's own files, but for direct"
    echo "          \`ruff\`/editor runs add:  [tool.ruff]  extend-exclude = [\"scripts\", \".substrate\"]"
  fi
fi
render_precommit "$KIT_DIR/templates/pre-commit-config.yaml.template" .pre-commit-config.yaml
# --install-tools runs `./manage.sh setup`, so one that is not the kit's was refused above (v3.8.22).
render "$KIT_DIR/templates/manage.sh.template" manage.sh +x
render "$KIT_DIR/templates/codex/config.toml.template" .codex/config.toml; render "$KIT_DIR/templates/codex/hooks.json.template" .codex/hooks.json; render "$KIT_DIR/templates/claude/settings.json.template" .claude/settings.json
# Skills: the whole skill folder (SKILL.md + any references/) for both harnesses. A folder of that
# name that was here first stays as it is. Later the kit's files in it are replaced, and what is
# known to be the project's is never moved: it was set aside and put back, and a run that was
# stopped in between lost it.
_ours_in(){ local f any=""       # whether folder $1 is empty, or holds a file an earlier run of this script wrote
  while IFS= read -r f; do any="yes"; if _listed "$f" half || _listed "$f" edited; then return 0; fi; done < <(find "$1" ! -type d)
  [ -z "$any" ]; }
put_skill(){ local s="$1" d="$2" f QUIET="yes"
  if [ -L "$d" ] && { [ "$FORCE" != "yes" ] || [ "$FIRST_INSTALL" = "no" ]; }; then
    echo "    LINK $d  (left as it is. The kit does not write through links: an upgrade stops until this is a regular folder)"; return 0
  fi
  if [ -d "$d" ] && [ "$FORCE" != "yes" ] && ! _ours_in "$d"; then
    while IFS= read -r f; do
      if cmp -s "$f" "$s/${f#"$d"/}"; then printf '%s\n' "$f" >> "$WORK/taken"
      elif [ "$FIRST_INSTALL" = "yes" ] || _listed "$f" own; then printf '%s\n' "$f" >> "$WORK/had"; fi
    done < <(find "$d" -type f)
    echo "    SKIP $d"; return 0
  fi
  if [ -L "$d" ]; then rm -f "$d"; fi
  if [ -d "$d" ]; then
    while IFS= read -r -d '' f; do
      if [ "$FORCE" != "yes" ]; then if ! _listed "$f" half; then continue; fi
      elif [ "$FIRST_INSTALL" = "no" ] && _listed "$f" own; then
        if [ ! -e "$s/${f#"$d"/}" ]; then echo "    KEPT $(_shown "$f")  (yours)"; fi; continue
      elif [ -L "$f" ]; then echo "    -    $(_shown "$f")  (a link in a folder the kit replaces)"; fi
      _over "$f"; rm -f "$f"
    done < <(find "$d" ! -type d -print0)
  fi
  while IFS= read -r f; do put "$f" "$d/${f#"$s"/}"; done < <(find "$s" -type f | LC_ALL=C sort)
  echo "    +    $d"; }
for sd in "$KIT_DIR"/skills/*; do [ -d "$sd" ] || continue; sn="${sd##*/}"; _safe_mkdir_p ".agents/skills" ".claude/skills"; _safe_dest ".claude/skills/$sn"; _safe_dest ".agents/skills/$sn"
  put_skill "$sd" ".claude/skills/$sn"; put_skill "$sd" ".agents/skills/$sn"
done
_safe_mkdir_p .claude/agents .codex/agents; for f in "$KIT_DIR"/agents/claude/*; do [ -f "$f" ] && copy "$f" ".claude/agents/${f##*/}"; done; for f in "$KIT_DIR"/agents/codex/*; do [ -f "$f" ] && copy "$f" ".codex/agents/${f##*/}"; done
_safe_mkdir_p docs/decisions docs/postmortems docs/knowledge docs/templates docs/blind-spot-checklists
copy "$KIT_DIR/templates/0000-adr-template.md" docs/decisions/0000-template.md; copy "$KIT_DIR/templates/postmortem_template.md" docs/postmortems/_template.md; copy "$KIT_DIR/templates/knowledge_doc_template.md" docs/knowledge/_template.md; copy "$KIT_DIR/templates/finding_response.md" docs/templates/finding_response.md; copy "$KIT_DIR/templates/diy_ultrareview_prompts.md" docs/templates/diy_ultrareview_prompts.md
for f in "$KIT_DIR"/templates/blind-spot-checklists/*.md; do [ -f "$f" ] && copy "$f" "docs/blind-spot-checklists/${f##*/}"; done
if _need docs/HISTORY.md; then wprep docs/HISTORY.md; cat > docs/HISTORY.md <<'HISTORY'
# HISTORY.md — Append-only project changelog

**DO NOT EDIT prior entries.** Update only via `scripts/append_history.py`.
This file is `merge=union` in `.gitattributes` so concurrent branch entries combine.

HISTORY
echo "    +    docs/HISTORY.md"; fi
if _need docs/REJECTED.md; then wprep docs/REJECTED.md; cat > docs/REJECTED.md <<'REJECTED'
# REJECTED.md — Append-only log of rejected approaches

**DO NOT EDIT prior entries.** Append only via `./manage.sh reject`
(`scripts/append_rejected.py`). The newest entries are injected at SessionStart
so a future session does not re-propose something already ruled out.

This file is `merge=union` in `.gitattributes` so concurrent branch entries combine.

For a decision that needs full context and consequences, write an ADR in
`docs/decisions/` instead; this file is for one-liners.

REJECTED
echo "    +    docs/REJECTED.md"; fi
if _need docs/README.md; then wprep docs/README.md; cat > docs/README.md <<'DOCS'
# docs/

Project documentation index.

- `HISTORY.md` — append-only changelog.
- `manifest.json` — generated index of knowledge docs and ADRs.
- `decisions/` — Architecture Decision Records.
- `postmortems/` — bug/finding postmortems.
- `knowledge/` — subsystem knowledge docs with `covers:` frontmatter.
- `blind-spot-checklists/` — per-domain bug-class catalogs (read by the
  checklist-auditor subagent, not by the main context).
DOCS
echo "    +    docs/README.md"; fi
[ -e docs/ARCHITECTURE.md ] || { wprep docs/ARCHITECTURE.md; echo '# Architecture

TODO.' > docs/ARCHITECTURE.md; echo "    +    docs/ARCHITECTURE.md"; }
[ -e docs/INTENT.md ] || { wprep docs/INTENT.md; echo '# Intent

TODO.' > docs/INTENT.md; echo "    +    docs/INTENT.md"; }
if _need docs/knowledge/00_substrate.md; then wprep docs/knowledge/00_substrate.md; { echo '---'; echo 'purpose: Universal Agent Substrate Kit v3 files installed in this repo.'; echo "last_human_reviewed: $TODAY"; echo 'covers:'; find scripts -maxdepth 1 -type f \( -name '*.py' -o -name '*.sh' \) | sort | while read -r p; do echo "  - $p"; done; echo '---'; echo; echo '# Substrate'; echo; echo 'This document covers the installed AI/self-audit substrate scripts.'; } > docs/knowledge/00_substrate.md; echo "    +    docs/knowledge/00_substrate.md"; fi
# Consumer install OMITS the kit's heavy behavioral self-tests (test_hook_scripts,
# test_doc_consistency): on byte-identical vendored code they re-prove what the kit's
# OWN CI already proves, adding ~2 min to every consumer CI run for ~zero marginal
# safety (content-pins already detect vendored-file tampering more cheaply). The cheap
# install-integrity tests are KEPT — test_substrate_files.py runs only in an installed
# repo, test_smoke.py keeps pytest off exit-5 before the project adds tests, and
# conftest.py carries their fixtures. The kit's own tests/ dir is untouched. --dev-tests
# vendors the full suite (dogfooding). Strip list = scripts/_substrate_surfaces.py (SSOT).
_safe_mkdir_p tests
STRIP_TESTS=""
if [[ "$DEV_TESTS" != "yes" ]]; then
  STRIP_TESTS="$(python3 "$KIT_DIR/scripts/_substrate_surfaces.py" --consumer-strip-tests 2>/dev/null \
              || python "$KIT_DIR/scripts/_substrate_surfaces.py" --consumer-strip-tests 2>/dev/null || true)"
fi
for f in "$KIT_DIR"/tests/*.py; do
  [ -f "$f" ] || continue
  bn="${f##*/}"
  if [[ -n "$STRIP_TESTS" ]] && printf '%s\n' "$STRIP_TESTS" | grep -qxF "$bn"; then
    echo "    -    tests/$bn  (kit self-test; omitted from install — see --dev-tests)"; continue
  fi
  copy "$f" "tests/$bn"
done
copy "$KIT_DIR/templates/pytest.ini.template" pytest.ini   # deterministic, hermetic test runs in the installed repo too
_safe_mkdir_p .github/workflows; render "$KIT_DIR/workflows/ci.yml.template" .github/workflows/ci.yml; render "$KIT_DIR/workflows/scheduled-audit.yml.template" .github/workflows/scheduled-audit.yml; render "$KIT_DIR/workflows/agent-config-audit.yml.template" .github/workflows/agent-config-audit.yml
# Stage the trusted-base template under .substrate/ ALWAYS (like .substrate/sandbox.json)
# so `manage.sh enable remote --write` can install the active workflow later WITHOUT a
# re-bootstrap — the "scale on demand, one command" path. (No render placeholders in it;
# this raw copy == what the remote-tier render produces.) v3.6.1.
copy "$KIT_DIR/workflows/trusted-base-audit.yml.template" .substrate/trusted-base-audit.yml.template
# Distribution-tier templates (v3.7.18): staged DORMANT like trusted-base, activated on demand
# by `./manage.sh enable release ci|keyless` / `enable auto-upgrade` — the "ready
# out-of-the-box, scale by one command" path (no re-bootstrap needed to climb a rung).
for _rt in release-ci-minisign.yml.template release-keyless.yml.template auto-upgrade.yml.template; do
  [ -f "$KIT_DIR/workflows/$_rt" ] && copy "$KIT_DIR/workflows/$_rt" ".substrate/$_rt"
done
# Profile-ratchet staging (v3.8.2): the RAW pre-commit template (placeholders + marker
# blocks intact) plus the strict-only extras, so `manage.sh enable profile <p> --write`
# (scripts/substrate_profile.py) can re-render + install strict extras IN PLACE later —
# no kit checkout, no re-bootstrap. Same dormant-staging pattern as the workflow tiers.
copy "$KIT_DIR/templates/pre-commit-config.yaml.template" .substrate/pre-commit-config.yaml.template
for _xf in "$KIT_DIR"/extras/*.py; do
  [ -f "$_xf" ] && copy "$_xf" ".substrate/extras/${_xf##*/}"
done
# Strict root-of-trust: run base-branch validators against PR content so a PR
# cannot weaken both the policy and its own validator. This is a REMOTE-governance
# artifact (a CI workflow + CODEOWNERS authority that only mean anything on a GitHub
# remote), so v3.6.0 gates it on the remote tier — NOT the strict profile. A
# strict-LOCAL repo (no remote) no longer gets a useless CI workflow; `strict+remote`
# (or `enable remote`) writes it. (Decouples remote governance from `strict`.)
if [[ "$REMOTE_GOVERNANCE" == "1" ]]; then render "$KIT_DIR/workflows/trusted-base-audit.yml.template" .github/workflows/trusted-base-audit.yml; fi
copy "$KIT_DIR/templates/pull_request_template.md" .github/pull_request_template.md; copy "$KIT_DIR/templates/CODEOWNERS.template" .github/CODEOWNERS.suggested; copy "$KIT_DIR/templates/SECURITY.md" SECURITY.md; copy "$KIT_DIR/templates/CONTRIBUTING.md" CONTRIBUTING.md
# GitHub Copilot reads .github/copilot-instructions.md natively; point it at AGENTS.md.
copy "$KIT_DIR/templates/copilot-instructions.md" .github/copilot-instructions.md
# Path-scoped Copilot instructions (the dir copilot-instructions.md references).
_safe_mkdir_p .github/instructions; for f in "$KIT_DIR"/templates/github/*.instructions.md; do [ -f "$f" ] && copy "$f" ".github/instructions/${f##*/}"; done
# Copilot coding-agent hooks (preToolUse exfil guard via adapter + session handoff).
_safe_mkdir_p .github/hooks; copy "$KIT_DIR/templates/github/exfil-guard.hook.json" .github/hooks/exfil-guard.json
# Language-aware Dependabot: the project ecosystem + github-actions. The project
# entry excludes scripts/ (v3.10.7): a pip entry at / otherwise finds
# scripts/substrate-requirements.txt and proposes bumps to a substrate-owned file,
# which strict's trusted-base audit refuses and, once merged, makes upgrade refuse.
dependabot(){ local ECO
  case "$LANG_PRIMARY" in node) ECO="npm";; go) ECO="gomod";; python) ECO="pip";; *) ECO="";; esac
  { echo "# Dependabot — generated for lang=$LANG_PRIMARY. See docs for tuning."; echo "version: 2"; echo "updates:";
    if [ -n "$ECO" ]; then echo "  - package-ecosystem: \"$ECO\""; echo "    directory: \"/\""; echo "    schedule: {interval: \"weekly\"}"; echo "    open-pull-requests-limit: 5"; echo "    labels: [\"dependencies\", \"$LANG_PRIMARY\"]"; echo "    # scripts/ is substrate-owned: its tool pins arrive with kit upgrades."; echo "    exclude-paths:"; echo "      - \"scripts/**\""; fi
    echo "  - package-ecosystem: \"github-actions\""; echo "    directory: \"/\""; echo "    schedule: {interval: \"weekly\"}"; echo "    open-pull-requests-limit: 3"; echo "    labels: [\"dependencies\", \"ci\"]";
    echo "    groups:"; echo "      actions:"; echo "        patterns: [\"*\"]";
  } > "$WORK/stage"; put "$WORK/stage" .github/dependabot.yml; }
dependabot
if [ "$UI_ENABLED" == "yes" ]; then _safe_mkdir_p design-system/pages design-system/tokens; [ -e design-system/MASTER.md ] || { wprep design-system/MASTER.md; echo '# Design System Master

TODO.' > design-system/MASTER.md; echo "    +    design-system/MASTER.md"; }; fi
_part_lines .gitattributes 'docs/HISTORY.md merge=union'; _part_lines .gitignore docs/CURRENT_SESSION.md
if [ ! -e .gitattributes ] || ! grep -q 'docs/HISTORY.md' .gitattributes; then wappend .gitattributes; echo 'docs/HISTORY.md merge=union' >> .gitattributes; echo "    +    .gitattributes"; fi
# docs/REJECTED.md is append-only like HISTORY, so it needs the same union driver
# (v3.8.28). Separate guard so an EXISTING install that already has the HISTORY
# line still picks this up on re-bootstrap/upgrade.
if ! grep -q 'docs/REJECTED.md' .gitattributes 2>/dev/null; then wappend .gitattributes; echo 'docs/REJECTED.md merge=union' >> .gitattributes; fi
# v3.9.1: the agent bus is append-only coordination, merged the same way. Consumers
# were shipped the claim reader (`manage.sh bus`) but no bus, no protocol, and no union
# rule, so concurrent branches conflicted on it and one invented its own claim format
# the reader could not parse. Seed it only when ABSENT — never overwrite a bus.
if ! grep -q 'AGENT_BUS.md' .gitattributes 2>/dev/null; then wappend .gitattributes; echo 'AGENT_BUS.md merge=union' >> .gitattributes; fi
if [ ! -e AGENT_BUS.md ] && [ -f "$KIT_DIR/templates/AGENT_BUS.md.template" ]; then copy "$KIT_DIR/templates/AGENT_BUS.md.template" AGENT_BUS.md; fi
wappend .gitignore; [ -e .gitignore ] || touch .gitignore; for line in docs/CURRENT_SESSION.md docs/.todo_state.json .claude/settings.local.json .substrate/memory/ .substrate/traces/ .substrate/receipts/ .substrate/usage/ .substrate/audits/ .substrate/venv/ '.substrate/.installing*' .substrate/dep_cooldown_cache.json 'ai/audits/*/audit-report.json' __pycache__/ .venv/ .pytest_cache/ .ruff_cache/ .mypy_cache/ node_modules/ dist/ build/; do grep -qxF "$line" .gitignore || echo "$line" >> .gitignore; done
[ -e docs/.todo_state.json ] || { wprep docs/.todo_state.json; echo '{"version":1,"items":[]}' > docs/.todo_state.json; }
# Run substrate tools from the KIT, never the target's `scripts/` copy (v3.8.21 / bootstrap:323):
# on a non-force install into a repo with a pre-existing `scripts/update_manifest.py` collision,
# `copy` SKIPs and the target's (attacker's) file would otherwise be executed as trusted code.
# The kit's copy resolves the target repo via cwd (git rev-parse / `--root .`), so it operates on
# the right tree while running trusted code.
python3 "$KIT_DIR/scripts/update_manifest.py" --fix >/dev/null || python "$KIT_DIR/scripts/update_manifest.py" --fix >/dev/null
# Provenance + drift baseline for `./manage.sh upgrade` (v3.7.14): record the kit
# version/commit/source, the FULL answer set, and a hash of every owned file.
KIT_VER="$(tr -d '[:space:]' < "$KIT_DIR/VERSION" 2>/dev/null || echo 0.0.0)"
# SUBSTRATE_KIT_COMMIT/SOURCE let a verified installer (substrate-init) pass the commit parsed
# from the signed trusted comment — a .zip extract has no .git, so git rev-parse would record
# 'none' (v3.7.16 P2b). Env override wins; else fall back to the kit's own git metadata.
KIT_COMMIT="${SUBSTRATE_KIT_COMMIT:-$(git -C "$KIT_DIR" rev-parse --short HEAD 2>/dev/null || echo none)}"
KIT_SRC="${SUBSTRATE_KIT_SOURCE:-$(git -C "$KIT_DIR" remote get-url origin 2>/dev/null || echo "$KIT_DIR")}"
_WJ_RC=0
# The record names what this run wrote. A file it skipped keeps the hash it had: hashing the folders
# again made every local change to a kit file "unmodified", and the next upgrade removed it.
# When Git had to be asked what the project's files are, the next upgrade asks again and tells the
# person what it finds: nobody sees what an older kit's upgrade makes this script print.
{ sed -e 1d -e '/^~ /d' -e 's/^[^ ]* //' "$INSTALL_MARK"; cat "$WORK/taken"; } | LC_ALL=C sort -u > "$WORK/wrote"
LC_ALL=C sort -u "$WORK/own" "$WORK/had" | while IFS= read -r _f; do if [ -f "$_f" ] && ! _listed "$_f" taken; then printf '%s\n' "$_f"; fi; done > "$WORK/project"
_WJ=(--wrote-from "$WORK/wrote" --as-written "$WORK/as-written" --project-files-from "$WORK/project"); RECORDS="the older version"
if [ "$FIRST_INSTALL" = "yes" ]; then _WJ+=(--first); RECORDS="$KIT_VER"; elif [ "$FORCE" = "yes" ]; then _WJ+=(--full); RECORDS="$KIT_VER"; fi
if [ "$OWN_RECORDED" = "no" ]; then _WJ+=(--unsettled); fi
python3 "$KIT_DIR/scripts/write_install_json.py" --root . --version "$KIT_VER" --commit "$KIT_COMMIT" "${_WJ[@]}" \
  --source "$KIT_SRC" --installed-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --profile "$PROFILE" --lang "$LANG_PRIMARY" --runner "$RUNNER" --ui "$UI_ENABLED" \
  --workflow "$WORKFLOW" --sandbox "$SANDBOX" --remote-governance "$REMOTE_GOVERNANCE" >/dev/null 2>&1 \
  || _WJ_RC=$?   # capture, don't let `set -e` abort before the fail-closed guard below reports why
# Fail CLOSED if the provenance / drift baseline could not be written (v3.8.22 / bootstrap:367):
# the `|| true` above kept a bad finalizer from aborting, so a pre-created `.substrate/install.json`
# DIRECTORY (or symlink) left NO usable baseline yet bootstrap reported success — upgrade does this
# check, direct install now does too. v3.8.23 (bootstrap:370): existence alone is NOT proof the
# finalizer ran — a pre-created STALE but regular install.json (e.g. 0444, kit_version=OLD) passed
# the -f/-L test while the writer silently failed, leaving a baseline that vouches for the WRONG
# tree. Verify the RESULT reflects THIS install (kit_version == the kit we just rendered), the same
# content-not-rc rule the upgrade engine uses.
# v3.8.24 (bootstrap:391): comparing kit_version alone was not enough — a pre-created STALE but
# SAME-VERSION install.json (empty owned_file_sha256, stale answers) still masked a failed writer and
# left a useless drift baseline. The baseline must also VOUCH FOR THE TREE WE JUST RENDERED, so we
# require the recorded hash of `manage.sh` to equal the real hash of the installed manage.sh. Paired
# with the writer's real exit status (no longer swallowed), a pre-placed baseline cannot pass.
_prov_records_this_install(){ "$1" -c 'import hashlib, json, sys
try:
    d = json.load(open(".substrate/install.json"))
except Exception:
    sys.exit(1)
# A run that skips what is here leaves the project at the version it was (v3.15.10).
if not isinstance(d, dict) or not d.get("kit_version") or sys.argv[2] == sys.argv[1] != d["kit_version"]:
    sys.exit(1)
owned = d.get("owned_file_sha256")
if not isinstance(owned, dict) or not owned:
    sys.exit(1)
try:
    live = hashlib.sha256(open("manage.sh", "rb").read()).hexdigest()
except Exception:
    sys.exit(1)
sys.exit(0 if owned.get("manage.sh") == live or sys.argv[3] == "skipped" else 1)' "$KIT_VER" "$RECORDS" "$(if grep -Fxq manage.sh "$WORK/wrote"; then echo written; else echo skipped; fi)" 2>/dev/null; }
# python3 first, then `python` — same interpreter fallback the other bootstrap tool calls use, so a
# host that only has `python` is not hard-failed here after succeeding everywhere else (v3.8.23 auditor).
if [ "${_WJ_RC:-1}" -ne 0 ] || [ ! -f .substrate/install.json ] || [ -L .substrate/install.json ] || \
   ! { _prov_records_this_install python3 || _prov_records_this_install python; }; then
  echo "bootstrap: FAILED — provenance/drift baseline (.substrate/install.json) could not be written (writer rc=${_WJ_RC:-?}), is missing/not a regular file, or does not vouch for THIS install (kit_version=$KIT_VER + a matching manage.sh hash); the drift gate would be absent or vouch for the wrong tree. Remove the colliding path and re-run." >&2; exit 2
fi
rm -f "$INSTALL_MARK"       # the record is written and vouches for this tree: installed
if [ -n "$_ask" ]; then exec 8>&- 9<&-; trap - PIPE; fi
_at="$(sed -n 's/^  "kit_version": "\(.*\)",*$/\1/p' .substrate/install.json)"
if [ "$_at" != "$KIT_VER" ]; then
  echo "    note: files that were here were left as they are, so this project stays at v$_at. To bring it to v$KIT_VER:"
  echo "          python3 \"$KIT_DIR/scripts/substrate_upgrade.py\" --root . --from \"$KIT_DIR\" --allow-unverified --plan"
fi
if [ "$INSTALL_TOOLS" == "yes" ]; then
  # Do NOT swallow setup failure (v3.8.23 / bootstrap:388): `|| true` let bootstrap print the
  # normal "installed" message with rc=0 while setup had failed (e.g. `.substrate/venv` pre-created
  # as a regular FILE, so the venv could never be created) — the operator explicitly asked for the
  # tooling, and every gate that needs the venv would then fail later with no signal here.
  if ! ./manage.sh setup; then
    echo "bootstrap: FAILED — \`./manage.sh setup\` did not complete (requested via --install-tools); the substrate venv/tooling is incomplete. Fix the reported cause (e.g. a colliding .substrate/venv path) and re-run \`./manage.sh setup\`." >&2; exit 2
  fi
fi
# Default post-bootstrap check is --quick: the substrate venv does not
# exist until `./manage.sh setup`, so an operational/full doctor here
# would always BLOCK (the v3.2 bootstrap-deadlock bug). --install-tools
# runs setup first, so a full doctor is safe in that path.
if [ "$RUN_DOCTOR" == "yes" ]; then
  if [ "$INSTALL_TOOLS" == "yes" ]; then DOCTOR_MODE=""; else DOCTOR_MODE="--quick"; fi
  python3 "$KIT_DIR/scripts/substrate_doctor.py" $DOCTOR_MODE || python "$KIT_DIR/scripts/substrate_doctor.py" $DOCTOR_MODE
fi
# Claude Code's own OS sandbox, on by default where this machine has it (v3.15.0).
# The KIT's copy runs, on this project; it says one line and never fails the install.
# --no-host-sandbox skips it on this run even when the config was not rewritten.
if [ "$HOST_SANDBOX" = "off" ]; then
  if [ "$FORCE" != "yes" ] && [ -f .substrate/config ] \
     && ! grep -E '^[[:space:]]*SUBSTRATE_HOST_SANDBOX=' .substrate/config | tail -n 1 \
          | grep -Eq "=[[:space:]]*[\"']?off[\"']?([[:space:]]|#|\$)"; then
    echo "note: .substrate/config was kept as it was; add SUBSTRATE_HOST_SANDBOX=\"off\" to it so an upgrade leaves the sandbox off too"
  fi
else
  python3 "$KIT_DIR/scripts/host_sandbox.py" --auto --root "$PWD" 2>/dev/null \
    || python "$KIT_DIR/scripts/host_sandbox.py" --auto --root "$PWD" 2>/dev/null || true
fi
echo; echo "==> Agent Substrate Kit v3 installed (profile=$PROFILE, lang=$LANG_PRIMARY)."; echo "Next: ./manage.sh setup && ./manage.sh doctor --operational && ./manage.sh check"
# A project that already has code has no knowledge doc for it yet, and the docs
# check refuses a commit until it does. Say so: the closing line used to send
# the user straight to a first commit that the check then refused. Read-only,
# and silent if the check cannot run here.
# The KIT's copy of the check is run, on this project: a file of that name
# that was here before the install is the project's own and is not executed.
_gap="$( (SUBSTRATE_PROJECT_DIR="$PWD" CLAUDE_PROJECT_DIR="" python3 "$KIT_DIR/scripts/check_doc_drift.py" --json 2>/dev/null \
  || SUBSTRATE_PROJECT_DIR="$PWD" CLAUDE_PROJECT_DIR="" python "$KIT_DIR/scripts/check_doc_drift.py" --json 2>/dev/null) | (python3 -c 'import json,sys
g = json.load(sys.stdin).get("coverage_gap", [])
first = "".join(ch for ch in str(g[0]) if ch.isprintable() and ch != " ")[:120] if g else ""
print(len(g), first)' 2>/dev/null || true) )"
_gap_n="${_gap%% *}"; _gap_first="${_gap#* }"
case "$_gap_n" in ''|*[!0-9]*) _gap_n=0 ;; esac
if [ "$_gap_n" -gt 0 ]; then
  echo "Then edit AGENTS.md project-specific section."
  echo "Before your first commit: $_gap_n source file(s) have no knowledge doc yet (first: $_gap_first)."
  echo "  ./manage.sh check names them; a commit is refused until each is listed under covers: in a doc in docs/knowledge/."
else
  echo "Then edit AGENTS.md project-specific section and make your first commit."
fi
