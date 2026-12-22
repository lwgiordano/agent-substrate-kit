#!/usr/bin/env bash
# Python gate adapter — resolves the tool runner CONSISTENTLY with what
# `manage.sh setup` installed, so explicit --runner python/poetry don't
# render ambient or mismatched commands (the v3.2.1 runner-flexibility
# finding). Used by the python-only pre-commit hooks.
#
# Usage: scripts/run_python_gate.sh <format|lint|typecheck|test|tools>
set -euo pipefail
SUBSTRATE_RUNNER="auto"
# Fail CLOSED on an invalid config (don't silently run under defaults).
if [ -f scripts/_substrate_config.sh ]; then
  . scripts/_substrate_config.sh
  load_substrate_config || { echo "run_python_gate: refusing to run with invalid .substrate/config" >&2; exit 2; }
elif [ -f .substrate/config ]; then
  echo "run_python_gate: .substrate/config present but parser missing" >&2; exit 2
fi
gate="${1:?usage: run_python_gate.sh <format|lint|typecheck|test|tools>}"; shift || true

# Resolve a runner prefix deterministically. Explicit runner wins; if it
# is unavailable we FAIL loudly rather than silently falling back (a
# silent fallback is how the wrong env ran tools in v3.2.1).
resolve() {
  case "$SUBSTRATE_RUNNER" in
    uv)     command -v uv >/dev/null 2>&1 || { echo "run_python_gate: --runner uv selected but uv not found" >&2; exit 3; }; echo "uv run";;
    poetry) command -v poetry >/dev/null 2>&1 || { echo "run_python_gate: --runner poetry selected but poetry not found" >&2; exit 3; }; echo "poetry run";;
    python) echo "VENV";;
    auto|*)
      if command -v uv >/dev/null 2>&1 && [ -f pyproject.toml ]; then echo "uv run"
      elif command -v poetry >/dev/null 2>&1 && [ -f pyproject.toml ]; then echo "poetry run"
      else echo "VENV"; fi;;
  esac
}
PREFIX="$(resolve)"
# VENV: prefer project .venv, then substrate venv, then ambient.
_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
run_tool() {
  local tool="$1"; shift || true
  local -a cmd
  if [ "$PREFIX" = "VENV" ]; then
    if [ -x ".venv/bin/$tool" ]; then cmd=(".venv/bin/$tool")
    elif [ -x ".substrate/venv/bin/$tool" ]; then cmd=(".substrate/venv/bin/$tool")
    else cmd=("$tool"); fi
  elif $PREFIX python -c 'import shutil, sys; sys.exit(shutil.which(sys.argv[1]) is None)' "$tool" 2>/dev/null; then
    # shellcheck disable=SC2206
    cmd=($PREFIX "$tool")
  else
    # The project does not declare this tool and there is none on PATH (v3.15.10).
    # `uv run ruff` then ends with "Failed to spawn", and every commit failed on it in a
    # project whose pyproject.toml has no dev group. Borrow the version the kit is tested
    # with: uv lays it over the project's own environment and changes no file of the project.
    local pin; pin="$(sed -n "s/^\($tool==[^ ;#]*\).*/\1/p" "$_SCRIPTS_DIR/substrate-requirements.txt" 2>/dev/null | head -n 1)"
    if [ "$PREFIX" = "uv run" ] && [ -n "$pin" ]; then
      echo "run_python_gate: this project does not declare $tool; borrowing $pin (to choose your own: uv add --dev $tool)" >&2
      cmd=(uv run --with "$pin" "$tool")
    elif [ -x ".substrate/venv/bin/$tool" ]; then
      echo "run_python_gate: this project's environment has no $tool; using the substrate venv's" >&2
      cmd=(".substrate/venv/bin/$tool")
    else
      echo "run_python_gate: $tool is not in this project's environment ($PREFIX). Add it to the project's dev dependencies." >&2
      exit 3
    fi
  fi
  # Contain test/lint execution when the sandbox tier is enabled (v3.5.2): ruff/mypy/
  # pytest run project + test code. Fails closed (exit 3) if a backend is required but
  # absent. (run_tool here only ever runs ruff/mypy/pytest — never pre-commit itself.)
  if [ "${SUBSTRATE_SANDBOX:-0}" = "1" ] && [ -x "$_SCRIPTS_DIR/sandbox_exec.sh" ]; then
    "$_SCRIPTS_DIR/sandbox_exec.sh" "${cmd[@]}" "$@"
  else
    "${cmd[@]}" "$@"
  fi
}
# Drop the KIT's files from the ruff FILE ARGUMENTS (v3.8.26, and the whole of them since
# v3.15.10). Bootstrap refuses to clobber an existing pyproject.toml, so a project that has one
# (essentially every real Python project) never receives the kit's `[tool.ruff]` table, and ruff
# holds the kit's files to that project's rules, or to its own defaults. Config the project may
# not have cannot be the only thing between it and a working install, so the rule lives here.
# Only scripts/ and extras/ were dropped: the kit's tests and .substrate/extras/ failed the first
# commit, were reformatted by it, and the next upgrade then refused them as locally modified.
# Which files are the kit's is `project_paths` in _substrate_surfaces.py, the kit's own inventory.
# The project's own files under tests/ ARE linted. Filtering ARGUMENTS (rather than passing
# --config/--exclude) never overrides the project's own ruff excludes, and works the same for
# `ruff check` and `ruff format`, which do not accept the same exclude flags.
_ruff_args=()
_had_paths="no"
if [ "$gate" = "format" ] || [ "$gate" = "lint" ]; then
  _paths=()
  for _a in "$@"; do
    case "$_a" in -*) _ruff_args+=("$_a");; *) _had_paths="yes"; _paths+=("$_a");; esac
  done
  if [ "$_had_paths" = "yes" ]; then
    _py=".substrate/venv/bin/python"; [ -x "$_py" ] || _py="python3"
    _mine="$(mktemp)"
    # Fail CLOSED: with no answer nothing would be linted, and that would read as clean.
    "$_py" -I "$_SCRIPTS_DIR/_substrate_surfaces.py" --project-paths "${_paths[@]}" > "$_mine" \
      || { rm -f "$_mine"; echo "run_python_gate: cannot tell the project's files from the kit's (scripts/_substrate_surfaces.py failed)" >&2; exit 2; }
    while IFS= read -r -d '' _a; do _ruff_args+=("$_a"); done < "$_mine"
    rm -f "$_mine"
  fi
fi
# If EVERY path argument was substrate-reserved, there is nothing left to lint — do NOT fall
# through to a bare `ruff check` (with no paths ruff would walk the whole repo instead).
_only_reserved="no"
if [ "$_had_paths" = "yes" ]; then
  _remaining="no"
  for _a in ${_ruff_args[@]+"${_ruff_args[@]}"}; do
    case "$_a" in -*) ;; *) _remaining="yes";; esac
  done
  [ "$_remaining" = "no" ] && _only_reserved="yes"
fi
case "$gate" in
  # --force-exclude: honor extend-exclude (substrate-owned dirs) even though pre-commit passes
  # filenames explicitly on the command line; without it, ruff lints/formats explicitly-passed
  # paths regardless of the exclude list.
  format)    [ "$_only_reserved" = "yes" ] && exit 0
             run_tool ruff format --force-exclude ${_ruff_args[@]+"${_ruff_args[@]}"};;
  lint)      [ "$_only_reserved" = "yes" ] && exit 0
             run_tool ruff check --fix --force-exclude ${_ruff_args[@]+"${_ruff_args[@]}"};;
  typecheck) run_tool mypy "$@";;
  # The suite ends itself at its time bound (tests/conftest.py) with no word in the output:
  # pytest holds stderr, so what it was doing goes to a file. Name it (v3.15.10).
  test)      _dump=".pytest_cache/watchdog-dump.txt"; rm -f "$_dump"; _rc=0
             run_tool pytest tests/ -q "$@" || _rc=$?
             if [ "$_rc" != 0 ] && [ -s "$_dump" ]; then
               echo "run_python_gate: the suite ran past its time bound and stopped itself before it finished. $_dump says where it was. A slower machine sets SUBSTRATE_SUITE_WATCHDOG_SECONDS." >&2
             fi
             exit "$_rc";;
  # What setup runs once: a borrowed tool is fetched now, so a commit works offline.
  tools)     run_tool ruff --version && run_tool pytest --version;;
  *) echo "run_python_gate: unknown gate '$gate'" >&2; exit 2;;
esac
