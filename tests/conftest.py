"""Test session setup: keep the suite hermetic, fast, and self-diagnosing.

- Forces direct linters (no `uv run` venv creation — the v3.2 hang source).
- Turns the hooks' usage log off (v3.11.0): the suite runs the hooks hundreds of
  times, and those runs are not the agent's work. Usage tests turn it back on.
- Pins SUBSTRATE_EPHEMERAL_CLONE=0 (v3.11.1): a Claude Code cloud session sets
  CLAUDE_CODE_REMOTE, which changes what the anchor messages say, and the suite
  must read the same on a laptop, in CI and in the cloud. Tests of the cloud
  case set it to 1 themselves.
- Arms a faulthandler watchdog: if the whole session runs past 50 minutes
  (or the bound SUBSTRATE_SUITE_WATCHDOG_SECONDS gives, for a host that runs
  the suite slower: 10 minutes at least, 2 hours at most),
  Python dumps every thread's traceback to .pytest_cache/watchdog-dump.txt and
  exits 1, so a hang is bounded AND diagnosable. The dump used to go to stderr,
  which pytest captures, so a watchdog kill printed nothing at all and read as
  a plain hook failure (found in a consumer, domain-lookup b061a74); the gate
  that runs the suite (scripts/run_python_gate.sh) now names that file. Every
  subprocess in the suite also carries its own timeout.
- Loads the PROJECT's fixtures from tests/conftest_project.py when present
  (v3.9.1). This file is substrate-owned and replaced on upgrade; a consumer
  that put its own fixtures here (live-DNS refusal, per-test resets) had to
  choose between losing them and refusing the upgrade. conftest_project.py is
  preserved by upgrades and left out of the drift baseline.
- Drops git's repository-local variables before anything else runs. git exports
  GIT_DIR to a hook, and from a linked worktree it is an absolute path, so a
  fixture's `git init`, `git config` or `git commit` in its own temp directory
  acts on the repository being pushed. Run by a pre-push hook from a worktree,
  this suite marked the real repository bare, set a test identity on it, added
  sixteen commits to the branch and repointed its hooks at a temp directory.
  A test that needs one of these variables passes it to its own subprocess.
"""
import contextlib
import faulthandler
import importlib.util
import os
from pathlib import Path

# `git rev-parse --local-env-vars`, plus GIT_NAMESPACE: the variables that say
# WHICH repository a git command acts on, or carry another command's config.
_GIT_LOCAL_ENV = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE", "GIT_PREFIX",
    "GIT_SHALLOW_FILE", "GIT_COMMON_DIR", "GIT_NAMESPACE",
)


def _drop_git_hook_env() -> list:
    """Remove git's repository-local variables from this process, so every child
    finds its repository from its own working directory. Returns what was set."""
    dropped = [name for name in _GIT_LOCAL_ENV if name in os.environ]
    for name in dropped:
        os.environ.pop(name, None)
    return dropped


_GIT_ENV_DROPPED = _drop_git_hook_env()

_FULL_SUITE_WATCHDOG_SECONDS = 3000
_WATCHDOG_ENV = "SUBSTRATE_SUITE_WATCHDOG_SECONDS"


def _watchdog_seconds() -> int:
    """The bound on the whole session. A host that takes longer than the
    default allows names its own bound, and the bound stays finite: a value
    that is no number, or outside 10 minutes to 2 hours, is not taken as
    given. GitHub's macOS runners take about 18 minutes for the suite, and
    one slow run was killed at 30 having failed nothing (v3.15.4)."""
    try:
        asked = int(os.environ.get(_WATCHDOG_ENV, ""))
    except ValueError:
        return _FULL_SUITE_WATCHDOG_SECONDS
    return min(max(asked, 600), 7200)
_watchdog_file = None
_PROJECT_CONFTEST = Path(__file__).with_name("conftest_project.py")


def _load_project_conftest():
    """Import tests/conftest_project.py and expose its fixtures and hooks here.
    Names this file already defines win: the project extends the substrate's
    session setup, it does not replace it (its own pytest_configure is called
    from ours)."""
    if not _PROJECT_CONFTEST.is_file() or _PROJECT_CONFTEST.is_symlink():
        return None
    spec = importlib.util.spec_from_file_location("conftest_project", _PROJECT_CONFTEST)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name, value in vars(mod).items():
        if not name.startswith("__") and name not in ("pytest_configure", "pytest_unconfigure"):
            globals().setdefault(name, value)
    return mod


_project = _load_project_conftest()


def pytest_configure(config):
    global _watchdog_file
    os.environ.setdefault("SUBSTRATE_LINT_DIRECT", "1")
    os.environ["SUBSTRATE_USAGE_LOG"] = "0"
    os.environ["SUBSTRATE_EPHEMERAL_CLONE"] = "0"
    # Watchdog over the WHOLE session, at twice what the suite takes or more. It took
    # 603 s in v3.8.32 and close to 1424 s in v3.15.10, where the 1800 s this was set to then
    # stopped a healthy run at 78%.
    # The dump file is best-effort; the watchdog is not. A dump path that cannot be
    # opened falls back to stderr rather than leaving the session unbounded.
    try:
        rootpath = getattr(config, "rootpath", None) or _PROJECT_CONFTEST.parent.parent
        dump = Path(str(rootpath)) / ".pytest_cache" / "watchdog-dump.txt"
        dump.parent.mkdir(parents=True, exist_ok=True)
        _watchdog_file = open(dump, "w", encoding="utf-8")  # noqa: SIM115 — lives for the session
    except Exception:
        _watchdog_file = None
    try:
        faulthandler.enable()
        if _watchdog_file is not None:
            faulthandler.dump_traceback_later(
                _watchdog_seconds(), exit=True, file=_watchdog_file
            )
        else:
            faulthandler.dump_traceback_later(_watchdog_seconds(), exit=True)
    except Exception:
        pass
    if _project is not None and hasattr(_project, "pytest_configure"):
        _project.pytest_configure(config)


def pytest_unconfigure(config):
    if _project is not None and hasattr(_project, "pytest_unconfigure"):
        _project.pytest_unconfigure(config)
    with contextlib.suppress(Exception):
        faulthandler.cancel_dump_traceback_later()
    if _watchdog_file is not None:
        with contextlib.suppress(Exception):
            _watchdog_file.close()
