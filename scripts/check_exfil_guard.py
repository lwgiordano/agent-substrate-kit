#!/usr/bin/env python3
"""PreToolUse guard: block secret-read and exfiltration shell commands.

THIN ADAPTER. The detection (regexes + decision logic) lives in
command_policy.py — the single shared source of truth used by both this
hook and the .substrate/config command-value validator. This file only:
parses the host's hook JSON/stdin, extracts the command from the
Claude/Codex/Copilot payload shapes, calls command_policy, and translates
a dangerous verdict into the blocking exit 2. Keeping detection out of the
adapter means editing the adapter cannot silently change config validation
(the v3.2.15 finding).

A TRIPWIRE, NOT A SANDBOX. It reads the command's text. A path the kit
denies reading by exact name (`.env`, `.env.<suffix>`, `~/.ssh`, `~/.aws`,
`~/.config/gh`) is refused when the text names it, whatever the verb, and so
is a glob that can match `.env`. It does not see a reader that never names
the file (`grep -r WORD .`) or a name the shell builds when the command runs
(a variable, brace expansion, a decoded string). The control that holds for
a shell read is the OS sandbox's read-deny list: `./manage.sh enable
host-sandbox` on Claude Code. `./manage.sh evals` lists each spelling that
still passes.

Wired as a PreToolUse (matcher: Bash) hook for Claude (.claude/
settings.json) and Codex (.codex/hooks.json); for Copilot the
copilot_hook_adapter translates the verdict into a permissionDecision.
Exit code 2 blocks the tool call and feeds stderr back to the model.

Profile tiers (read from .substrate/config SUBSTRATE_PROFILE):
  starter   — a read-denied path named at all, sensitive-path reads/moves,
              recursive secret grep
  standard  — + the whole environment (env/printenv with flags, export -p,
              declare -x, /proc/<pid>/environ, ps e, an inline interpreter
              that names its environment), git grep secrets,
              archive-to-public, find -exec over secret paths
  strict    — + network upload of a local file (curl -d @ / -T / upload)

A verdict that does not come is a refusal. The policy runs under an alarm of
its own (command_policy.deadline, five seconds); when it goes off the hook
exits 2. A hook that ran into the host's own timeout would be read as a hook
that broke, and the command would run.

Override for legitimate one-offs: set SUBSTRATE_ALLOW_SECRET_CMD to 1
(audited — the marker is grep-able).

Stdlib only. Exit codes: 0 allow | 2 block (reason on stderr).
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# v3.8.43 (round-26): shared guarded file-IO helpers. Fallbacks fail CLOSED —
# a reader yields None (no usable content) and a writer RAISES; neither
# degrades to an unguarded operation.

try:
    from _doc_common import safe_read_text as _safe_read_text
except Exception:  # pragma: no cover - stripped install
    def _safe_read_text(path, root=None, max_bytes=None, tail_bytes=None):
        return None
# Detection is owned by command_policy.py. `_looks_dangerous`/`_profile` are
# re-exported (back-compat for in-process tests) but are NOT defined here —
# this file is an adapter, not the policy.
from command_policy import (  # noqa: E402
    CommandPolicyUnavailable,
    looks_dangerous_command as _looks_dangerous,
    profile as _profile,
)
try:  # what to do instead, per reason; a policy file without it changes no verdict
    from command_policy import ADVICE as _ADVICE  # noqa: E402
except ImportError:  # pragma: no cover - older or stubbed policy module
    _ADVICE = {}
try:  # the policy's own time limit: a verdict that does not come is a refusal
    from command_policy import (  # noqa: E402
        CommandPolicyTimeout as _PolicyTimeout,
        deadline as _deadline,
    )
except ImportError:  # pragma: no cover - older or stubbed policy module
    import contextlib as _contextlib

    class _PolicyTimeout(Exception):
        pass

    def _deadline(seconds=None):
        return _contextlib.nullcontext()
from _doc_common import read_lock as _dc_read_lock  # noqa: E402
from _doc_common import safe_read_text as _dc_safe_read_text  # noqa: E402


def _root() -> Path:
    try:
        from _substrate_root import substrate_root as _sr
        return _sr()
    except Exception:
        return Path.cwd()


def _sandbox_required(root: Path) -> bool:
    """Containment is a REQUIRED minimum (so an UNCONTAINED Bash command must be
    blocked) when .substrate/required_sandbox=1 or SUBSTRATE_SANDBOX="1" in config.

    v3.8.33: the LOCK read fails CLOSED. The old single try/except returned
    False on ANY error, so a present-but-unreadable required_sandbox=1 (chmod —
    not content drift, so the freeze never sees it) silently allowed uncontained
    Bash. A lock that EXISTS but cannot be read, or holds a value outside
    {'0','1'}, now counts as REQUIRED. Config stays best-effort: it is the
    agent-writable OPT-IN surface, not the authority — an unreadable config
    simply fails to opt in."""
    # v3.8.36: canonical fail-closed reader. is_file() FOLLOWED SYMLINKS, so a
    # lock symlinked to attacker-controlled '0' lowered the containment floor,
    # and a DIRECTORY lock read as absent (Codex round-19). The canonical
    # reader refuses both: any "bad" state (symlink/dir/unreadable/undecodable/
    # out-of-domain) means containment REQUIRED.
    state, val, _reason = _dc_read_lock(root / ".substrate" / "required_sandbox", {"0", "1"}, root=root)
    if state == "bad":
        return True
    if state == "ok" and val == "1":
        return True
    try:
        cfg = root / ".substrate" / "config"
        # v3.8.43 (round-26 P2): a FIFO .substrate/config hung the guard here —
        # is_file() is True for a FIFO and read_text() then blocks forever.
        # The shared guarded reader refuses linked/non-regular/routed configs and
        # never blocks; None means "no usable config", which leaves the caller on
        # its existing fail-closed default.
        _cfg_text = _dc_safe_read_text(cfg, root, max_bytes=1 << 20)
        if _cfg_text is not None:
            for ln in _cfg_text.splitlines():
                ln = ln.split("#", 1)[0].strip()
                if ln.startswith("SUBSTRATE_SANDBOX=") and ln.split("=", 1)[1].strip().strip("\"'") == "1":
                    return True
    except Exception:
        return False
    return False


def _claude_strict_sandbox(root: Path) -> bool:
    """True iff Claude's native sandbox is CONFIGURED to contain every Bash command:
    sandbox.enabled=true AND allowUnsandboxedCommands=false (strict mode). Honest
    detection of the host's enforcement CONFIG (the PreToolUse hook cannot read the
    runtime sandbox state — Claude exposes no sandbox field/env var to hooks).

    The value that counts is the one Claude Code applies: project local over
    project shared over user. Earlier, any ONE strict file was accepted, so
    a strict `.claude/settings.json` under a `settings.local.json` that set
    `enabled: false` (or reopened the retry) still read as contained. A project
    settings file that is present but cannot be read as plain JSON proves
    nothing, so it fails the proof, and so does any `excludedCommands` entry.
    Not judged: managed settings and a `--settings` flag, which sit above these
    files, and the keys that loosen the sandbox itself (weaker nested or network
    isolation). `host_sandbox.effective` holds the same rule
    for the doctor; tests/test_host_sandbox.py keeps the two in step."""
    # v3.8.47 (round-30 P2, surfaced when loop targets started inheriting their
    # iterable's origin): these were read raw. The two IN-REPO settings files
    # are read with containment against `root`; the user's home settings file
    # is outside any repo, so it gets the leaf guards and no containment root.
    # Split rather than passing a conditional root variable — the wrong-root
    # invariant test rightly rejects that shape, and it is the shape that
    # produced four silent regressions in v3.8.43.
    def _block(raw, present):
        # {} = absent or no sandbox object; None = present but unusable.
        if raw is None:
            return None if present else {}
        try:
            data = json.loads(raw)
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        sb = data.get("sandbox", {})
        return sb if isinstance(sb, dict) else None

    blocks = []
    for p in (root / ".claude" / "settings.local.json",
              root / ".claude" / "settings.json"):
        sb = _block(_safe_read_text(p, root, max_bytes=8 << 20), os.path.lexists(p))
        if sb is None:
            return False
        blocks.append(sb)
    # The user's settings live in CLAUDE_CONFIG_DIR when Claude Code was started
    # with it, else in ~/.claude. Outside the repository, so no containment root.
    # A user file that is there but cannot be read as plain JSON may hold the
    # `false` Claude Code would honour, so it fails the proof as a project file does.
    home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude")) / "settings.json"
    user = _block(_dc_safe_read_text(home, None, max_bytes=8 << 20), os.path.lexists(home))
    if user is None:
        return False
    blocks.append(user)
    # `excludedCommands` names commands that run OUTSIDE the sandbox even with the
    # retry closed, and the lists add up across files: one entry anywhere ends
    # "every command is contained".
    if any(sb.get("excludedCommands") for sb in blocks):
        return False

    def _first(key):
        return next((sb[key] for sb in blocks if key in sb), None)

    # A `false` in the user's own settings holds over a project's `true`.
    if user.get("enabled") is False:
        return False
    return _first("enabled") is True and _first("allowUnsandboxedCommands") is False


def _hook_host() -> str:
    """Which host invoked this hook — from SUBSTRATE_HOOK_HOST, set in the generated
    Claude/Codex hook commands (and passed as "copilot" by the Copilot adapter).
    Unknown/empty => host-BOUND proofs (Claude settings) do NOT apply (fail-closed)."""
    return os.environ.get("SUBSTRATE_HOOK_HOST", "").strip().lower()


def _provably_contained(root: Path, host: str) -> bool:
    """Provable containment for THIS host — never a guess. Env-marker proofs are
    host-independent (the command is actually routed/attested-contained); Claude's
    settings.json proves containment ONLY for the Claude host — it says nothing about
    a Codex / Copilot / unknown invocation (the v3.5.5-audit P1 proof-binding gap)."""
    if os.environ.get("SUBSTRATE_SANDBOXED") == "1":
        return True   # ran through scripts/sandbox_exec.sh (any host)
    if os.environ.get("SUBSTRATE_HOST_SANDBOX") == "1":
        return True   # operator attests host containment (srt-wrapped, container, …; any host)
    if host == "claude" and _claude_strict_sandbox(root):
        return True   # Claude strict-sandbox config binds to the Claude host ONLY
    return False


def _usage(root: Path, outcome: str, rule: str | None, started: float) -> None:
    """One usage event per Bash decision (v3.11.0): the outcome and the fixed name
    of the rule that decided, never the command. Best-effort: recording cannot
    change the verdict, so it is called after the verdict is fixed."""
    try:
        import harness_usage
        harness_usage.record("exfil-guard", outcome, rule, root=root,
                             ms=int((time.monotonic() - started) * 1000))
    except Exception:  # noqa: BLE001 - observability never decides
        pass


def main() -> int:
    started = time.monotonic()
    # Compute the containment requirement BEFORE parsing, so a malformed Bash
    # payload fails CLOSED under required_sandbox (a hook that can't read the
    # command can't prove containment) — v3.5.5-audit P2.
    _r = _root()
    required = _sandbox_required(_r)
    host = _hook_host()

    def _block_required(why: str) -> int:
        print(f"exfil-guard: BLOCKED — containment is required ({why}).", file=sys.stderr)
        _usage(_r, "deny", f"containment required: {why}", started)
        return 2

    try:
        raw = sys.stdin.read()
        hook = json.loads(raw) if raw.strip() else {}
    except Exception:
        return _block_required("hook input was malformed") if required else 0
    # Only guard the shell tool; non-Bash tools are NOT shell execution (governed
    # by Read/Edit permission rules). None (absent) falls through to inspection.
    if hook.get("tool_name") not in (None, "Bash"):
        return 0
    tool_input = hook.get("tool_input")
    if not isinstance(tool_input, dict):
        return _block_required("the Bash payload was missing or malformed") if required else 0
    cmd = str(tool_input.get("command", ""))
    if not cmd:
        return _block_required("no command was provided") if required else 0
    # SANDBOX CONTAINMENT GATE (v3.5.5/3.5.6, HOST-AWARE). When containment is
    # REQUIRED, an interactive Bash command that is NOT provably contained FOR THIS
    # HOST must be BLOCKED. The hook cannot read the host's runtime sandbox state,
    # so we require PROOF — absent it we refuse rather than fake it. NOT escapable
    # by SUBSTRATE_ALLOW_SECRET_CMD (the exfil-tripwire override, not a containment one).
    if required and not _provably_contained(_r, host):
        hint = "" if host in ("claude", "codex", "copilot") else " (host unknown — set SUBSTRATE_HOOK_HOST)"
        print(
            "exfil-guard: BLOCKED — containment is REQUIRED (.substrate/required_sandbox=1) "
            f"but this Bash command is not provably sandboxed{hint}.\n"
            "Satisfy it by ONE of: run via `scripts/sandbox_exec.sh` (sets SUBSTRATE_SANDBOXED=1); "
            "enable Claude strict sandbox (sandbox.enabled + allowUnsandboxedCommands=false) when "
            "the host is Claude; or set SUBSTRATE_HOST_SANDBOX=1 if the host already contains "
            "execution (`npx @anthropic-ai/sandbox-runtime claude`, a container, …).",
            file=sys.stderr,
        )
        _usage(_r, "deny", "containment required: not provably sandboxed", started)
        return 2
    # Audited override for legitimate one-offs (exfil tripwire only). The usage
    # event names the rule the override bypassed (v3.11.0): an override where a
    # rule would have blocked is an operator judging that block a false positive.
    if os.environ.get("SUBSTRATE_ALLOW_SECRET_CMD", "") in ("1", "true", "yes"):
        bypassed = None
        try:
            with _deadline():
                bypassed = _looks_dangerous(cmd, _profile())
        except Exception:  # noqa: BLE001 - attribution only; the override stands
            bypassed = None
        _usage(_r, "override", bypassed, started)
        return 0
    # FAIL CLOSED: an invalid/unreadable profile must BLOCK, not downgrade.
    try:
        profile = _profile()
        with _deadline():
            reason = _looks_dangerous(cmd, profile)
    except CommandPolicyUnavailable as e:
        print(f"exfil-guard: BLOCKED — command policy unavailable: {e}", file=sys.stderr)
        _usage(_r, "deny", "command policy unavailable", started)
        return 2
    except _PolicyTimeout as e:
        # A hook that runs past the host's own limit is read as a hook that
        # broke, and the command runs. The policy stops first and refuses.
        print(f"exfil-guard: BLOCKED — the command policy reached {e}, so the command "
              "was not judged and did not run. A shorter command is judged faster: "
              "put long text in a file and pass the file.", file=sys.stderr)
        _usage(_r, "deny", "command policy timed out", started)
        return 2
    except Exception as e:  # noqa: BLE001 - a policy that failed has not allowed anything
        # Any other error would end the hook with exit 1, which a host reads as
        # "the hook broke, run the command". A command the policy could not
        # judge is refused instead.
        print("exfil-guard: BLOCKED — the command policy failed on this command "
              f"({e.__class__.__name__}), so it was not judged.", file=sys.stderr)
        _usage(_r, "deny", "command policy unavailable", started)
        return 2
    if reason:
        advice = _ADVICE.get(reason)
        print(
            "exfil-guard: BLOCKED — " + reason + ".\n"
            "The command did not run. This guard matches command text against patterns "
            "that read or send secrets, so it can also stop a harmless command. If the "
            "work does not need the secret, do it without the part named above. "
            + (advice + " " if advice else "") +
            "Only the "
            "operator can override the guard (SUBSTRATE_ALLOW_SECRET_CMD set to 1 in the "
            "session's environment, audited); a command cannot set it for itself.",
            file=sys.stderr,
        )
        _usage(_r, "deny", reason, started)
        return 2
    _usage(_r, "allow", None, started)
    return 0


if __name__ == "__main__":
    sys.exit(main())
