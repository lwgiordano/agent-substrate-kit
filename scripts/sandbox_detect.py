#!/usr/bin/env python3
"""Resolve the sandbox BACKEND for egress/filesystem containment.

The substrate composes OS sandbox primitives — it does NOT hand-roll isolation.
This resolver reads `.substrate/sandbox.json` (DATA, validated fail-closed),
detects which backends are actually available on this host, and picks one:

  backend = auto | anthropic-srt | bubblewrap | seatbelt | none

  auto → prefer anthropic-srt (whole-process, fs-scope + egress allowlist) if the
         `srt` CLI is on PATH; else the OS-native primitive (Linux bubblewrap /
         macOS seatbelt, NETWORK containment only); else none.

Backends are NOT equal — capabilities are reported honestly so `go-live` never
overclaims:
  anthropic-srt : network deny+allowlist, filesystem write-scope, read-deny   (needs Node/npm)
  bubblewrap    : network containment only (private netns)                     (Linux)
  seatbelt      : network containment only (deny network*)                     (macOS)
  none          : NO containment

Optional dependency, never mandatory: a Python/Go/none repo is never forced to
install Node just to use the substrate — `srt` is used only if already present.

CLI:
  sandbox_detect.py --json [--root DIR]      machine-readable resolution (for doctor/go-live)
  sandbox_detect.py --backend [--root DIR]   print the resolved backend id only
  sandbox_detect.py --emit-srt-settings PATH [--root DIR]
                                             translate sandbox.json → an srt-settings.json
Exit: 0 ok | 2 invalid sandbox.json (fail-closed) | 3 requested backend unavailable. Stdlib only.
"""
from __future__ import annotations

import fnmatch
import itertools
import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path

# v3.8.43 (round-26): shared guarded file-IO helpers. Fallbacks fail CLOSED —
# a reader yields None (no usable content) and a writer RAISES; neither
# degrades to an unguarded operation.
sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from _doc_common import safe_read_text as _safe_read_text
except Exception:  # pragma: no cover - stripped install
    def _safe_read_text(path, root=None, max_bytes=None, tail_bytes=None):
        return None

_BACKENDS = {"auto", "anthropic-srt", "bubblewrap", "seatbelt", "none"}
_NETWORK = {"deny", "allowlist"}
_WRITE_SCOPE = {"repo", "cwd", "none"}

# Honest capability map per concrete (resolved) backend.
_CAPS = {
    "anthropic-srt": {"network": True, "egress_allowlist": True, "fs_write_scope": True, "read_deny": True},
    "bubblewrap":    {"network": True, "egress_allowlist": False, "fs_write_scope": False, "read_deny": False},
    "seatbelt":      {"network": True, "egress_allowlist": False, "fs_write_scope": False, "read_deny": False},
    "none":          {"network": False, "egress_allowlist": False, "fs_write_scope": False, "read_deny": False},
}

# Secretless-by-default env policy (v3.5.2): when sandbox is enabled, commands run
# under a SCRUBBED environment (env -i) so a network-denied command still cannot read
# tokens/keys from the ambient env and write them into allowed repo files. mode:
#   allowlist → ONLY `allow` names survive (strictest, the default)
#   inherit   → pass the full env (no scrub) — opt-out for trusted local use
# deny_patterns drop any name matching even if allow-listed (belt-and-suspenders).
_DEFAULT_ENV = {
    "mode": "allowlist",
    "allow": ["PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE",
              "TERM", "USER", "LOGNAME", "SHELL", "TZ", "VIRTUAL_ENV"],
    "deny_patterns": ["*TOKEN*", "*SECRET*", "*KEY*", "*PASSWORD*", "*PASSWD*",
                      "AWS_*", "GITHUB_TOKEN", "GH_TOKEN", "*_API_*", "*CREDENTIAL*"],
}
# Where the vault (scripts/vault.py) keeps the values of shared keys. Always on
# the read-deny list, whatever the project's policy names.
VAULT_STORE = "~/.agent-substrate/vault"

_DEFAULTS = {
    "backend": "auto",
    "network": "deny",
    "allowed_domains": [],
    "write_scope": "repo",
    "deny_read": ["~/.ssh", "~/.aws", "~/.config/gh", ".env"],
    "env": _DEFAULT_ENV,
}


# --- the project's own dotenv files, named one by one ---
# The default list names `.env` at the project root and nothing else, so
# `.env.local` and `apps/web/.env` stayed readable with the sandbox on. A
# pattern is not used to close that: on Linux the sandbox turns a pattern into
# the files that exist when a command starts, and what a pattern means there is
# Claude Code's to define. A plain path is the form the default list already
# uses, so each secret dotenv file that exists is added by its path.
# A file created later is not on the list until the list is written again; the
# doctor says so when it finds one.
# The same five names the shell guard lets through (command_policy._SECRET_FILE).
ENV_EXAMPLE_NAMES = (".env.example", ".env.sample", ".env.template", ".env.dist",
                     ".env.defaults")
# Folders the search does not enter: no working file of the project lives in them.
_ENV_SKIP_DIRS = frozenset({
    ".git", "node_modules", "site-packages", "__pycache__", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
})
_ENV_MAX_DEPTH = 12           # folders below the project root
_ENV_MAX_ENTRIES = 50_000     # directory entries looked at
_ENV_MAX_FOUND = 200
# A path this tool writes into a settings file: plain parts only, so a folder
# named `~`, `*` or with a line break in it cannot turn into an entry that
# means another place.
_PLAIN_ENV_PATH = re.compile(
    r"(?:(?!\.{1,2}/)[A-Za-z0-9_.@+][A-Za-z0-9_.@+ -]{0,63}/){0,%d}\.env(?:\.[A-Za-z0-9_-]{1,32}){0,3}"
    % _ENV_MAX_DEPTH, re.A)
# A path this tool prints. Whoever wrote the repository chose the folder names,
# and an agent reads the doctor's output, so what is printed is narrower than
# what is written: no spaces, at most three folders, and at most four words
# of the repository's choosing in all (`apps/web`, `my-app`, `web_api_v2`).
# Four folders of three words each let a ten-word sentence through (a security
# read, 2026-12-12). Any other path is counted, not printed.
_PRINTABLE_ENV_PATH = re.compile(
    r"(?:\.?[A-Za-z0-9@+]{1,16}(?:[._-][A-Za-z0-9@+]{1,16}){0,3}/){0,3}"
    r"\.env(?:\.[A-Za-z0-9]{1,16}){0,2}", re.A)
_PRINTED_WORDS = 4


def printable_env_path(rel: str) -> bool:
    if not _PRINTABLE_ENV_PATH.fullmatch(rel):
        return False
    folders = rel.rsplit("/", 1)[0] if "/" in rel else ""
    return len(re.findall(r"[A-Za-z0-9@+]+", folders)) <= _PRINTED_WORDS


def is_secret_env_name(name: str) -> bool:
    """`.env` or `.env.<suffix>`, the three example names left out."""
    low = name.lower()
    return (low == ".env" or low.startswith(".env.")) and low not in ENV_EXAMPLE_NAMES


def secret_env_files(root: Path) -> dict:
    """The project's secret dotenv files, found by listing folders (no file is
    opened). Returns `{"paths": [...], "odd_paths": [...], "cut_short": bool}`:
    project-relative paths with plain parts, the paths that are not plain
    (found, compared with a list, and never written or printed), and whether a
    limit stopped the search before every folder was listed: 50,000 entries,
    200 files, or folders more than twelve levels down. A caller has to say so
    when it is set, because a file past the limit is on no list. Links to
    folders are not followed; a link named like a dotenv file counts as one."""
    root = Path(root)
    paths: list[str] = []
    odd_paths: list[str] = []
    seen = 0
    cut_short = False
    # Level by level, so the folders near the root are listed before a limit
    # can stop the search.
    level = [""]
    for depth in range(_ENV_MAX_DEPTH + 1):
        below: list[str] = []
        for rel in level:
            try:
                with os.scandir(root / rel if rel else root) as it:
                    # No more entries are read from one folder than the limit has left.
                    left = max(_ENV_MAX_ENTRIES - seen, 0) + 1
                    entries = sorted(itertools.islice(it, left), key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                seen += 1
                if seen > _ENV_MAX_ENTRIES or len(paths) + len(odd_paths) >= _ENV_MAX_FOUND:
                    cut_short = True
                    break
                here = f"{rel}/{e.name}" if rel else e.name
                try:
                    is_dir = e.is_dir(follow_symlinks=False)
                    leads_to_dir = is_dir or e.is_dir()
                except OSError:
                    continue
                # A folder of that name is a virtual environment, not a secret.
                if is_secret_env_name(e.name) and not leads_to_dir:
                    if _PLAIN_ENV_PATH.fullmatch(here):
                        paths.append(here)
                    else:
                        odd_paths.append(here)
                elif is_dir and e.name not in _ENV_SKIP_DIRS:
                    below.append(here)
            if cut_short:
                break
        if cut_short or not below:
            break
        if depth == _ENV_MAX_DEPTH:
            cut_short = True        # folders below the last level were not entered
        level = below
    return {"paths": sorted(paths), "odd_paths": sorted(odd_paths), "cut_short": cut_short}


def deny_read_for(root: Path, cfg: dict) -> list[str]:
    """The policy's `deny_read` list, the vault's shared store, then each
    secret dotenv file the project holds that the list does not already name."""
    out = list(cfg["deny_read"])
    if VAULT_STORE not in out:
        out.append(VAULT_STORE)
    for rel in secret_env_files(root)["paths"]:
        if rel not in out and "./" + rel not in out:
            out.append(rel)
    return out


def _root(argv: list[str]) -> Path:
    if "--root" in argv:
        return Path(argv[argv.index("--root") + 1]).resolve()
    return Path.cwd()


def _load_config(root: Path) -> dict:
    """Load + VALIDATE .substrate/sandbox.json. Fail-closed (raise) on anything
    that isn't a known key / valid enum — a malformed sandbox policy must not
    silently degrade to 'no containment'."""
    cfg = dict(_DEFAULTS)
    path = root / ".substrate" / "sandbox.json"
    if not path.exists():
        return cfg
    try:
        data = json.loads(_safe_read_text(path, root, max_bytes=8 << 20) or "null")
    except Exception as e:
        raise ValueError(f"sandbox.json is not valid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError("sandbox.json must be a JSON object")
    for k, v in data.items():
        if k not in _DEFAULTS:
            raise ValueError(f"sandbox.json: unknown key {k!r}")
        cfg[k] = v
    # A name is a string before it is looked up: a list or an object here is
    # unhashable, and the set test below would raise TypeError, which no caller
    # reads as an invalid policy.
    for key in ("backend", "network", "write_scope"):
        if not isinstance(cfg[key], str):
            raise ValueError(f"sandbox.json: {key} must be a string")
    if cfg["backend"] not in _BACKENDS:
        raise ValueError(f"sandbox.json: invalid backend {cfg['backend']!r} (allowed: {sorted(_BACKENDS)})")
    if cfg["network"] not in _NETWORK:
        raise ValueError(f"sandbox.json: invalid network {cfg['network']!r} (allowed: {sorted(_NETWORK)})")
    if cfg["write_scope"] not in _WRITE_SCOPE:
        raise ValueError(f"sandbox.json: invalid write_scope {cfg['write_scope']!r}")
    for key in ("allowed_domains", "deny_read"):
        if not isinstance(cfg[key], list) or not all(isinstance(x, str) for x in cfg[key]):
            raise ValueError(f"sandbox.json: {key} must be a list of strings")
    # env policy: merge a partial override onto the secretless defaults, then validate.
    env = cfg["env"] if isinstance(cfg["env"], dict) else None
    if cfg["env"] is not None and env is None:
        raise ValueError("sandbox.json: env must be an object")
    cfg["env"] = {**_DEFAULT_ENV, **(env or {})}
    if not isinstance(cfg["env"]["mode"], str) or cfg["env"]["mode"] not in {"allowlist", "inherit"}:
        raise ValueError("sandbox.json: env.mode must be 'allowlist' or 'inherit'")
    for k2 in ("allow", "deny_patterns"):
        if not isinstance(cfg["env"][k2], list) or not all(isinstance(x, str) for x in cfg["env"][k2]):
            raise ValueError(f"sandbox.json: env.{k2} must be a list of strings")
    return cfg


def _env_names(cfg: dict):
    """Names from the CURRENT environment that survive the env policy. Returns
    None when mode='inherit' (no scrub). Used to build an `env -i` allowlist so a
    sandboxed command runs SECRETLESS (can't read tokens/keys from the ambient env)."""
    env = cfg.get("env", _DEFAULT_ENV)
    if env.get("mode", "allowlist") == "inherit":
        return None
    allow = set(env.get("allow", _DEFAULT_ENV["allow"]))
    denies = env.get("deny_patterns", _DEFAULT_ENV["deny_patterns"])
    out = []
    for name in os.environ:
        if name not in allow:
            continue
        if any(fnmatch.fnmatch(name.upper(), pat.upper()) for pat in denies):
            continue
        out.append(name)
    return sorted(out)


def _available() -> dict:
    sysname = platform.system()
    return {
        "anthropic-srt": shutil.which("srt") is not None,
        "bubblewrap": sysname == "Linux" and shutil.which("bwrap") is not None,
        "seatbelt": sysname == "Darwin" and shutil.which("sandbox-exec") is not None,
        "none": True,
    }


def _resolve(cfg: dict, avail: dict) -> tuple[str, list[str]]:
    """Return (chosen_backend, warnings). Honors an explicit backend (fail-closed
    if unavailable); 'auto' prefers srt → OS-native → none."""
    warns: list[str] = []
    want = cfg["backend"]
    if want == "auto":
        for cand in ("anthropic-srt", "bubblewrap", "seatbelt"):
            if avail.get(cand):
                chosen = cand
                break
        else:
            chosen = "none"
            warns.append("no OS sandbox backend available (install @anthropic-ai/sandbox-runtime, or bubblewrap on Linux / sandbox-exec on macOS)")
    else:
        chosen = want
        if not avail.get(chosen):
            warns.append(f"requested backend {chosen!r} is not available on this host")
    # capability honesty: allowlist egress + fs write-scope only on srt
    if chosen in _CAPS and not _CAPS[chosen]["egress_allowlist"] and cfg["network"] == "allowlist":
        warns.append(f"network=allowlist requested but backend {chosen!r} can only deny-all egress (no per-domain allowlist) — use anthropic-srt for allowlisting")
    if chosen in _CAPS and not _CAPS[chosen]["fs_write_scope"] and cfg["write_scope"] != "none":
        warns.append(f"write_scope={cfg['write_scope']!r} requested but backend {chosen!r} cannot scope filesystem writes (network containment only)")
    return chosen, warns


def _resolution(root: Path) -> dict:
    cfg = _load_config(root)  # raises on invalid → caller turns into exit 2
    avail = _available()
    chosen, warns = _resolve(cfg, avail)
    return {
        "requested": cfg["backend"],
        "backend": chosen,
        "available": bool(avail.get(chosen)) and chosen != "none",
        "capabilities": _CAPS.get(chosen, _CAPS["none"]),
        "config": cfg,
        "availability": avail,
        "warnings": warns,
    }


def _emit_srt_settings(root: Path, out: Path) -> None:
    """Translate .substrate/sandbox.json → an srt-settings.json the `srt` CLI reads.
    srt: network deny-by-default + allowedDomains; filesystem write deny-by-default
    + allowWrite, read allow-by-default + denyRead."""
    cfg = _load_config(root)
    allow_write = [str(root)] if cfg["write_scope"] == "repo" else (["."] if cfg["write_scope"] == "cwd" else [])
    settings = {
        "network": {
            "allowedDomains": cfg["allowed_domains"] if cfg["network"] == "allowlist" else [],
            "deniedDomains": [],
        },
        "filesystem": {
            "allowWrite": allow_write,
            "denyWrite": [".env"],
            "denyRead": deny_read_for(root, cfg),
        },
    }
    out.write_text(json.dumps(settings, indent=2), encoding="utf-8")


def main(argv: list[str]) -> int:
    root = _root(argv)
    try:
        if "--emit-srt-settings" in argv:
            out = Path(argv[argv.index("--emit-srt-settings") + 1])
            _emit_srt_settings(root, out)
            return 0
        if "--emit-env-names" in argv:
            names = _env_names(_load_config(root))  # _load_config raises → exit 2 on invalid
            print("__INHERIT__" if names is None else " ".join(names))
            return 0
        res = _resolution(root)
    except ValueError as e:
        print(f"sandbox-detect: BLOCK — {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - a policy that cannot be read is a refusal, never a traceback
        print(f"sandbox-detect: BLOCK — the sandbox policy could not be read ({type(e).__name__}: {e})",
              file=sys.stderr)
        return 2
    if "--backend" in argv:
        print(res["backend"])
        return 0 if res["available"] else 3
    if "--json" in argv:
        print(json.dumps(res, indent=2))
        return 0 if res["available"] else 3
    # default: human summary
    cap = res["capabilities"]
    print(f"sandbox-detect: backend={res['backend']} available={res['available']} "
          f"(network={cap['network']} allowlist={cap['egress_allowlist']} fs_write_scope={cap['fs_write_scope']})")
    for w in res["warnings"]:
        print(f"  - warn: {w}")
    return 0 if res["available"] else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
