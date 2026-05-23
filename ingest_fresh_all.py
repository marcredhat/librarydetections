#!/usr/bin/env python3
"""
One-shot fresh-data ingest for the Library-detection trigger pack.

Calls the bundled per-source trigger scripts in this directory
(Windows / FortiGate / Darktrace / Entra ID) so that every targeted
out-of-the-box Library detection rule fires and every dashboard panel
populates when refreshed with the **Last 1 hour** time picker.

This script does **NOT** touch rules, dashboards, parsers or any other
tenant config. It only ingests fresh OCSF events via the SDL
``addEvents`` API.

Usage
-----
    # Recommended: explicit config file
    python3 ingest_fresh_all.py --config /path/to/config.json

    # Or, rely on the bundled config.json next to the script:
    python3 ingest_fresh_all.py

    # Or, point at it via env var:
    LIBRARY_TRIGGERS_CONFIG=/path/to/config.json python3 ingest_fresh_all.py

    # Only one source:
    python3 ingest_fresh_all.py --only windows
    python3 ingest_fresh_all.py --only fortinet --only darktrace

    # Skip the verification PowerQuery step (faster):
    python3 ingest_fresh_all.py --no-verify

The ``config.json`` schema is identical to ``config.example.json`` in
this directory (see also the repo README). Only the SDL log keys are
needed for ingestion; the console token is optional and used only for
rule enumeration.

Sanitization notes
------------------
- No tenant hostnames, account IDs, site IDs or tokens are hardcoded.
- Console / XDR URLs printed by this script use the
  ``<your-...>`` placeholders.
- ``config.json`` is gitignored at the repo root.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Tuple

HERE = Path(__file__).resolve().parent

# All bundled per-source trigger scripts. Each exposes module-level
# ``EVENTS``, ``RULES``, ``SERVER_HOST`` and (usually) ``TITLE``.
SOURCES = [
    # key,       filename
    ("windows",  "trigger_windows_library.py"),
    ("fortinet", "trigger_fortinet_library.py"),
    ("darktrace", "trigger_darktrace_library.py"),
    ("entra_id", "trigger_entra_id_library.py"),
]


def _resolve_config(arg: Path | None) -> Path | None:
    """--config wins, else $LIBRARY_TRIGGERS_CONFIG, else None (defaults
    to the bundled ``config.json`` handled by ``config_loader.py``)."""
    if arg is not None:
        return arg.expanduser().resolve()
    env = os.environ.get("LIBRARY_TRIGGERS_CONFIG")
    return Path(env).expanduser().resolve() if env else None


# Both schemas we accept in the --config file:
#
#  (A) librarydetections schema (used by config.example.json in this repo)
#         SDL_XDR_URL, SDL_LOG_WRITE_KEY, SDL_LOG_READ_KEY,
#         SDL_CONFIG_WRITE_KEY, SDL_CONFIG_READ_KEY, S1_CONSOLE_URL,
#         S1_CONSOLE_API_TOKEN, S1_HEC_INGEST_URL, S1_SITE_IDS
#
#  (B) sdl-skill schema (used by ~/windsurf/shared/sentinelone-sdl-api/config.json)
#         base_url, log_write_key, log_read_key, config_write_key,
#         config_read_key, console_api_token, s1_scope, verify_tls,
#         timeout_seconds
#
# Both end up mapped to the env vars that ``vendor/sdl_client.py`` reads.
_LIBDET_TO_ENV = {
    "SDL_XDR_URL":          "SDL_BASE_URL",
    "SDL_LOG_WRITE_KEY":    "SDL_LOG_WRITE_KEY",
    "SDL_LOG_READ_KEY":     "SDL_LOG_READ_KEY",
    "SDL_CONFIG_WRITE_KEY": "SDL_CONFIG_WRITE_KEY",
    "SDL_CONFIG_READ_KEY":  "SDL_CONFIG_READ_KEY",
    "S1_CONSOLE_URL":       "S1_CONSOLE_URL",
    "S1_CONSOLE_API_TOKEN": "S1_CONSOLE_API_TOKEN",
    "S1_HEC_INGEST_URL":    "S1_HEC_INGEST_URL",
    "S1_SITE_IDS":          "S1_SITE_IDS",
}
_SDL_SKILL_TO_ENV = {
    "base_url":          "SDL_BASE_URL",
    "log_write_key":     "SDL_LOG_WRITE_KEY",
    "log_read_key":      "SDL_LOG_READ_KEY",
    "config_write_key":  "SDL_CONFIG_WRITE_KEY",
    "config_read_key":   "SDL_CONFIG_READ_KEY",
    "console_api_token": "S1_CONSOLE_API_TOKEN",
}


def _is_placeholder(v) -> bool:
    if not isinstance(v, str) or not v.strip():
        return True
    return any(bad in v for bad in ("...", "your-", "REPLACE", "<your"))


def _load_and_export_env(cfg_path: Path) -> Dict[str, str]:
    """Read the JSON config and export every recognised key as the right
    env var. Returns the set of (env_key -> source_key) we exported."""
    try:
        cfg = json.loads(cfg_path.read_text())
    except Exception as e:
        raise SystemExit(f"ERROR: cannot parse {cfg_path}: {e}")
    if not isinstance(cfg, dict):
        raise SystemExit(f"ERROR: {cfg_path} must contain a JSON object")

    detected = "unknown"
    has_libdet = any(k in cfg for k in _LIBDET_TO_ENV)
    has_sdl    = any(k in cfg for k in _SDL_SKILL_TO_ENV)
    if has_libdet and has_sdl:
        detected = "mixed (librarydetections + sdl-skill)"
    elif has_libdet:
        detected = "librarydetections"
    elif has_sdl:
        detected = "sdl-skill"

    exported: Dict[str, str] = {}
    # Apply librarydetections schema first (preferred)…
    for k, env_k in _LIBDET_TO_ENV.items():
        v = cfg.get(k)
        if v and not _is_placeholder(v):
            os.environ[env_k] = str(v)
            exported[env_k] = k
    # …then the sdl-skill schema, only filling in env vars not already set.
    for k, env_k in _SDL_SKILL_TO_ENV.items():
        v = cfg.get(k)
        if v and not _is_placeholder(v) and env_k not in exported:
            os.environ[env_k] = str(v)
            exported[env_k] = k

    print(f"Schema:       {detected}")
    if exported:
        print(f"Exported env vars from config:")
        for env_k, src_k in exported.items():
            print(f"  {env_k:<22s}  <-  {src_k}")
    else:
        print("WARNING: no recognised keys in the config file.",
              file=sys.stderr)
    return exported


def _load_module(path: Path):
    """Import a sibling trigger_*.py module by file path."""
    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    # The trigger_*.py scripts do `from _common import ...` so they need
    # this directory on sys.path.
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--config", type=Path, default=None,
        help="Path to config.json (overrides LIBRARY_TRIGGERS_CONFIG env "
             "and the bundled default).")
    ap.add_argument(
        "--only", action="append", choices=[k for k, _ in SOURCES],
        help="Ingest only the named source(s). Repeat to allow multiple.")
    ap.add_argument(
        "--no-verify", action="store_true",
        help="Skip the post-ingest PowerQuery verification step.")
    args = ap.parse_args()

    # IMPORTANT: env vars must be exported **before** any module imports
    # config_loader / sdl_client (which read them at import time).
    cfg = _resolve_config(args.config)
    if cfg is not None:
        if not cfg.is_file():
            print(f"ERROR: config file not found: {cfg}", file=sys.stderr)
            return 2
        print(f"Config:       {cfg}")
        # Point config_loader at the same file (harmless if it uses the
        # librarydetections schema; ignored otherwise).
        os.environ["LIBRARY_TRIGGERS_CONFIG"] = str(cfg)
        # Translate either schema (libdet or sdl-skill) directly to env
        # vars that vendor/sdl_client.py consumes — this is what makes
        # the SDL skill's own config.json work here too.
        exported = _load_and_export_env(cfg)
        # Hard-require the bare minimum for ingestion:
        missing = [k for k in ("SDL_BASE_URL", "SDL_LOG_WRITE_KEY")
                   if k not in exported and not os.environ.get(k)]
        if missing:
            print(f"\nERROR: required value(s) missing from {cfg}: {missing}\n"
                  f"  For librarydetections schema set: SDL_XDR_URL, "
                  f"SDL_LOG_WRITE_KEY\n"
                  f"  For sdl-skill schema set:        base_url, "
                  f"log_write_key", file=sys.stderr)
            return 2
    else:
        default = HERE / "config.json"
        print(f"Config:       {default} (bundled default; not overridden)")
        if not default.is_file():
            print(f"WARNING: {default} does not exist. If your SDL/S1 env "
                  f"vars are exported in the shell that is fine, otherwise "
                  f"create the file or pass --config.", file=sys.stderr)

    # Pull in the shared helpers. Importing _common triggers config_loader,
    # which is now correctly pointed at our --config path.
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    from _common import run_library_trigger  # noqa: E402

    wanted = set(args.only) if args.only else {k for k, _ in SOURCES}
    selected = [(k, n) for k, n in SOURCES if k in wanted]
    if not selected:
        print("ERROR: --only filter matched no sources.", file=sys.stderr)
        return 2

    results: List[Tuple[str, int]] = []
    for key, name in selected:
        path = HERE / name
        if not path.exists():
            print(f"!! Missing: {name}")
            results.append((name, 1))
            continue
        print("\n" + "#" * 72)
        print(f"## {name}")
        print("#" * 72)
        try:
            mod = _load_module(path)
            rc = run_library_trigger(
                title=getattr(mod, "TITLE", path.stem),
                session_prefix=path.stem
                    .replace("trigger_", "")
                    .replace("_library", "lib"),
                server_host=mod.SERVER_HOST,
                events=mod.EVENTS,
                # Pass an empty rules list when verification is suppressed,
                # so the helper still does the ingest but skips queries.
                rules=([] if args.no_verify else mod.RULES),
            )
            results.append((name, rc))
        except Exception as e:
            print(f"!! {name} failed: {e}")
            results.append((name, 1))

    print("\n" + "=" * 72)
    print("LIBRARY TRIGGERS — SUMMARY")
    print("=" * 72)
    for name, rc in results:
        flag = "OK " if rc == 0 else "PARTIAL/FAIL"
        print(f"  [{flag}]  {name}")

    print("\nRefresh the dashboards using the 'Last 1 hour' time picker:")
    print("  https://<your-xdr-host>/#/dashboards")
    print("Check alerts:")
    print("  https://<your-mgmt-console>/incidents/unified-alerts")

    return 0 if all(rc == 0 for _, rc in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
