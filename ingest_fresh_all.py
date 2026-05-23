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
import os
import sys
from pathlib import Path
from typing import List, Tuple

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

    # IMPORTANT: must set LIBRARY_TRIGGERS_CONFIG **before** any module
    # that imports config_loader (which auto-loads at import time).
    cfg = _resolve_config(args.config)
    if cfg is not None:
        if not cfg.is_file():
            print(f"ERROR: config file not found: {cfg}", file=sys.stderr)
            return 2
        os.environ["LIBRARY_TRIGGERS_CONFIG"] = str(cfg)
        print(f"Config:       {cfg}")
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
