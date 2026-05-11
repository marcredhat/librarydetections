#!/usr/bin/env python3
"""
Run every Library-detection trigger script in this directory and print a summary.
"""
from __future__ import annotations
import importlib.util, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

SCRIPTS = [
    "trigger_windows_library.py",
    "trigger_fortinet_library.py",
    "trigger_darktrace_library.py",
    "trigger_entra_id_library.py",
]


def run_one(path: Path) -> int:
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(mod)
        from _common import run_library_trigger
        return run_library_trigger(
            title=getattr(mod, "TITLE", path.stem),
            session_prefix=path.stem.replace("trigger_", "").replace("_library", "lib"),
            server_host=mod.SERVER_HOST,
            events=mod.EVENTS,
            rules=mod.RULES,
        )
    finally:
        sys.path.pop(0)


def main() -> int:
    results: list[tuple[str, int]] = []
    for name in SCRIPTS:
        path = HERE / name
        if not path.exists():
            print(f"!! Missing: {name}")
            results.append((name, 1))
            continue
        print("\n" + "#" * 72)
        print(f"## {name}")
        print("#" * 72)
        rc = run_one(path)
        results.append((name, rc))

    print("\n" + "=" * 72)
    print("LIBRARY TRIGGERS — SUMMARY")
    print("=" * 72)
    for name, rc in results:
        flag = "OK " if rc == 0 else "PARTIAL/FAIL"
        print(f"  [{flag}]  {name}")
    return 0 if all(rc == 0 for _, rc in results) else 1


if __name__ == "__main__":
    sys.exit(main())
