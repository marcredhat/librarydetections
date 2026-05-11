"""Shared helpers for library-trigger scripts.

We ingest **structured events** with pre-mapped OCSF attributes via
`addEvents`, which is the proven pattern from
`shared/sentinelone-sdl-api/trigger_crypto_library.py` (the working
Darktrace Library detection trigger).

Each event in `events` should be a dict like:
    {"ts": <ns_int_or_str>, "attrs": {<ocsf fields>}}

Setting attrs directly bypasses parser dependencies — the SDL stores the
fields as-is so Library detection rules that filter on
`dataSource.name`, `event.type`, `winEventLog.id`, etc. will match.
"""
from __future__ import annotations
import sys, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Load config.json (if present) into the env, then import the bundled
# SDL client. Both lines must come before any SDLClient instantiation.
_THIS = Path(__file__).resolve()
sys.path.insert(0, str(_THIS.parent))
sys.path.insert(0, str(_THIS.parent / "vendor"))
import config_loader  # noqa: F401, E402  (side-effects: env vars)
from sdl_client import SDLClient  # noqa: E402

# sdl_client uses CONFIG_PATH = scripts/../config.json relative to itself.
# The bundled copy lives in vendor/, so its default path resolves to
# library-triggers/config.json — which matches what config_loader uses.


def now_ns() -> int:
    """Current UTC time in nanoseconds since epoch."""
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000_000)


def ts_offset_ns(offset_seconds: float = 0.0) -> int:
    return now_ns() + int(offset_seconds * 1_000_000_000)


def run_library_trigger(
    *,
    title: str,
    session_prefix: str,
    server_host: str,
    events: List[Dict[str, Any]],
    rules: List[Tuple[str, str]],
    wait_seconds: int = 25,
) -> int:
    """
    1) addEvents — ingest the pre-mapped OCSF events
    2) wait for indexing
    3) run each Library rule's PowerQuery and report row counts

    Returns 0 if every verification query returned >=1 rows.
    """
    c = SDLClient()
    session = f"{session_prefix}-{uuid.uuid4().hex[:8]}"
    print(f"Tenant  : {c.base_url}")
    print(f"Title   : {title}")
    print(f"Session : {session}")
    print(f"Host    : {server_host}\n")

    # Ensure every event has a serverHost so we can scope verification queries
    for e in events:
        attrs = e.setdefault("attrs", {})
        attrs.setdefault("serverHost", server_host)

    print("=" * 70)
    print(f"STEP 1 — addEvents: {len(events)} pre-mapped OCSF events")
    print("=" * 70)
    r = c.add_events(session=session, events=events)
    print(f"  OK  result={r}")

    print(f"\nWaiting {wait_seconds}s for SDL indexing...")
    time.sleep(wait_seconds)

    print("\n" + "=" * 70)
    print("STEP 2 — Verify Library-detection trigger queries return rows")
    print("=" * 70)
    fired = 0
    for label, query in rules:
        try:
            r = c.power_query(query=query, start_time="15m")
            rows = r.get("values") or []
            if rows:
                print(f"  FIRE  {label}  ({len(rows)} row(s))")
                for row in rows[:3]:
                    print(f"        {row}")
                fired += 1
            else:
                print(f"  miss  {label}  (0 rows)")
        except Exception as e:
            print(f"  ERR   {label}  -> {str(e)[:160]}")

    print("\n" + "=" * 70)
    print(f"RESULT — {fired}/{len(rules)} Library rules satisfied by ingested data")
    print("=" * 70)
    print("Library detections evaluate every 5–15 min.")
    print("Check: Singularity Console → Detect → Findings (Detection engine = Library)")
    return 0 if fired == len(rules) else 1
