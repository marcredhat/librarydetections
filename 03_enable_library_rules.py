#!/usr/bin/env python3
"""
Audit Library detection rule ("Platform Rule") coverage and bulk-enable.

Workflow:
  1. Page through GET /web/api/v2.1/detection-library/rules
  2. Print counts:  total, enabled (Active), disabled, by severity
  3. Ask whether to enable every currently-disabled rule whose severity
     is in {Medium, High, Critical}.
  4. If confirmed, PUT /web/api/v2.1/detection-library/platform-rules/enable
     with {"platformRuleIds": [...], "scopeId": <site>, "scopeLevel": "site"}.

Auth / config:
  S1_CONSOLE_URL, S1_CONSOLE_API_TOKEN, S1_SITE_IDS (optional)
  Loaded from config.json by config_loader.

Usage:
  python3 03_enable_library_rules.py            # interactive prompt
  python3 03_enable_library_rules.py --apply    # skip prompt, apply
  python3 03_enable_library_rules.py --yes      # auto-confirm
  python3 03_enable_library_rules.py --severities High Critical
  python3 03_enable_library_rules.py --scope-level account --scope-id 123

Inheritance caveat (from S1 docs): if a rule is inherited from a higher
scope, you may need to perform the enable at that higher scope (e.g.
ACCOUNT or TENANT) instead of SITE. Pass --scope-level account/tenant in
that case.
"""
from __future__ import annotations
import argparse, os, sys, time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "vendor"))
import config_loader  # noqa: F401, E402
config_loader.require("S1_CONSOLE_URL", "S1_CONSOLE_API_TOKEN")
from s1_client import S1Client  # noqa: E402

LIST_EP    = "/web/api/v2.1/detection-library/rules"
ENABLE_EP  = "/web/api/v2.1/detection-library/platform-rules/enable"
DISABLE_EP = "/web/api/v2.1/detection-library/platform-rules/disable"
PAGE_SIZE  = 100

DEFAULT_SEVERITIES = ("Medium", "High", "Critical")


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------

def discover_site_id(c: S1Client) -> str:
    override = os.environ.get("S1_SITE_IDS", "").strip()
    if override:
        sid = override.split(",")[0].strip()
        print(f"Site: (from S1_SITE_IDS) {sid}")
        return sid
    r = c.get("/web/api/v2.1/sites", params={"limit": 5})
    sites = (r.get("data") or {}).get("sites") or []
    if not sites:
        raise RuntimeError("No sites visible to this token")
    sid = sites[0]["id"]
    print(f"Site: {sites[0]['name']} ({sid})")
    return sid


def fetch_all_rules(c: S1Client, site_id: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    skip = 0
    while True:
        params = {
            "limit":   PAGE_SIZE,
            "skip":    skip,
            "siteIds": site_id,
        }
        try:
            r = c.get(LIST_EP, params=params)
        except Exception as e:
            print(f"  page skip={skip} ERR: {str(e)[:200]}")
            break
        rules = r.get("data") or []
        if not rules:
            break
        out.extend(rules)
        print(f"  page skip={skip:5d}: +{len(rules)}  (total {len(out)})")
        if len(rules) < PAGE_SIZE:
            break
        skip += PAGE_SIZE
        time.sleep(2.1)  # under 30 req/min
    return out


def print_summary(rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    total       = len(rules)
    by_status   = Counter(r.get("status") or "Unknown" for r in rules)
    by_severity = Counter(r.get("severity") or "Unknown" for r in rules)
    enabled     = by_status.get("Active", 0)
    disabled    = by_status.get("Disabled", 0)

    print()
    print("=" * 70)
    print("LIBRARY DETECTION RULE COVERAGE")
    print("=" * 70)
    print(f"Total rules        : {total}")
    print(f"Enabled (Active)   : {enabled}    ({enabled*100//max(total,1)}%)")
    print(f"Disabled           : {disabled}    ({disabled*100//max(total,1)}%)")
    for s, n in by_status.most_common():
        if s not in ("Active", "Disabled"):
            print(f"Other ({s}): {n}")

    print("\nBy severity:")
    for sev in ("Critical", "High", "Medium", "Low", "Info", "Unknown"):
        if sev in by_severity:
            n = by_severity[sev]
            disabled_n = sum(1 for r in rules
                             if r.get("severity") == sev and r.get("status") == "Disabled")
            enabled_n  = n - disabled_n
            print(f"  {sev:9s}: {n:5d}   "
                  f"(enabled {enabled_n:4d}, disabled {disabled_n:4d})")
    print("=" * 70)

    return {"total": total, "enabled": enabled, "disabled": disabled,
            "by_status": dict(by_status), "by_severity": dict(by_severity)}


def select_to_enable(rules: List[Dict[str, Any]],
                     severities: List[str]) -> List[Dict[str, Any]]:
    sev_set = {s.lower() for s in severities}
    return [r for r in rules
            if r.get("status") == "Disabled"
            and (r.get("severity") or "").lower() in sev_set]


def confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def enable_rules(c: S1Client, ids: List[str], scope_id: str,
                 scope_level: str, batch_size: int = 100) -> Dict[str, int]:
    """Bulk-enable Library / Platform rules.

    Endpoint:
        PUT /web/api/v2.1/detection-library/platform-rules/enable
    Body:
        {"platformRuleIds": [...], "scopeId": "...", "scopeLevel": "site"|"account"|"tenant"}
    """
    ok = err = 0
    last_err = ""
    print(f"\nPUT {ENABLE_EP}")
    print(f"  scope: {scope_level}={scope_id}   batches of {batch_size}")
    for i in range(0, len(ids), batch_size):
        batch = ids[i:i + batch_size]
        body = {
            "platformRuleIds": batch,
            "scopeId":         scope_id,
            "scopeLevel":      scope_level,
        }
        try:
            r = c.put(ENABLE_EP, json_body=body)
            affected = (r.get("data") or {}).get("affected", len(batch))
            ok += affected
            print(f"  batch {i//batch_size + 1}: affected={affected}")
        except Exception as e:
            last_err = str(e).splitlines()[0][:300]
            err += len(batch)
            print(f"  batch {i//batch_size + 1}: FAILED -> {last_err}")
        time.sleep(2.1)  # under 30 req/min

    print(f"\nResult: enabled={ok}  failed={err}")
    if err and last_err:
        print("Last error:", last_err)
        print("\nIf the rule inherits from a higher scope, retry with"
              " --scope-level account or tenant and the matching --scope-id.")
    return {"ok": ok, "err": err}


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true",
                    help="Skip the prompt and enable matching rules")
    ap.add_argument("--yes", action="store_true",
                    help="Auto-confirm the interactive prompt")
    ap.add_argument("--severities", nargs="+", default=list(DEFAULT_SEVERITIES),
                    help=f"Severities to enable (default: {' '.join(DEFAULT_SEVERITIES)})")
    ap.add_argument("--scope-level", default="site",
                    choices=("site", "account", "tenant"),
                    help="Scope at which to enable (default: site)")
    ap.add_argument("--scope-id", default="",
                    help="Explicit scopeId. If empty, the first visible site is used (only valid with --scope-level site).")
    args = ap.parse_args()

    c = S1Client()
    print(f"Tenant: {c.base_url}")

    site = discover_site_id(c)
    scope_id = args.scope_id or (site if args.scope_level == "site"
                                 else (_ for _ in ()).throw(SystemExit(
                                     "--scope-id is required when --scope-level is account/tenant")))

    print("\nFetching Library detection rules...")
    rules = fetch_all_rules(c, site)
    if not rules:
        print("No rules returned.")
        return 1

    print_summary(rules)

    candidates = select_to_enable(rules, args.severities)
    print(f"\nDisabled rules with severity in "
          f"{{{', '.join(args.severities)}}}: {len(candidates)}")
    if not candidates:
        print("Nothing to enable — done.")
        return 0

    # Preview
    print("Examples:")
    for r in candidates[:10]:
        print(f"  - [{r.get('severity','?'):8s}] {r.get('name','?')}")
    if len(candidates) > 10:
        print(f"  ... and {len(candidates) - 10} more")

    if not args.apply:
        prompt = (f"\nEnable all {len(candidates)} disabled Library rules of "
                  f"severity {', '.join(args.severities)}? [y/N] ")
        if not (args.yes or confirm(prompt)):
            print("Aborted. No changes made.")
            return 0

    ids = [str(r["id"]) for r in candidates if r.get("id")]
    res = enable_rules(c, ids, scope_id, args.scope_level)
    return 0 if res["err"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
