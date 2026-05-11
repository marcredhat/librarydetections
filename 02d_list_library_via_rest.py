#!/usr/bin/env python3
"""
Enumerate Library detection rules via GET /web/api/v2.1/detection-library/rules.

The list endpoint returns metadata only (name, severity, mitre, attackSurfaces,
sources). Query bodies live on the per-rule detail endpoint:
    GET /web/api/v2.1/detection-library/rules/{id}

This script:
  1. Auto-discovers the site id from /web/api/v2.1/sites
  2. Pages all rules via the list endpoint
  3. Optionally fetches detail for the first N rules
  4. Saves library_rules.json + library_rules.md

Environment / config.json keys:
  S1_CONSOLE_URL        - e.g. https://usea1-yourorg.sentinelone.net
  S1_CONSOLE_API_TOKEN  - management-console API token (NOT an SDL key)
  S1_SITE_IDS           - optional, comma-separated site IDs to scope to.
                          If unset, the first site visible to the token is used.
  RULE_DETAIL_LIMIT     - how many rule details to fetch (default 30, set 0 to skip)
"""
from __future__ import annotations
import json, os, sys, time
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "vendor"))
import config_loader  # noqa: F401, E402  (side-effects: env vars)
config_loader.require("S1_CONSOLE_URL", "S1_CONSOLE_API_TOKEN")
from s1_client import S1Client  # noqa: E402

LIST_EP   = "/web/api/v2.1/detection-library/rules"
DETAIL_EP = "/web/api/v2.1/detection-library/rules/{id}"
PAGE_SIZE = 100
DETAIL_LIMIT = int(os.environ.get("RULE_DETAIL_LIMIT", "30"))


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
            "limit":     PAGE_SIZE,
            "skip":      skip,
            "siteIds":   site_id,
            "useLabels": "true",
        }
        try:
            r = c.get(LIST_EP, params=params)
        except Exception as e:
            print(f"  page skip={skip} ERR: {str(e)[:200]}")
            break
        rules = r.get("data") or []
        print(f"  page skip={skip}: got {len(rules)}")
        if not rules:
            break
        out.extend(rules)
        if len(rules) < PAGE_SIZE:
            break
        skip += PAGE_SIZE
        time.sleep(2.1)  # under 30 req/min
    return out


def fetch_detail(c: S1Client, rule_id: str, site_id: str) -> Optional[Dict[str, Any]]:
    try:
        r = c.get(DETAIL_EP.format(id=rule_id), params={"siteIds": site_id})
        return r.get("data") or r
    except Exception as e:
        return {"_error": str(e)[:200]}


def extract_query(detail: Dict[str, Any]) -> str:
    """Best-effort extraction of a rule's query body from the detail blob."""
    if not isinstance(detail, dict):
        return ""
    for k in ("queryLang", "query", "expression", "rule", "powerQuery", "ruleQuery"):
        v = detail.get(k)
        if isinstance(v, str) and v.strip():
            return v
        if isinstance(v, dict):
            for inner_k in ("expression", "text", "value", "query"):
                iv = v.get(inner_k)
                if isinstance(iv, str) and iv.strip():
                    return iv
    # Some APIs nest under "ruleQuery" / "queryDefinition"
    rq = detail.get("queryDefinition") or detail.get("ruleQuery")
    if isinstance(rq, dict):
        for inner_k in ("expression", "text", "value", "query"):
            iv = rq.get(inner_k)
            if isinstance(iv, str) and iv.strip():
                return iv
    return ""


def summarise(rules: List[Dict[str, Any]]) -> str:
    by_surface: Dict[str, List[Dict[str, Any]]] = {}
    for r in rules:
        surfaces = r.get("attackSurfaces") or ["Unknown"]
        for s in surfaces:
            by_surface.setdefault(str(s), []).append(r)

    lines: List[str] = ["# Library Detection Rules Inventory", ""]
    lines.append(f"Total rules: **{len(rules)}**")
    lines.append("")
    for s in sorted(by_surface):
        lines.append(f"- **{s}**: {len(by_surface[s])} rules")
    lines.append("")

    for surface in sorted(by_surface):
        lines.append(f"\n## attackSurface = {surface}\n")
        for r in by_surface[surface]:
            name = r.get("name", "?")
            rid  = r.get("id", "?")
            sev  = r.get("severity", "?")
            stat = r.get("status", "?")
            src  = ", ".join(r.get("sources") or [])
            cb   = r.get("createdBy", "?")
            q    = r.get("_query") or ""
            mitre = []
            for m in r.get("mitre") or []:
                tac = m.get("tactic", "?")
                tids = ",".join(t.get("id", "?") for t in (m.get("techniques") or []))
                mitre.append(f"{tac}({tids})")
            lines.append(f"### {name}")
            lines.append(f"- id: `{rid}`   severity: `{sev}`   status: `{stat}`")
            lines.append(f"- createdBy: `{cb}`   sources: `{src}`")
            if mitre:
                lines.append(f"- mitre: {', '.join(mitre)}")
            if q:
                lines.append("\n```")
                lines.append(q[:1500])
                lines.append("```")
            lines.append("")
    return "\n".join(lines)


def main() -> int:
    c = S1Client()
    print(f"Tenant: {c.base_url}\n")
    site_id = discover_site_id(c)

    print("\n--- fetching rule list ---")
    rules = fetch_all_rules(c, site_id)
    print(f"\nTotal Library rules: {len(rules)}")

    if DETAIL_LIMIT > 0 and rules:
        n = min(DETAIL_LIMIT, len(rules))
        print(f"\n--- fetching details for first {n} rules ---")
        for i, r in enumerate(rules[:n]):
            rid = r.get("id")
            if not rid:
                continue
            d = fetch_detail(c, str(rid), site_id)
            if d and not d.get("_error"):
                r["_detail"] = d
                r["_query"] = extract_query(d)
            else:
                r["_detail_error"] = (d or {}).get("_error", "no data")
            print(f"  [{i+1}/{n}] {r.get('name','?')[:60]:60s} "
                  f"query_len={len(r.get('_query','') or '')}")
            time.sleep(2.1)

    (HERE / "library_rules.json").write_text(json.dumps(rules, indent=2, default=str))
    (HERE / "library_rules.md").write_text(summarise(rules))
    print(f"\nSaved -> {HERE/'library_rules.json'}")
    print(f"Saved -> {HERE/'library_rules.md'}")

    # Top-level keys discovered
    if rules:
        keys = sorted({k for r in rules for k in r.keys() if isinstance(r, dict)})
        print("\nList-endpoint fields seen:", ", ".join(keys))
    return 0


if __name__ == "__main__":
    sys.exit(main())
