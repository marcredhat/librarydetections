#!/usr/bin/env python3
"""
Re-process library_rules.json:
  - Use the s1ql field (now we know that's where the query lives).
  - Filter to the data sources we care about for library-triggers.
  - Emit two artefacts:
      library_rules_all.md         - full inventory grouped by source
      library_rules_relevant.md    - only the 7 sources targeted by our triggers
"""
from __future__ import annotations
import json, sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
SRC = HERE / "library_rules.json"

# Map our trigger-script data sources to the "sources" labels used by the API.
# A value of None means we don't expect Library coverage for that source.
RELEVANT_SOURCES = {
    "Windows Security":   ["Windows Event Logs"],
    "Microsoft Entra ID": ["Microsoft O365", "Azure Platform"],
    "Fortinet FortiGate": ["FortiGate"],
    "Darktrace":          ["Darktrace"],
    "Palo Alto PAN-OS":   ["Palo Alto Networks", "PAN-OS"],
    "Check Point":        ["Check Point"],
    "ISC BIND":           ["BIND", "ISC BIND"],
    "Linux OS":           ["Linux", "Linux OS"],
}


def md_for_rule(r: Dict[str, Any]) -> List[str]:
    name  = r.get("name", "?")
    rid   = r.get("id", "?")
    sev   = r.get("severity", "?")
    stat  = r.get("status", "?")
    src   = ", ".join(r.get("sources") or [])
    surf  = ", ".join(r.get("attackSurfaces") or [])
    qt    = r.get("queryType", "?")
    q     = r.get("s1ql") or ""
    mitre = []
    for m in r.get("mitre") or []:
        tac = m.get("tactic", "?")
        tids = ",".join(t.get("id", "?") for t in (m.get("techniques") or []))
        mitre.append(f"{tac}({tids})")
    lines = [f"### {name}"]
    lines.append(f"- id: `{rid}`   severity: `{sev}`   status: `{stat}`   queryType: `{qt}`")
    lines.append(f"- sources: `{src}`   surfaces: `{surf}`")
    if mitre:
        lines.append(f"- mitre: {', '.join(mitre)}")
    if q:
        lines.append("```")
        lines.append(q[:2000])
        lines.append("```")
    else:
        lines.append("_(no s1ql in list response — likely correlation rule or disabled)_")
    lines.append("")
    return lines


def main() -> int:
    if not SRC.exists():
        print("Run 02d_list_library_via_rest.py first.")
        return 1
    rules = json.loads(SRC.read_text())
    print(f"Loaded {len(rules)} rules from {SRC.name}")

    # ---- 1. Full inventory grouped by source ----
    by_source: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rules:
        src = (r.get("sources") or ["Unknown"])[0]
        by_source[str(src)].append(r)

    lines: List[str] = ["# Library Detection Rules — Full Inventory", ""]
    lines.append(f"Total: **{len(rules)}** rules across **{len(by_source)}** sources\n")
    for s in sorted(by_source):
        lines.append(f"- **{s}**: {len(by_source[s])}")
    lines.append("")
    for s in sorted(by_source):
        lines.append(f"\n## {s}  ({len(by_source[s])} rules)\n")
        for r in by_source[s]:
            lines.extend(md_for_rule(r))
    out_all = HERE / "library_rules_all.md"
    out_all.write_text("\n".join(lines))
    print(f"Saved -> {out_all}  ({out_all.stat().st_size} bytes)")

    # ---- 2. Relevant subset for our 7 trigger sources ----
    rlines: List[str] = ["# Library Rules Relevant to library-triggers Scripts", ""]
    for our_label, api_sources in RELEVANT_SOURCES.items():
        matched: List[Dict[str, Any]] = []
        for api_src in api_sources:
            matched.extend(by_source.get(api_src, []))
        rlines.append(f"\n## {our_label}  →  API sources {api_sources}")
        rlines.append(f"Library rules found: **{len(matched)}**\n")
        if not matched:
            rlines.append("_(no Library detection rules exist on this tenant for this source)_\n")
            continue
        # Show only the ones with an s1ql query (the actionable ones)
        with_q = [r for r in matched if r.get("s1ql")]
        rlines.append(f"With s1ql query body: **{len(with_q)}** / {len(matched)}\n")
        for r in with_q:
            rlines.extend(md_for_rule(r))
    out_rel = HERE / "library_rules_relevant.md"
    out_rel.write_text("\n".join(rlines))
    print(f"Saved -> {out_rel}  ({out_rel.stat().st_size} bytes)")

    # Print the per-source counts to the console
    print("\nRelevant-source coverage:")
    for our_label, api_sources in RELEVANT_SOURCES.items():
        n_total = sum(len(by_source.get(s, [])) for s in api_sources)
        n_query = sum(1 for s in api_sources for r in by_source.get(s, []) if r.get("s1ql"))
        print(f"  {our_label:25s} -> {n_total:4d} rules ({n_query} actionable)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
