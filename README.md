# SentinelOne AI SIEM — Library Detection Triggers

Sample data + scripts that trigger **out-of-the-box Library detections** by
ingesting **pre-mapped OCSF events** through the SDL `addEvents` API.

Verified: **16/16 targeted Library rules fire** across Windows Event Logs,
FortiGate, Darktrace, and Azure / Entra ID.

---

## How it works

Library detection rules query specific OCSF / unmapped field names
(`dataSource.name`, `event.type`, `winEventLog.id`, `unmapped.model.then.name`,
etc.). Rather than ingest raw text and rely on a parser to populate those
fields, each script calls `addEvents` with **the fields already set as
event attributes**. This bypasses parser dependencies and guarantees the
data matches the rule's exact `s1ql` filter.

---

## Quick start (new account/site)

### 1. Unzip and install

```bash
unzip library-triggers.zip
cd library-triggers
pip install -r requirements.txt
```

### 2. Configure

Copy `config.example.json` to `config.json` and fill in your tenant's values:

```bash
cp config.example.json config.json
$EDITOR config.json
```

`config.json` schema (all keys optional, used only by the scripts that need them):

```json
{
  "S1_CONSOLE_URL":       "https://usea1-yourorg.sentinelone.net",
  "S1_CONSOLE_API_TOKEN": "eyJ...your-management-console-api-token...",

  "S1_HEC_INGEST_URL":    "https://ingest.us1.sentinelone.net",

  "SDL_XDR_URL":          "https://xdr.us1.sentinelone.net",
  "SDL_LOG_WRITE_KEY":    "0Z1Fy0...",
  "SDL_LOG_READ_KEY":     "0tzj...",
  "SDL_CONFIG_WRITE_KEY": "0mXas6...",
  "SDL_CONFIG_READ_KEY":  "0MQTx...",

  "S1_SITE_IDS":          ""
}
```

What each key is used for:

| Key | Used by | Purpose |
|---|---|---|
| `SDL_XDR_URL` | every `trigger_*.py` | base URL for `addEvents` and `powerQuery` |
| `SDL_LOG_WRITE_KEY` | every `trigger_*.py` | required for `addEvents` ingestion |
| `SDL_LOG_READ_KEY` | every `trigger_*.py` | required for verification PowerQueries |
| `S1_CONSOLE_URL` | `02d_list_library_via_rest.py` | host of the Management Console API |
| `S1_CONSOLE_API_TOKEN` | `02d_list_library_via_rest.py` | enumerates the Library rule catalogue |
| `S1_SITE_IDS` | `02d_list_library_via_rest.py` | optional — if blank, auto-uses first visible site |
| `SDL_CONFIG_*_KEY`, `S1_HEC_INGEST_URL` | reserved for future scripts | not required by current trigger scripts |

> The config loader treats any value containing `...`, `your-`, `<your`, or `REPLACE` as a placeholder and ignores it, so leftover example strings will never be sent to the API.

> Already have these in your shell? Set `LIBRARY_TRIGGERS_CONFIG=/path/to/config.json` or just `export` them — environment variables you set yourself always win.

### 3. Run

```bash
# trigger one source
python3 trigger_windows_library.py

# trigger all four sources
python3 trigger_all_library.py
```

Each script:
1. Calls `addEvents` with pre-mapped OCSF events.
2. Waits 25 s for SDL indexing.
3. Runs one verification PowerQuery per Library rule and prints `FIRE` / `miss`.

Library detections evaluate every **5–15 min**. Once the verification step shows `FIRE`, open
**Detect → Findings** in the Singularity Console and filter `Detection engine = Library`.

### 4. (Optional) Enumerate Library rules on your tenant

```bash
python3 02d_list_library_via_rest.py   # produces library_rules.json
python3 02e_extract_relevant_rules.py  # produces library_rules_all.md + library_rules_relevant.md
```

This requires `S1_CONSOLE_URL` + `S1_CONSOLE_API_TOKEN`. Use the resulting
`library_rules_relevant.md` to pick more rules to target.

### 5. (Optional) Audit + bulk-enable Library rules

```bash
python3 03_enable_library_rules.py            # audit, then prompt
python3 03_enable_library_rules.py --yes      # audit, auto-confirm enable
python3 03_enable_library_rules.py --severities High Critical
python3 03_enable_library_rules.py --scope-level account --scope-id 123
```

The script:
- Pages through all Library / Platform rules (~2k on a typical tenant)
- Reports counts (total, enabled, disabled, by severity)
- Offers to bulk-enable disabled rules of severity Medium/High/Critical
- Uses `PUT /web/api/v2.1/detection-library/platform-rules/enable` with
  `{"platformRuleIds":[...], "scopeId":<id>, "scopeLevel":"site"}`

**Inheritance caveat:** if a rule is inherited from a higher scope, the
API will refuse the enable at site level. Re-run with `--scope-level
account` (or `tenant`) and pass `--scope-id` for that scope.

---

## What's bundled

```
library-triggers/
├── README.md                           - this file
├── requirements.txt
├── config.example.json                 - copy to config.json and fill in
├── config_loader.py                    - reads config.json, exports env vars
├── _common.py                          - run_library_trigger() helper
├── trigger_windows_library.py          - 4 Windows Event Logs rules
├── trigger_fortinet_library.py        - 4 FortiGate rules
├── trigger_darktrace_library.py        - 4 Darktrace rules
├── trigger_entra_id_library.py         - 4 Azure / Entra ID rules
├── trigger_all_library.py              - runs all four
├── 02d_list_library_via_rest.py        - enumerate tenant Library catalogue
├── 02e_extract_relevant_rules.py       - render JSON inventory as markdown
└── vendor/
    ├── sdl_client.py                   - bundled SDL client (no parent imports)
    └── s1_client.py                    - bundled S1 Management Console client
```

The `vendor/` directory makes the package fully self-contained — no
`sys.path` hacks pointing back to the source repository.

---

## Library rules targeted (all 16 currently Active)

### Windows Event Logs — `trigger_windows_library.py`
- WEL DSRM Password Change Attempt (4794)
- WEL Backup Catalog Deletion via Wbadmin (4688 + wbadmin + catalog delete)
- WEL AMSI Disabled via Registry Change (4657 + AmsiEnable + 0x0)
- WEL Privileged Account Password Reset Attempt (4724 + admin SID)

### FortiGate — `trigger_fortinet_library.py`
- FortiGate IPS Botnet Activity Detected
- FortiGate IPS Malicious URL Detected
- FortiGate WAF Blocked Application via URL Access
- FortiGate WAF Blocked Application via HTTP method

### Darktrace — `trigger_darktrace_library.py`
- Darktrace Crypto Mining Activity Detected
- Darktrace Beacon Activity Detected
- Darktrace Anomalous Use of Attack and Recon Tools
- Darktrace Kerberos Authentication Brute Force Attempt

### Azure Platform / Entra ID — `trigger_entra_id_library.py`
- Azure AzureHound Enumeration Activity
- Azure Global Admin Elevate Access to User Access Administrator
- Azure Federated Domain Added
- Azure Bastion VM Shareable Link Creation

---

## Adding more rules

1. Run `02d_list_library_via_rest.py` to refresh `library_rules.json` on **your** tenant.
2. Run `02e_extract_relevant_rules.py` to render `library_rules_relevant.md`.
3. Pick a rule, copy its `s1ql` body.
4. In the matching `trigger_*_library.py`, add an event whose `attrs` satisfy every clause of that `s1ql`.
5. Append a `(label, query)` tuple to the `RULES` list. Scope the verification with `serverHost='<host>-trigger'` so it only matches this run.

---

## Sources with no Library coverage

Linux OS, PAN-OS, Check Point, ISC BIND — zero Library rules in the catalogue
on the tenant we tested against. For detections on those sources, deploy
Custom rules instead (see `../deploy_detection_rules.py` upstream).

If your tenant has different coverage, re-run step 4 of the Quick Start —
`02d_list_library_via_rest.py` will tell you.
