#!/usr/bin/env python3
"""
Trigger SentinelOne **Library** detection rules for Windows Event Logs.

Approach: addEvents() with pre-mapped OCSF attributes that satisfy each
rule's exact s1ql filter. Rules and queries verified from
library_rules_relevant.md.

Targets:
  - WEL DSRM Password Change Attempt           (winEventLog.id = 4794)
  - WEL Backup Catalog Deletion via Wbadmin    (4688 + wbadmin + catalog/delete)
  - WEL AMSI Disabled via Registry Change      (4657 + AmsiEnable + 0x0)
  - WEL Privileged Account Password Reset Attempt (4724 + admin SID)
"""
from _common import run_library_trigger, ts_offset_ns

SERVER_HOST = "winlib-trigger"
DS_NAME = "Windows Event Logs"


def _base(i: int, eid: int, channel: str = "Security") -> dict:
    return {
        "ts": str(ts_offset_ns(i * 0.5)),
        "attrs": {
            "dataSource.name":    DS_NAME,
            "dataSource.vendor":  "Microsoft",
            "winEventLog.channel": channel,
            "winEventLog.id":      eid,
        },
    }


EVENTS = []

# 1) DSRM Password Change Attempt -- ID 4794
e = _base(0, 4794)
e["attrs"]["message"] = "An attempt was made to set the Directory Services Restore Mode administrator password."
EVENTS.append(e)

# 2) Backup Catalog Deletion via Wbadmin -- 4688 + newProcessName + commandLine
e = _base(1, 4688)
e["attrs"].update({
    "winEventLog.data.event.eventData.newProcessName": "C:\\Windows\\System32\\wbadmin.exe",
    "winEventLog.data.event.eventData.commandLine":    "wbadmin.exe delete catalog -quiet",
    "winEventLog.data.event.eventData.subjectUserName": "attacker",
})
EVENTS.append(e)

# 3) AMSI Disabled via Registry Change -- 4657 + AmsiEnable + newValue=0x0
e = _base(2, 4657)
e["attrs"].update({
    "winEventLog.data.event.eventData.objectName":    "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows Script\\Settings\\AmsiEnable",
    "winEventLog.data.event.eventData.objectValueName": "AmsiEnable",
    "winEventLog.data.event.eventData.newValue":       "0x0",
    "winEventLog.data.event.eventData.oldValue":       "0x1",
})
EVENTS.append(e)

# 4) Privileged Account Password Reset Attempt -- 4724 + targetSid is a
#    privileged-group RID. The Library rule matches
#    -512/-518/-519/-526/-527/-544/-548/-549/-550/-551 (Domain Admins,
#    Enterprise Admins, Administrators, Account Operators, etc.) -- NOT the
#    local Administrator user (-500).
e = _base(3, 4724)
e["attrs"].update({
    "winEventLog.data.event.eventData.targetSid":      "S-1-5-21-1234567890-987654321-111222333-512",
    "winEventLog.data.event.eventData.targetUserName": "Domain Admins",
    "winEventLog.data.event.eventData.subjectUserName": "attacker",
})
EVENTS.append(e)


RULES = [
    ("WEL DSRM Password Change Attempt",
     f"dataSource.name='{DS_NAME}' AND winEventLog.channel='Security' AND winEventLog.id='4794' "
     f"AND serverHost='{SERVER_HOST}' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("WEL Backup Catalog Deletion via Wbadmin",
     f"dataSource.name='{DS_NAME}' AND winEventLog.id='4688' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND winEventLog.data.event.eventData.newProcessName matches 'wbadmin\\.exe$' "
     "AND winEventLog.data.event.eventData.commandLine contains 'catalog' "
     "AND winEventLog.data.event.eventData.commandLine contains 'delete' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("WEL AMSI Disabled via Registry Change",
     f"dataSource.name='{DS_NAME}' AND winEventLog.id='4657' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND winEventLog.data.event.eventData.objectName matches 'AmsiEnable$' "
     "AND winEventLog.data.event.eventData.newValue in ('0x0','0x00000000','0') "
     "| group n=count() by serverHost | filter n >= 1"),

    ("WEL Privileged Account Password Reset Attempt",
     f"dataSource.name='{DS_NAME}' AND winEventLog.id='4724' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND winEventLog.data.event.eventData.targetSid matches ('-512$', '-518$', '-519$', '-526$', '-527$', '-544$', '-548$', '-549$', '-550$', '-551$') "
     "| group n=count() by serverHost | filter n >= 1"),
]


if __name__ == "__main__":
    import sys
    sys.exit(run_library_trigger(
        title="Windows Event Logs — Library detections",
        session_prefix="winlib",
        server_host=SERVER_HOST,
        events=EVENTS,
        rules=RULES,
    ))
