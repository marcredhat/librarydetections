#!/usr/bin/env python3
"""
Trigger SentinelOne **Library** detection rules for Darktrace.

Targets:
  - Darktrace Crypto Mining Activity Detected   (proven working)
  - Darktrace Beacon Activity Detected
  - Darktrace Anomalous Use of Attack and Recon Tools
  - Darktrace Kerberos Authentication Brute Force Attempt
"""
from _common import run_library_trigger, ts_offset_ns

SERVER_HOST = "dtlib-trigger"
DS_NAME = "Darktrace"


def _base(i: int, model_name: str, **extra) -> dict:
    return {
        "ts": str(ts_offset_ns(i * 0.5)),
        "attrs": {
            "dataSource.name":            DS_NAME,
            "dataSource.vendor":          "Darktrace",
            "event.type":                 "Create",
            "category_name":              "Findings",
            "class_name":                 "Detection Finding",
            "class_uid":                  2004,
            "unmapped.model.then.name":   model_name,
            **extra,
        },
    }


EVENTS = [
    _base(0, "Compromise / Crypto Currency Mining",
          severity_id=4, severity="High",
          **{"src_ip": "10.10.50.60", "dst_ip": "45.33.32.156"}),

    _base(1, "Compromise / Beacon to Rare External Endpoint",
          severity_id=4, severity="High",
          **{"src_ip": "10.10.50.61", "dst_ip": "185.220.101.45"}),

    _base(2, "Device::Attack and Recon Tools",
          severity_id=3, severity="Medium",
          **{"src_ip": "10.10.50.62"}),

    _base(3, "Compromise / Kerberos Password Brute Force",
          severity_id=4, severity="High",
          **{"src_ip": "10.10.50.63", "user_name": "svc_kerberoast"}),
]


RULES = [
    ("Darktrace Crypto Mining Activity Detected",
     f"dataSource.name='{DS_NAME}' AND event.type='Create' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.model.then.name contains ('Mining','Miner') "
     "| group n=count() by serverHost | filter n >= 1"),

    ("Darktrace Beacon Activity Detected",
     f"dataSource.name='{DS_NAME}' AND event.type='Create' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND category_name='Findings' "
     "AND unmapped.model.then.name contains 'Beacon' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("Darktrace Anomalous Use of Attack and Recon Tools",
     f"dataSource.name='{DS_NAME}' AND event.type='Create' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND class_name='Detection Finding' "
     "AND unmapped.model.then.name contains 'Device::Attack and Recon Tools' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("Darktrace Kerberos Authentication Brute Force Attempt",
     f"dataSource.name='{DS_NAME}' AND event.type='Create' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND class_name='Detection Finding' "
     "AND unmapped.model.then.name contains 'Kerberos Password Brute Force' "
     "| group n=count() by serverHost | filter n >= 1"),
]


if __name__ == "__main__":
    import sys
    sys.exit(run_library_trigger(
        title="Darktrace — Library detections",
        session_prefix="dtlib",
        server_host=SERVER_HOST,
        events=EVENTS,
        rules=RULES,
    ))
