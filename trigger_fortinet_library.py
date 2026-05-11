#!/usr/bin/env python3
"""
Trigger SentinelOne **Library** detection rules for FortiGate.

Pattern: addEvents() with pre-mapped OCSF + unmapped attributes that
satisfy each rule's exact s1ql filter (extracted from library_rules.json).

Targets:
  - FortiGate IPS Botnet Activity Detected
  - FortiGate IPS Malicious URL Detected
  - FortiGate WAF Blocked Application via URL Access
  - FortiGate WAF Blocked Application via HTTP method
"""
from _common import run_library_trigger, ts_offset_ns

SERVER_HOST = "fglib-trigger"
DS_NAME = "FortiGate"


def _base(i: int, etype: str, **extra) -> dict:
    return {
        "ts": str(ts_offset_ns(i * 0.5)),
        "attrs": {
            "dataSource.name":   DS_NAME,
            "dataSource.vendor": "Fortinet",
            "event.type":        etype,
            **extra,
        },
    }


EVENTS = [
    # 1) IPS Botnet
    _base(0, "ips",
          **{"unmapped.eventtype": "botnet",
             "unmapped.action":    "detected",
             "unmapped.attack":    "Botnet.C2.Generic",
             "unmapped.srcip":     "10.10.50.5",
             "unmapped.dstip":     "185.220.101.45",
             "message": "Botnet C2 traffic detected"}),

    # 2) IPS Malicious URL
    _base(1, "ips",
          **{"unmapped.eventtype": "malicious-url",
             "unmapped.action":    "detected",
             "unmapped.url":       "http://malicious.example.com/payload.exe",
             "unmapped.srcip":     "10.10.50.6",
             "message": "Malicious URL detected"}),

    # 3) WAF URL Access blocked
    _base(2, "utm",
          **{"unmapped.eventtype": "waf-url-access",
             "unmapped.action":    "blocked",
             "unmapped.url":       "/admin/../etc/passwd",
             "unmapped.srcip":     "203.0.113.99",
             "message": "WAF blocked URL access policy violation"}),

    # 4) WAF HTTP Method blocked
    _base(3, "utm",
          **{"unmapped.eventtype": "waf-http-method",
             "unmapped.action":    "blocked",
             "unmapped.method":    "TRACE",
             "unmapped.srcip":     "203.0.113.100",
             "message": "WAF blocked disallowed HTTP method"}),
]


RULES = [
    ("FortiGate IPS Botnet Activity Detected",
     f"dataSource.name='{DS_NAME}' AND event.type='ips' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.eventtype='botnet' AND unmapped.action='detected' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("FortiGate IPS Malicious URL Detected",
     f"dataSource.name='{DS_NAME}' AND event.type='ips' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.eventtype='malicious-url' AND unmapped.action='detected' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("FortiGate WAF Blocked Application via URL Access",
     f"dataSource.name='{DS_NAME}' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.eventtype='waf-url-access' AND unmapped.action='blocked' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("FortiGate WAF Blocked Application via HTTP method",
     f"dataSource.name='{DS_NAME}' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.eventtype='waf-http-method' AND unmapped.action='blocked' "
     "| group n=count() by serverHost | filter n >= 1"),
]


if __name__ == "__main__":
    import sys
    sys.exit(run_library_trigger(
        title="FortiGate — Library detections",
        session_prefix="fglib",
        server_host=SERVER_HOST,
        events=EVENTS,
        rules=RULES,
    ))
