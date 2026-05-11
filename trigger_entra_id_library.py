#!/usr/bin/env python3
"""
Trigger SentinelOne **Library** detection rules for Azure Platform /
Entra ID (Azure Active Directory).

Targets:
  - Azure AzureHound Enumeration Activity
  - Azure Global Admin Elevate Access to User Access Administrator
  - Azure Federated Domain Added
  - Azure Bastion VM Shareable Link Creation
"""
from _common import run_library_trigger, ts_offset_ns

SERVER_HOST = "azlib-trigger"
DS_NAME = "Azure Platform"


def _base(i: int, **extra) -> dict:
    return {
        "ts": str(ts_offset_ns(i * 0.5)),
        "attrs": {
            "dataSource.name":   DS_NAME,
            "dataSource.vendor": "Microsoft",
            **extra,
        },
    }


EVENTS = [
    # 1) AzureHound enumeration (user_agent contains 'azurehound')
    _base(0,
          **{"http_request.user_agent": "azurehound/2.5.0",
             "unmapped.operationName": "List Servicemanagement Subscriptions",
             "unmapped.properties.result": "success",
             "message": "AzureHound enumeration"}),

    # 2) Global Admin elevation
    _base(1,
          **{"unmapped.operationName": "User has elevated their access to User Access Administrator for their Azure Resources",
             "unmapped.properties.result": "success",
             "unmapped.callerIpAddress": "203.0.113.45",
             "message": "Privilege escalation via Azure root elevate"}),

    # 3) Federated Domain Added
    _base(2,
          **{"unmapped.operationName": "Set domain authentication",
             "unmapped.properties.result": "success",
             "unmapped.properties.targetResources": "evil-corp.example.com",
             "message": "Federated domain configuration changed"}),

    # 4) Bastion VM Shareable Link Creation
    _base(3,
          **{"api.operation": "MICROSOFT.NETWORK/BASTIONHOSTS/CREATESHAREABLELINKS/ACTION",
             "unmapped.resultType": "Success",
             "message": "Bastion shareable link created"}),
]


RULES = [
    ("Azure AzureHound Enumeration Activity",
     f"dataSource.name='{DS_NAME}' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND http_request.user_agent contains 'azurehound' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("Azure Global Admin Elevate Access to User Access Administrator",
     f"dataSource.name='{DS_NAME}' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.operationName='User has elevated their access to User Access Administrator for their Azure Resources' "
     "AND unmapped.properties.result='success' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("Azure Federated Domain Added",
     f"dataSource.name='{DS_NAME}' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND unmapped.operationName='Set domain authentication' "
     "AND unmapped.properties.result='success' "
     "| group n=count() by serverHost | filter n >= 1"),

    ("Azure Bastion VM Shareable Link Creation",
     f"dataSource.name='{DS_NAME}' "
     f"AND serverHost='{SERVER_HOST}' "
     "AND api.operation='MICROSOFT.NETWORK/BASTIONHOSTS/CREATESHAREABLELINKS/ACTION' "
     "AND unmapped.resultType='Success' "
     "| group n=count() by serverHost | filter n >= 1"),
]


if __name__ == "__main__":
    import sys
    sys.exit(run_library_trigger(
        title="Azure Platform / Entra ID — Library detections",
        session_prefix="azlib",
        server_host=SERVER_HOST,
        events=EVENTS,
        rules=RULES,
    ))
