import json
from config import subscription_id

CONTROL_ID = "AZ-STORAGE-001"
CONTROL_NAME = "Azure Storage Public Exposure"
SEVERITY_LEVELS = ["Low", "Medium", "High", "Critical"]

def build_finding(account, check_result):
    return {
        "control_id": CONTROL_ID,
        "control_name": CONTROL_NAME,
        "severity": "High",
        "subscription_id": account.get("subscriptionId"),
        "resource_group": account.get("resourceGroup"),
        "resource_id": account.get("id"),
        "resource_name": account.get("name"),
        "resource_type": "Microsoft.Storage/storageAccounts",
        "finding": check_result.get("finding"),
        "remediation": check_result.get("remediation"),
        "status": "FAILED",
    }

def write_findings(findings, output_path):
    with open(output_path, "w") as f:
        json.dump(findings, f, indent=2)

def meets_severity_threshold(finding_severity, threshold):
    finding_index = SEVERITY_LEVELS.index(finding_severity)
    threshold_index = SEVERITY_LEVELS.index(threshold)
    return finding_index >= threshold_index
    

if __name__ == "__main__":
    from azure_auth import get_credential
    from resource_graph import discover_storage_accounts
    from storage_checks import (
        check_public_blob_access,
        check_public_network_access,
        check_minimum_tls_version,
        check_private_endpoints,
    )

    checks = [check_public_blob_access, check_public_network_access, check_minimum_tls_version, check_private_endpoints]
    cred = get_credential()
    accounts = discover_storage_accounts(cred, subscription_id)

    all_findings = []
    for account in accounts:
        for check in checks:
            result = check(account)
            if result:
                finding = build_finding(account, result)
                all_findings.append(finding)
    
    write_findings(all_findings, "findings.json")