from azure_auth import get_credential
from resource_graph import discover_storage_accounts
from storage_checks import (
        check_public_blob_access,
        check_public_network_access,
        check_minimum_tls_version,
        check_private_endpoints,
        check_blob_container_public_access,
        check_diagnostic_settings
)
from findings import (
    build_finding,
    write_findings,
    meets_severity_threshold
)
from notifications import (
    format_email_body,
    send_email
)
from config import subscription_id
import argparse

def run(subscription_id_override=None, output_override=None, no_notify_override=False, severity_threshold_override="Low"):
    if subscription_id_override is None:
        active_subscription_id = subscription_id
    else:
        active_subscription_id = subscription_id_override

    if output_override is None:
        active_output_path = "findings.json"
    else:
        active_output_path = output_override

    cred = get_credential()
    
    if cred is None:
        print("Authentication failed. Exiting.")
        return
    
    try:
        accounts = discover_storage_accounts(cred, active_subscription_id)
    except Exception as e:
        print(f"Failed to discover storage accounts: {e}. Exiting.")
        return
    
    simple_checks = [check_public_blob_access, check_public_network_access, check_minimum_tls_version, check_private_endpoints]
    all_findings = []

    for account in accounts:
        # Loop 1: the four simple checks
        for check in simple_checks:
            result = check(account)
            if result:
                finding = build_finding(account, result)
                if meets_severity_threshold(finding["severity"], severity_threshold_override):
                    all_findings.append(finding)

        # Loop 2: container check (returns a list)
        container_results = check_blob_container_public_access(cred, active_subscription_id, account)
        for result in container_results:
            finding = build_finding(account, result)
            if meets_severity_threshold(finding["severity"], severity_threshold_override):
                all_findings.append(finding)

        # Loop 3: diagnostic settings (single dict-or-None, but needs cred+sub_id)
        diag_result = check_diagnostic_settings(cred, active_subscription_id, account)
        if diag_result:
            finding = build_finding(account, diag_result)
            if meets_severity_threshold(finding["severity"], severity_threshold_override):
                all_findings.append(finding)
        
    write_findings(all_findings, active_output_path)
    body = format_email_body(all_findings)
    if not no_notify_override:
        send_email("[DSB Guardrail Alert] Azure Storage Public Exposure Findings Detected", body, all_findings)
    print(f"Scan completed successfully. {len(all_findings)} failed finding(s).")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Azure Storage Public Exposure Detective Control")
    parser.add_argument("--subscription-id", help="Azure subscription ID to scan (overrides AZURE_SUBSCRIPTION_ID env var)")
    parser.add_argument("--output", default="findings.json", help="Path to write JSON findings")
    parser.add_argument("--no-notify", action="store_true", help="Skip sending email notification even if findings exist")
    parser.add_argument("--severity-threshold", default="Low", help="Minimum severity level to include in findings (Low, Medium, High, Critical)")
    args = parser.parse_args()

    run(subscription_id_override=args.subscription_id, output_override=args.output, no_notify_override=args.no_notify, severity_threshold_override=args.severity_threshold)