from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from config import subscription_id

def check_public_blob_access(account):
    if account.get('properties', {}).get('allowBlobPublicAccess') is True:
        return {
            "finding": "Storage account allows blob public access",
            "remediation": "Disable anonymous blob access at the storage account level and review container ACLs."
            }
    else:
        return None
    
def check_public_network_access(account):
    if account.get('properties', {}).get('publicNetworkAccess') == "Enabled":
        return {
            "finding": "Storage account allows public network access",
            "remediation": "Disable public network access where possible and use private endpoints."
            }
    else:
        return None
    
def check_minimum_tls_version(account):
    if account.get('properties', {}).get('minimumTlsVersion') != "TLS1_2":
        return {
            "finding": "Storage account does not enforce minimum TLS version 1.2",
            "remediation": "Set the minimum TLS version to TLS1_2 to enforce modern encryption standards."
            }
    else:
        return None
    
def check_private_endpoints(account):
    if not account.get('properties', {}).get('privateEndpointConnections'):
        return {
            "finding": "Storage account has no private endpoint connections",
            "remediation": "Configure a private endpoint to restrict access to the storage account over a private network path."
            }
    else:
        return None
    
def check_blob_container_public_access(credential, subscription_id, account):
    client = StorageManagementClient(credential, subscription_id)
    resource_group_name = account.get("resourceGroup")
    account_name = account.get("name")
    containers = client.blob_containers.list(resource_group_name, account_name)
    findings = []
    for container in containers:
        if container.public_access in ("Blob", "Container"):
            findings.append({
                "finding": f"Blob container '{container.name}' has public access set to '{container.public_access.value}'.",
                "remediation": "Set container public access level to 'Private (no anonymous access)'.",
            })
    return findings

def check_diagnostic_settings(credential, subscription_id, account):
    client = MonitorManagementClient(credential, subscription_id)
    account_id = account.get("id")
    settings = client.diagnostic_settings.list(resource_uri=account_id)
    settings_list = list(settings)
    if not settings_list:
        return {
            "finding": "Storage account is missing diagnostic settings.",
            "remediation": "Configure diagnostic settings to send logs and metrics to a Log Analytics workspace, storage account, or event hub.",
        }
    else:
        return None

if __name__ == "__main__":
    from azure_auth import get_credential
    from resource_graph import discover_storage_accounts

    cred = get_credential()
    accounts = discover_storage_accounts(cred, subscription_id)

    for account in accounts:
        result = check_diagnostic_settings(cred, subscription_id, account)
        print(result)