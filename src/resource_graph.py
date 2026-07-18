from azure.mgmt.resourcegraph import ResourceGraphClient
from azure.mgmt.resourcegraph.models import QueryRequest
from config import subscription_id

def discover_storage_accounts(credential, subscription_id):
    client = ResourceGraphClient(credential)
    query = QueryRequest(
        subscriptions =[subscription_id],
        query="Resources | where type =~ 'microsoft.storage/storageaccounts'"
    )
    result = client.resources(query)
    return result.data

if __name__ == "__main__":
    from azure_auth import get_credential
    from storage_checks import (
        check_public_blob_access,
        check_public_network_access,
        check_minimum_tls_version,
        check_private_endpoints,
    )

    checks = [check_public_blob_access, check_public_network_access, check_minimum_tls_version, check_private_endpoints]

    cred = get_credential()
    accounts = discover_storage_accounts(cred, subscription_id)
    for account in accounts:
        for check in checks:
            result = check(account)
            if result:
                print(account['name'], '->', result)