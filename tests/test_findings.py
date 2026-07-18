from findings import build_finding

def test_build_finding_maps_fields_correctly():
    fake_account = {
        "subscriptionId": "sub-123",
        "resourceGroup": "rg-test",
        "id": "/subscriptions/sub-123/.../storageAccounts/acct1",
        "name": "acct1",
    }
    fake_check_result = {
        "finding": "Test finding",
        "remediation": "Test remediation",
    }
    result = build_finding(fake_account, fake_check_result)
    assert result["subscription_id"] == "sub-123"
    assert result["resource_name"] == "acct1"
    assert result["resource_group"] == "rg-test"
    assert result["resource_id"] == "/subscriptions/sub-123/.../storageAccounts/acct1"
    assert result["finding"] == "Test finding"
    assert result["remediation"] == "Test remediation"
    assert result["status"] == "FAILED"
    assert result["control_id"] == "AZ-STORAGE-001"