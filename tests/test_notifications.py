from notifications import format_email_body

def test_format_email_body_maps_fields_correctly():
    fake_findings = [
        {
            "control_id": "AZ-STORAGE-001",
            "control_name": "Azure Storage Public Exposure",
            "severity": "High",
            "subscription_id": "sub-123",
            "resource_group": "rg-test",
            "resource_id": "/subscriptions/sub-123/.../storageAccounts/acct1",
            "resource_name": "acct1",
            "resource_type": "Microsoft.Storage/storageAccounts",
            "finding": "Storage account allows blob public access",
            "remediation": "Disable anonymous blob access.",
            "status": "FAILED",
        }
    ]

    result = format_email_body(fake_findings)
    assert "acct1" in result
    assert "AZ-STORAGE-001" in result
    assert "Storage account allows blob public access" in result