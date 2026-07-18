from storage_checks import (
        check_public_blob_access,
        check_public_network_access,
        check_minimum_tls_version,
        check_private_endpoints,
)

def test_check_public_blob_access_flags_when_enabled():
    fake_account = {"properties": {"allowBlobPublicAccess": True}}
    result = check_public_blob_access(fake_account)
    assert result is not None
    assert result["finding"] == "Storage account allows blob public access"

def test_check_public_blob_access_passes_when_disabled():
    fake_account = {"properties": {"allowBlobPublicAccess": False}}
    result = check_public_blob_access(fake_account)
    assert result is None

def test_check_public_network_access_flags_when_enabled():
    fake_account = {"properties": {"publicNetworkAccess" : "Enabled"}}
    result = check_public_network_access(fake_account)
    assert result is not None
    assert result["finding"] == "Storage account allows public network access"

def test_check_public_network_access_flags_when_disabled():
    fake_account = {"properties": {"publicNetworkAccess" : "Disabled"}}
    result = check_public_network_access(fake_account)
    assert result is None

def test_check_minimum_tls_version_flags_when_older():
    fake_account = {"properties": {"minimumTlsVersion" : "TLS1_1"}}
    result = check_minimum_tls_version(fake_account)
    assert result is not None
    assert result["finding"] == "Storage account does not enforce minimum TLS version 1.2"

def test_check_minimum_tls_version_passes_when_tls12():
    fake_account = {"properties": {"minimumTlsVersion" : "TLS1_2"}}
    result = check_minimum_tls_version(fake_account)
    assert result is None

def test_check_private_endpoints_flags_when_empty():
    fake_account = {"properties": {"privateEndpointConnections" : []}}
    result = check_private_endpoints(fake_account)
    assert result is not None
    assert result["finding"] == "Storage account has no private endpoint connections"

def test_check_private_endpoints_flags_when_disbaled():
    fake_account = {"properties": {"privateEndpointConnections" : ["some-connection"]}}
    result = check_private_endpoints(fake_account)
    assert result is None