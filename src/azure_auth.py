from azure.identity import DefaultAzureCredential

def get_credential():
    credential = DefaultAzureCredential()
    try:
        credential.get_token("https://management.azure.com/.default")
        return credential
    except Exception as e:
        print(f"Authentication failed: {e}")
        return None

if __name__ == "__main__":
    cred = get_credential()
    print(cred)