# Azure Storage Public Exposure Detective Control (AZ-STORAGE-001)

## Overview

This is a Python-based detective control that scans Azure subscriptions
for storage accounts and blob containers with risky public-exposure
configurations. It evaluates each discovered storage account against
six checks, writes structured JSON findings, and sends an email alert
via Azure Communication Services when failed findings are detected.

## Why public storage exposure matters

Storage accounts frequently hold sensitive data — logs, backups,
application artifacts, and internal files. A single misconfiguration
(public blob access, a missing TLS requirement, an open network rule)
can expose that data to anyone on the internet without credentials.
Because these settings are easy to toggle accidentally and easy to
overlook, automated, recurring detection is a practical first line of
defense compared to relying on manual review.

## What the control checks

For every storage account discovered in scope, the control evaluates:

1. **Public blob access** — flags accounts with `allowBlobPublicAccess` enabled
2. **Public network access** — flags accounts with `publicNetworkAccess` set to `Enabled`
3. **Minimum TLS version** — flags accounts that do not enforce `TLS1_2`
4. **Private endpoints** — flags accounts with no private endpoint connections configured
5. **Blob container public access** — flags individual containers with `publicAccess` set to `Blob` or `Container`
6. **Diagnostic settings** — flags accounts with no diagnostic settings configured

## Azure permissions required

The credential running this control needs, at minimum:

- **Reader** — to discover resources via Azure Resource Graph
- **Storage Account Contributor** or **Storage Account Reader** — to inspect storage account properties and list blob containers
- **Monitoring Reader** — to read diagnostic settings

For sending notifications, the credential (or a separate connection
string) needs access to an **Azure Communication Services** resource
with a linked, verified email domain.

## Local setup

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

## Authentication

The control uses `DefaultAzureCredential`, which automatically tries
several authentication methods in order (environment variables,
managed identity, Azure CLI session, etc.). For local development,
the simplest path is:

```bash
az login
```

Once logged in, `DefaultAzureCredential` picks up that session
automatically — no secrets need to be stored in code.

## Environment variable configuration

| Variable | Required | Description |
|---|---|---|
| `AZURE_SUBSCRIPTION_ID` | Yes | Subscription to scan |
| `AZURE_COMMUNICATION_CONNECTION_STRING` | For notifications | Connection string for the Azure Communication Services resource |
| `ALERT_EMAIL_SENDER` | For notifications | Verified sender address (e.g. `DoNotReply@<your-domain>.azurecomm.net`) |
| `ALERT_EMAIL_RECIPIENT` | For notifications | Recipient address for alert emails |
| `ALERT_EMAIL_SUBJECT` | No | Defaults to `[DSB Guardrail Alert] Azure Storage Public Exposure Findings Detected` |

If the notification variables aren't set, the control still runs, still
writes `findings.json`, and simply skips sending an email (logged, not
a crash).

## How to run

```bash
python src/main.py
```

This authenticates to Azure, discovers storage accounts in the
configured subscription, runs all six checks, writes results to
`findings.json`, and sends an email if there are any failed findings.

### Command-line options

All flags are optional; without them, the control falls back to the
environment variables above and sensible defaults.

| Flag | Default | Description |
|---|---|---|
| `--subscription-id <id>` | `AZURE_SUBSCRIPTION_ID` env var | Scan a specific subscription, overriding the environment variable for this run only |
| `--output <path>` | `findings.json` | Write JSON findings to a custom file path |
| `--no-notify` | off | Skip sending an email notification even if failed findings exist |
| `--severity-threshold <level>` | `Low` | Only include findings at or above this severity (`Low`, `Medium`, `High`, `Critical`) |

Examples:

```bash
python src/main.py --subscription-id <subscription-id>
python src/main.py --output custom_findings.json
python src/main.py --no-notify
python src/main.py --severity-threshold High
```

## Example JSON findings output

```json
[
  {
    "control_id": "AZ-STORAGE-001",
    "control_name": "Azure Storage Public Exposure",
    "severity": "High",
    "subscription_id": "<subscription-id>",
    "resource_group": "rg-detective-control-test",
    "resource_id": "/subscriptions/<subscription-id>/resourceGroups/rg-detective-control-test/providers/Microsoft.Storage/storageAccounts/<storage-account-name>",
    "resource_name": "<storage-account-name>",
    "resource_type": "Microsoft.Storage/storageAccounts",
    "finding": "Storage account allows blob public access",
    "remediation": "Disable anonymous blob access at the storage account level and review container ACLs.",
    "status": "FAILED"
  }
]
```

## Example email notification output

```
Azure Storage Public Exposure Detective Control has identified failed findings.

Control ID: AZ-STORAGE-001
Control Name: Azure Storage Public Exposure
Severity: High
Total Findings: 2

Failed Resources:

1. Resource Name: <storage-account-name>
   Resource ID: /subscriptions/<subscription-id>/resourceGroups/.../storageAccounts/<storage-account-name>
   Resource Type: Microsoft.Storage/storageAccounts
   Finding: Storage account allows blob public access
   Remediation: Disable anonymous blob access at the storage account level and review container ACLs.

Please review and remediate the affected resources.
```

## Remediation guidance

Each finding includes specific remediation text. In general:

- Disable `allowBlobPublicAccess` at the account level unless a
  specific container genuinely requires anonymous access
- Disable public network access and rely on private endpoints where
  possible
- Enforce `TLS1_2` as the minimum TLS version
- Configure at least one private endpoint connection for sensitive
  storage accounts
- Set blob container public access levels to "Private (no anonymous
  access)" unless intentionally hosting public content
- Configure diagnostic settings to route logs/metrics to a Log
  Analytics workspace, storage account, or event hub

## Limitations

- Azure has retired TLS 1.0/1.1 support for Storage accounts platform-wide;
  new accounts are forced to TLS 1.2 regardless of what's requested at
  creation, so the minimum-TLS-version check will rarely trigger against
  current-generation accounts.
- The `publicNetworkAccess` property is sometimes absent (`null`) on
  storage accounts rather than explicitly set to `Enabled` or
  `Disabled`; a `null` value is not currently flagged, even though it
  behaves as enabled by default. This is a known gap.
- This is a detective control only — no findings are automatically
  remediated.
- `azure-mgmt-monitor` versions 7.x removed the `diagnostic_settings`
  operation group used by this control; `requirements.txt` pins
  `azure-mgmt-monitor==6.0.2` to keep it working.

## Future enhancements

- Event Grid / Logic App integration for event-driven alert routing
- Microsoft Teams / Slack webhook notifications
- GitHub issue creation for failed findings
- CSV/SARIF output support
- Allowlist support for specific resources or subscriptions
- GitHub Actions workflow and Dockerfile for containerized execution
- Detection for the `publicNetworkAccess: null` gap noted above