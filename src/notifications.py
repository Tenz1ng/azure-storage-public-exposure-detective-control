from azure.communication.email import EmailClient
from config import (
        connection_string,
        email_sender,
        email_recipient,
        is_notification_configured
    )

def send_email(subject, body, findings):
    if not findings:
        print("No failed findings; skipping notification.")
        return
    
    if not is_notification_configured():
        print("Notification config incomplete; skipping email send.")
        return

    try:
        client = EmailClient.from_connection_string(connection_string)

        message = {
            "senderAddress": email_sender,
            "recipients": {
                "to": [{"address": email_recipient}]
            },
            "content": {
                "subject": subject,
                "plainText": body,
            },
        }

        poller = client.begin_send(message)
        result = poller.result()
        print("Email sent successfully.")
        return result
    except Exception as e:
        print(f"Email failed: {e}")
        return None

def format_email_body(findings):
    body = ""
    body += "Azure Storage Public Exposure Detective Control has identified failed findings.\n"
    body += "\n"
    body += "Control ID: AZ-STORAGE-001\n"
    body += "Control Name: Azure Storage Public Exposure\n"
    body += "Severity: High\n"
    body += f"Total Findings: {len(findings)}\n"
    body += "\n"
    body += "Failed Resources:\n"
    body += "\n"
    for index, finding in enumerate(findings, start=1):
        body += f"{index}. Resource Name: {finding['resource_name']}\n"
        body += f"   Resource ID: {finding['resource_id']}\n"
        body += f"   Resource Type: {finding['resource_type']}\n"
        body += f"   Finding: {finding['finding']}\n"
        body += f"   Remediation: {finding['remediation']}\n"

    return body

if __name__ == "__main__":
    import json
    with open("findings.json") as f:
        findings = json.load(f)
    body = format_email_body(findings)
    send_email("[DSB Guardrail Alert] Azure Storage Public Exposure Findings Detected", body, findings)