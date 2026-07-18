import os 

connection_string = os.getenv("AZURE_COMMUNICATION_CONNECTION_STRING")
email_sender = os.getenv("ALERT_EMAIL_SENDER")
email_recipient = os.getenv("ALERT_EMAIL_RECIPIENT")
email_subject = os.getenv("ALERT_EMAIL_SUBJECT", "[DSB Guardrail Alert] Azure Storage Public Exposure Findings Detected")
subscription_id = os.getenv("AZURE_SUBSCRIPTION_ID")

def is_notification_configured():
    if connection_string and email_sender and email_recipient:
        return True
    else:
        return False

if __name__ == "__main__":
    print(is_notification_configured())