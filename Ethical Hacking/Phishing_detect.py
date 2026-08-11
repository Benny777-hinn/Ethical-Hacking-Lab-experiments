import pandas as pd
import re

# Simulated email dataset
data = [
    {
        "sender": "admin@paypal-support.com",
        "subject": "URGENT: Verify your account",
        "body": "Click here to avoid suspension",
        "attachments": "none"
    },
    {
        "sender": "hr@company.com",
        "subject": "Team Meeting Notes",
        "body": "Please see the attached notes.",
        "attachments": "meeting.docx"
    },
    {
        "sender": "security@amazon.com",
        "subject": "Security Alert",
        "body": "We noticed unusual activity. Login now.",
        "attachments": "none"
    },
    {
        "sender": "support@bank.com",
        "subject": "Your account is suspended",
        "body": "Visit bit.ly/secure-login to restore access",
        "attachments": "none"
    },
    {
        "sender": "it@company.com",
        "subject": "New VPN Setup",
        "body": "Instructions attached.",
        "attachments": "vpnsetup.exe"
    }
]

# Create DataFrame
df = pd.DataFrame(data)


# Rule-based phishing detection
def is_phishing(email):

    phishing_keywords = [
        "verify",
        "urgent",
        "click here",
        "login now",
        "account is suspended",
        "restore access"
    ]

    shortened_urls = [
        "bit.ly",
        "tinyurl",
        "goo.gl"
    ]

    bad_attachments = [
        ".exe",
        ".zip",
        ".scr",
        ".elf",
        ".deb",
        ".rpm"
    ]

    subject = email["subject"].lower()
    body = email["body"].lower()
    sender = email["sender"].lower()
    attachments = email["attachments"].lower()

    # Rule 1: Suspicious keywords
    if any(
        keyword in subject or keyword in body
        for keyword in phishing_keywords
    ):
        return True

    # Rule 2: Shortened URLs
    if any(
        short_url in body
        for short_url in shortened_urls
    ):
        return True

    # Rule 3: Suspicious attachment
    if any(
        attachments.endswith(ext)
        for ext in bad_attachments
    ):
        
        return True

    # Rule 4: Spoofed domain
    known_legit_domains = [
        "paypal.com",
        "amazon.com",
        "company.com",
        "bank.com"
    ]

    domain_match = re.findall(r"@(.+)", sender)

    if domain_match and domain_match[0] not in known_legit_domains:
        print("domain not matched")
        return True

    return False


# Apply detection
df["phishing"] = df.apply(is_phishing, axis=1)

# Output
print(df[["sender", "subject", "phishing","attachments"]])