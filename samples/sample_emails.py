"""Educational test data for PhishGuard.

Every sample is clearly marked as TEST DATA. Each one is a real .eml message built with Python's
email library, so it can be analysed exactly like an uploaded file. Domains are either examples or
well-known brand names used only to demonstrate impersonation patterns. Attachments are harmless
placeholder bytes, not executables.
"""

from email.message import EmailMessage

EDUCATIONAL_NOTE = "EDUCATIONAL TEST DATA – not a real email. Use only to learn how phishing looks."
_PLACEHOLDER = b"PhishGuard sample placeholder. This file is not executable and contains no malware."


def _build(*, sender, subject, body, to="you@example.com", reply_to=None, return_path=None,
           auth=None, html=None, attachments=()):
    msg = EmailMessage()
    msg["Date"] = "Mon, 16 Nov 2026 09:14:00 +0530"
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    if return_path:
        msg["Return-Path"] = return_path
    if auth:
        msg["Authentication-Results"] = auth
    msg["X-PhishGuard-Sample"] = "Educational test data - not a real email"
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    for name, mime, payload in attachments:
        maintype, subtype = mime.split("/", 1)
        msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=name)
    return msg.as_bytes()


SAMPLE_EMAILS = [
    {
        "id": "legit_bank",
        "title": "Legitimate bank notification",
        "description": "A genuine-looking transaction alert from the bank's own domain with passing "
                       "authentication. Expected: Likely Safe.",
        "raw": _build(
            sender="HDFC Bank Alerts <alerts@hdfcbank.com>",
            subject="Transaction alert: INR 2,500 debited from your account",
            return_path="<bounces@hdfcbank.com>",
            auth="mx.example.com; spf=pass smtp.mailfrom=hdfcbank.com; "
                 "dkim=pass header.d=hdfcbank.com; dmarc=pass header.from=hdfcbank.com",
            body="Hello,\n\nINR 2,500.00 was debited from your account ending 1234 on 15 Nov 2026 "
                 "for a UPI transfer.\n\nIf this transaction was not made by you, please call the number "
                 "printed on the back of your debit card or visit your nearest branch.\n\n"
                 "This is an automated message. Please do not reply.\n\nRegards,\nHDFC Bank"),
    },
    {
        "id": "fake_bank_suspension",
        "title": "Fake bank account suspension",
        "description": "Urgent threat, a lookalike domain, a credential request and a mismatched Reply-To. "
                       "Expected: High-Risk.",
        "raw": _build(
            sender="HDFC Bank Security <security@hdfc-account-verify.net>",
            reply_to="hdfc.support.team@outlook.com",
            subject="URGENT: Your account will be suspended today",
            auth="mx.example.com; spf=fail smtp.mailfrom=hdfc-account-verify.net; "
                 "dkim=none; dmarc=fail header.from=hdfc-account-verify.net",
            body="Dear Customer,\n\nWe detected unusual activity on your account. Your account will be "
                 "suspended within 24 hours unless you verify your identity immediately.\n\n"
                 "Verify your account now: http://hdfc-account-verify.net/login\n\n"
                 "Enter your credentials and update your account information to avoid closure.\n\n"
                 "HDFC Bank Security Team"),
    },
    {
        "id": "password_reset",
        "title": "Password reset phishing",
        "description": "A fake password reset that uses a shortened link and asks you to confirm your login. "
                       "Expected: High-Risk.",
        "raw": _build(
            sender="Google Account <no-reply@google-accounts-reset.co>",
            subject="Reset your password within 24 hours",
            body="Hi,\n\nWe noticed a request to change your password. Click below to reset your password:\n"
                 "https://bit.ly/3xR9pwd\n\nIf you did not request this, your account will be locked. "
                 "Please confirm your login details to keep access.\n\nGoogle Account Team"),
    },
    {
        "id": "fake_microsoft",
        "title": "Fake Microsoft account verification",
        "description": "A character-substituted Microsoft domain, an IP-address link, failed SPF and DMARC "
                       "checks and a Reply-To to a free mailbox. Expected: High-Risk.",
        "raw": _build(
            sender="Microsoft Security <security@micros0ft-verification.com>",
            reply_to="microsoft.helpdesk.team@gmail.com",
            subject="Immediate action required: Verify your Microsoft account",
            auth="mx.example.com; spf=fail smtp.mailfrom=micros0ft-verification.com; "
                 "dkim=none; dmarc=fail header.from=micros0ft-verification.com",
            body="Your Microsoft account has been compromised. Immediate action required.\n\n"
                 "Verify your password here: http://203.0.113.45/office/login\n\n"
                 "Avoid account closure by confirming your login within 2 hours.\n\n"
                 "Microsoft Account Team"),
    },
    {
        "id": "delivery_scam",
        "title": "Delivery scam",
        "description": "A fake courier fee request with a suspicious TLD, a lookalike link and encoded "
                       "characters. Expected: Likely Phishing or High-Risk.",
        "raw": _build(
            sender="DHL Express <tracking@dhl-parcel-delivery.xyz>",
            subject="Your parcel is on hold - action needed",
            body="Hello,\n\nYour parcel could not be delivered due to an incomplete address. To reschedule "
                 "delivery, pay a small redelivery fee of INR 49 using the link below within 48 hours.\n\n"
                 "http://dhl-parcel-fee.top/pay?ref=%4B%39%32%31%30%2D%41%42\n\n"
                 "Thank you,\nDHL Express Delivery"),
    },
    {
        "id": "fake_job_offer",
        "title": "Fake job offer",
        "description": "Unexpected prize-style offer that asks for bank details, an ID number and a fee. "
                       "Expected: Likely Phishing.",
        "raw": _build(
            sender="HR Recruitment <hr.careers.offers@gmail.com>",
            subject="Congratulations! Job offer - immediate joining",
            body="Dear Candidate,\n\nCongratulations! You have been selected for a remote Data Entry position "
                 "with a salary of INR 85,000 per month. This is a confidential opportunity, so please keep "
                 "this between us.\n\nTo release your salary, provide your bank account details, your Aadhaar "
                 "number and pay a processing fee of INR 2,000.\n\nHR Recruitment Team"),
    },
    {
        "id": "invoice_scam",
        "title": "Invoice scam",
        "description": "Overdue-payment pressure, a request to change bank details and a transfer of funds to "
                       "a new account. Expected: Suspicious or Likely Phishing.",
        "raw": _build(
            sender="Accounts Payable <billing@vendor-invoice-services.com>",
            subject="Overdue payment: invoice INV-88213 - urgent",
            body="Dear Accounts Team,\n\nPlease find invoice attached for the overdue payment of INR 1,25,000. "
                 "Payment required within 24 hours to avoid service disconnection.\n\n"
                 "Our bank details have changed. Please update bank account verification details below and "
                 "transfer funds to the new account.\n\nRegards,\nAccounts Payable Department"),
    },
    {
        "id": "ceo_impersonation",
        "title": "CEO impersonation email",
        "description": "Executive title in the display name on a free email account, with secrecy and a gift "
                       "card request (business email compromise). Expected: Suspicious (borderline, score 40).",
        "raw": _build(
            sender='"John Carter - CEO" <john.carter.ceo@gmail.com>',
            subject="Urgent - confidential task needed today",
            body="Hi,\n\nAre you at your desk? I need a favour. This is confidential, so do not discuss it with "
                 "anyone. I am in a meeting and cannot take calls.\n\nPlease buy 5 Google Play gift cards worth "
                 "INR 10,000 each and send me the codes. I will reimburse you later today.\n\nRegards,\nJohn"),
    },
    {
        "id": "legit_newsletter",
        "title": "Legitimate newsletter",
        "description": "A subscribed newsletter from its own domain with an unsubscribe link and passing "
                       "authentication. Expected: Likely Safe.",
        "raw": _build(
            sender="Digest Weekly <news@mail.exampledigest.com>",
            subject="This week: password hygiene tips and a new podcast",
            return_path="<news@mail.exampledigest.com>",
            auth="mx.example.com; spf=pass smtp.mailfrom=mail.exampledigest.com; "
                 "dkim=pass header.d=exampledigest.com; dmarc=pass header.from=exampledigest.com",
            body="Hello,\n\nThis week: five tips for better password hygiene, an interview with our editor, and "
                 "new podcast episodes.\n\nRead the full issue: https://www.exampledigest.com/issue-42\n\n"
                 "You are receiving this because you subscribed.\nUnsubscribe: "
                 "https://www.exampledigest.com/unsubscribe\n",
            html='<html><body><p>Hello,</p><p>This week: five tips for better password hygiene, '
                 'an interview with our editor, and new podcast episodes.</p>'
                 '<p><a href="https://www.exampledigest.com/issue-42">Read the full issue</a></p>'
                 '<p><a href="https://www.exampledigest.com/unsubscribe">Unsubscribe</a></p></body></html>'),
    },
    {
        "id": "suspicious_attachment",
        "title": "Suspicious attachment email",
        "description": "A double-extension executable disguised as a PDF plus a macro-enabled Word document. "
                       "Expected: High-Risk. Attachments are placeholders and are never opened.",
        "raw": _build(
            sender="IT Support <it-support@corp-helpdesk-update.info>",
            subject="Updated payroll document - please review",
            body="Hi team,\n\nPlease review the attached updated payroll document and enable content to view "
                 "the macros. Open the file as soon as possible.\n\nIT Support",
            attachments=[
                ("Payroll_Nov_2026.pdf.exe", "application/pdf", _PLACEHOLDER),
                ("macro_form.docm", "application/vnd.ms-word.document.macroEnabled.12", _PLACEHOLDER),
            ]),
    },
]

_BY_ID = {s["id"]: s for s in SAMPLE_EMAILS}


def get_sample(sample_id):
    return _BY_ID[sample_id]


def get_sample_bytes(sample_id):
    return _BY_ID[sample_id]["raw"]


# Learning objective shown beside each sample in the app
LEARNING_OBJECTIVES = {
    "legit_bank": "Recognise a genuine message: matching domain, passing SPF/DKIM/DMARC and no pressure tactics.",
    "fake_bank_suspension": "Spot a lookalike domain, an urgent threat, a credential request and a mismatched Reply-To.",
    "password_reset": "Notice a shortened link and a reset request that tries to make you confirm your login.",
    "fake_microsoft": "See character substitution (micros0ft), an IP-address link and failed authentication.",
    "delivery_scam": "Identify fake courier fee requests, suspicious top-level domains and encoded links.",
    "fake_job_offer": "Recognise prize-style offers that ask for bank details, ID numbers or fees.",
    "invoice_scam": "Understand payment pressure and bank-detail change requests (supplier fraud).",
    "ceo_impersonation": "Recognise executive impersonation from a free mailbox with secrecy and gift card requests.",
    "legit_newsletter": "Learn that subscribed mail with an unsubscribe link and passing authentication is normal.",
    "suspicious_attachment": "Recognise double extensions, macro documents and a lure to enable content.",
}
for _s in SAMPLE_EMAILS:
    _s["objective"] = LEARNING_OBJECTIVES[_s["id"]]
