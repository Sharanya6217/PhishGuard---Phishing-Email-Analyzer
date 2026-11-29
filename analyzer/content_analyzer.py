"""Email content analysis.

Phrases are grouped into one indicator per category so the same signal is never double-counted.
Keyword matches are weighed together with other indicators. Legitimate emails can contain them too.
"""

import re

from utils.helpers import make_indicator

RULES = [
    {
        "key": "urgency_language",
        "name": "Urgent or threatening language",
        "category": "Urgency",
        "severity": "Medium",
        "explanation": "Pressure to act quickly stops people from pausing to verify. Urgent wording also "
                       "appears in genuine messages, so it is weighed together with other indicators.",
        "patterns": [
            r"immediate(?:ly)?\s+action\s+(?:is\s+)?required",
            r"\bact\s+now\b",
            r"urgent(?:ly)?\s+(?:verification|action|response|attention|required)",
            r"\burgent\b",
            r"account\s+(?:will|may)\s+be\s+(?:permanently\s+)?(?:suspended|closed|locked|terminated|deactivated|deleted)",
            r"(?:will|may)\s+be\s+(?:permanently\s+)?(?:suspended|locked|terminated|closed|deleted)",
            r"within\s+\d+\s+hours?",
            r"last\s+(?:warning|chance|notice)",
            r"final\s+(?:warning|notice)",
            r"avoid\s+(?:account\s+)?(?:closure|suspension)",
            r"as\s+soon\s+as\s+possible",
            r"respond\s+(?:within|in)\s+\d+\s+hours?",
            r"expires?\s+(?:today|soon|in\s+\d+\s+hours?)",
        ],
    },
    {
        "key": "credential_language",
        "name": "Credential harvesting language",
        "category": "Credential Requests",
        "severity": "High",
        "explanation": "The email asks you to type passwords, OTPs or login details. Legitimate organisations "
                       "rarely ask you to enter credentials through a link in an email.",
        "patterns": [
            r"verify\s+your\s+(?:password|identity|account|login|details|credentials)",
            r"confirm\s+your\s+(?:login|password|identity|account|credentials|details)",
            r"(?:enter|provide|submit)\s+your\s+(?:password|credentials|login|pin|otp|details|username)",
            r"update\s+your\s+(?:account|billing|payment|login)?\s*(?:information|details|credentials)",
            r"reset\s+your\s+password",
            r"one[- ]time\s+(?:password|code)",
            r"\botp\b",
            r"social\s+security\s+number",
            r"\baadh?aa?r\b",
        ],
    },
    {
        "key": "financial_language",
        "name": "Financial fraud language",
        "category": "Financial Fraud",
        "severity": "High",
        "explanation": "The email pushes a payment, bank detail change or fund transfer. Payment requests sent by "
                       "email are a common fraud route, so confirm them through a known channel first.",
        "patterns": [
            r"payment\s+(?:is\s+)?(?:required|pending|overdue)",
            r"invoice\s+(?:is\s+)?attached",
            r"bank\s+account\s+(?:verification|details|information|number)",
            r"(?:provide|share|send)\s+your\s+bank\s+(?:account|details)",
            r"update\s+(?:the\s+)?bank\s+(?:account|details)",
            r"transfer\s+(?:the\s+)?funds",
            r"(?:wire|bank)\s+transfer",
            r"\bpay\b[^.\n]{0,40}\bfee\b",
            r"(?:processing|release|redelivery|clearance)\s+fee",
        ],
    },
    {
        "key": "social_engineering_language",
        "name": "Social engineering language",
        "category": "Social Engineering",
        "severity": "Medium",
        "explanation": "The message uses secrecy, rewards, gift cards or false alarms to lower your guard. "
                       "Confidentiality and congratulations also appear in legitimate mail, so this is weighed "
                       "with other signals.",
        "patterns": [
            r"confidential(?:ly|ity)?",
            r"gift\s+cards?",
            r"unexpected\s+(?:prize|winning|reward|gift)",
            r"you\s+have\s+won",
            r"your\s+account\s+has\s+been\s+(?:compromised|hacked|locked)",
            r"keep\s+(?:this|it)\s+(?:confidential|secret|between\s+us)",
            r"do\s+not\s+(?:discuss|tell|inform)",
            r"enable\s+(?:content|macros|editing)",
            r"claim\s+your\s+(?:prize|reward|refund)",
            r"congratulations",
            r"selected\s+for\s+(?:a|an)\s+",
        ],
    },
]

_GENERIC_GREETING = re.compile(
    r"\bdear\s+(?:customer|user|valued\s+customer|member|client|account\s+holder|applicant|"
    r"candidate|beneficiary|sir/madam|friend)\b", re.I)
_GRAMMAR = [re.compile(p, re.I) for p in (
    r"\bkindly\s+(?:do\s+)?the\s+needful\b",
    r"\bdo\s+the\s+needful\b",
    r"\bplease\s+revert\s+back\b",
    r"\bkindly\s+revert\b",
)]
_PUNCTUATION = re.compile(r"[!?]{2,}|\.{4,}")
_WORD = re.compile(r"\b[A-Za-z]{3,}\b")


def _hits(text, patterns):
    found = []
    for pattern in patterns:
        for match in pattern.finditer(text):
            found.append((match.start(), match.end(), match.group(0)))
    return found


def _writing_style_signals(subject, body):
    signals = []
    words = _WORD.findall(body)
    if len(words) >= 8:
        upper = [w for w in words if w.isupper()]
        if len(upper) >= 5 and len(upper) / len(words) >= 0.3:
            signals.append(f"{len(upper)} of {len(words)} words are fully capitalised")
    punctuation = _PUNCTUATION.findall(subject + " " + body)
    if len(punctuation) >= 2:
        signals.append(f"excessive punctuation ({len(punctuation)} runs such as '!!' or '...')")
    greeting = _GENERIC_GREETING.search(body)
    if greeting:
        signals.append(f"generic greeting ('{greeting.group(0)}')")
    grammar = _hits(body, _GRAMMAR)
    if grammar:
        signals.append(f"unusual phrasing ('{grammar[0][2]}')")
    return signals


def analyze_content(data):
    subject = data.get("subject", "") or ""
    body = data.get("body_text", "") or ""
    indicators, matched, highlights = [], [], []

    for rule in RULES:
        patterns = [re.compile(p, re.I) for p in rule["patterns"]]
        subj_hits = _hits(subject, patterns)
        body_hits = _hits(body, patterns)
        if not subj_hits and not body_hits:
            continue
        phrases = []
        for _, _, text in subj_hits:
            matched.append({"category": rule["category"], "phrase": text, "location": "Subject"})
            phrases.append(text)
        for start, end, text in body_hits:
            matched.append({"category": rule["category"], "phrase": text, "location": "Body"})
            highlights.append({"start": start, "end": end, "category": rule["category"]})
            phrases.append(text)
        unique = list(dict.fromkeys(p.strip() for p in phrases))
        locations = " and ".join(
            loc for loc, hit in (("Subject", subj_hits), ("Body", body_hits)) if hit)
        indicators.append(make_indicator(
            rule["key"], rule["name"], rule["category"], rule["severity"],
            [f'"{p}"' for p in unique[:6]],
            rule["explanation"],
            locations))

    style = _writing_style_signals(subject, body)
    if style:
        indicators.append(make_indicator(
            "writing_style", "Suspicious writing style", "Suspicious Language", "Low",
            style,
            "Unusual capitalisation, excessive punctuation, generic greetings and odd phrasing are common in "
            "mass phishing. Many legitimate emails show one of these, so this carries little weight alone.",
            "Subject and body"))

    return {"indicators": indicators, "matched_phrases": matched, "highlights": highlights}
