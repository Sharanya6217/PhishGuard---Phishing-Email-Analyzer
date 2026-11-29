"""Shared constants, domain helpers, indicator builder and report builders for PhishGuard."""

import json
import re
import uuid
from datetime import datetime

MAX_EML_BYTES = 5 * 1024 * 1024   # 5 MB upload limit
MAX_BODY_CHARS = 200_000          # protects the analyzer from huge pasted content

DISCLAIMER = (
    "PhishGuard performs automated metadata and text checks only. It never opens links or runs "
    "attachments, does not query threat-intelligence databases, and cannot guarantee that an email is safe."
)

# Brand -> words that identify it, and the domains that are official for it.
# The first domain is the primary one and is used for lookalike (typosquatting) checks.
BRAND_RULES = {
    "Microsoft": {"keywords": ["microsoft", "office365", "outlook"],
                  "domains": ["microsoft.com", "live.com", "outlook.com", "office.com",
                              "office365.com", "microsoftonline.com"]},
    "Google": {"keywords": ["google"], "domains": ["google.com", "googlemail.com"]},
    "PayPal": {"keywords": ["paypal"], "domains": ["paypal.com"]},
    "Apple": {"keywords": ["apple", "icloud"], "domains": ["apple.com", "icloud.com"]},
    "Amazon": {"keywords": ["amazon"], "domains": ["amazon.com", "amazon.in"]},
    "Netflix": {"keywords": ["netflix"], "domains": ["netflix.com"]},
    "DHL": {"keywords": ["dhl"], "domains": ["dhl.com", "dhl.co.in"]},
    "FedEx": {"keywords": ["fedex"], "domains": ["fedex.com"]},
    "HDFC Bank": {"keywords": ["hdfc"], "domains": ["hdfcbank.com", "hdfcbank.net"]},
    "State Bank of India": {"keywords": ["sbi"], "domains": ["sbi.co.in", "onlinesbi.sbi"]},
    "ICICI Bank": {"keywords": ["icici"], "domains": ["icicibank.com"]},
    "Axis Bank": {"keywords": ["axis bank", "axisbank"], "domains": ["axisbank.com"]},
    "Chase": {"keywords": ["chase"], "domains": ["chase.com"]},
}
ALL_OFFICIAL_DOMAINS = {d for rule in BRAND_RULES.values() for d in rule["domains"]}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "aol.com",
    "proton.me", "protonmail.com", "icloud.com", "mail.com", "gmx.com", "yandex.com", "rediffmail.com",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in",
}
# Uncommon TLDs are frequently abused. This is a weak signal, never proof of malice.
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga",
                   "work", "loan", "country", "stream", "download", "review", "buzz"}
MULTI_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.in", "net.in",
                       "org.in", "gov.in", "ac.in", "co.nz", "com.br", "co.jp"}
SUSPICIOUS_DOMAIN_WORDS = {
    "verify", "verification", "secure", "security", "account", "accounts", "login", "signin",
    "update", "support", "helpdesk", "billing", "confirm", "unlock", "suspend", "recover",
    "reset", "kyc", "alert", "payment", "refund", "parcel", "delivery",
}
EXECUTIVE_TITLES = re.compile(
    r"\b(ceo|cfo|cto|coo|chairman|president|managing director|director|founder)\b", re.I)

EXECUTABLE_EXTENSIONS = {"exe", "scr", "com", "pif", "msi", "cpl", "dll", "bat", "cmd", "jar",
                         "apk", "lnk", "hta", "msp"}
SCRIPT_EXTENSIONS = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1", "sh"}
MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xlsb"}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "iso", "img", "gz", "tar", "cab", "tgz"}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg",
                       "jpeg", "png", "gif", "htm", "html", "csv"}

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
                       "@": "a", "$": "s"})


def make_indicator(key, name, category, severity, evidence, explanation, location):
    """Build one indicator dict in the shape shared by every analyzer."""
    return {
        "key": key,
        "name": name,
        "category": category,
        "severity": severity,
        "evidence": [str(e) for e in evidence],
        "explanation": explanation,
        "location": location,
        "contribution": 0,
    }


def new_analysis_id():
    return uuid.uuid4().hex[:12].upper()


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def truncate(text, limit=160):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def domain_of(address):
    """Return the lowercase domain part of an email address ('' if none)."""
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().rstrip(">")


def registered_domain(host):
    """Approximate the registrable domain (e.g. 'mail.google.co.uk' -> 'google.co.uk')."""
    host = (host or "").strip().lower().rstrip(".")
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    host = host.split(":")[0]
    if _IPV4.match(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return host
    if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_official(domain, brand):
    return registered_domain(domain) in BRAND_RULES[brand]["domains"]


def brands_in_text(text):
    """Return brand names whose keywords appear as whole words in the text."""
    lowered = " ".join((text or "").lower().split())
    found = []
    for brand, rule in BRAND_RULES.items():
        if any(re.search(rf"\b{re.escape(kw)}\b", lowered) for kw in rule["keywords"]):
            found.append(brand)
    return found


def normalize_lookalike(label):
    """Undo common character substitutions (0->o, 1->l, rn->m ...) to reveal the imitated word."""
    s = label.lower().translate(_LEET)
    return s.replace("rn", "m").replace("vv", "w")


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def domain_brand_match(domain):
    """
    Return (brand, kind) if a domain imitates a known brand, else None.
    kind is 'lookalike' (character substitution / one-letter change) or
    'contains' (brand word used as a token, e.g. 'hdfc-account-verify').
    Official domains are never flagged.
    """
    reg = registered_domain(domain)
    if not reg or reg in ALL_OFFICIAL_DOMAINS or _IPV4.match(reg):
        return None
    sld = reg.split(".")[0]
    tokens = [t for t in re.split(r"[-_]", normalize_lookalike(sld)) if t]
    joined = "".join(tokens)
    candidates = set(tokens + [joined])
    for brand, rule in BRAND_RULES.items():
        primary_sld = rule["domains"][0].split(".")[0]
        if len(primary_sld) >= 5 and (joined == primary_sld or
                                      levenshtein(joined, primary_sld) == 1):
            return brand, "lookalike"
        for kw in rule["keywords"]:
            kwc = kw.replace(" ", "")
            if len(kwc) < 3:
                continue
            for cand in candidates:
                if cand == kwc:
                    return brand, "contains"
                if len(kwc) >= 4:
                    if cand.startswith(kwc) and cand[len(kwc):] in SUSPICIOUS_DOMAIN_WORDS:
                        return brand, "contains"
                    if cand.endswith(kwc) and cand[:-len(kwc)] in SUSPICIOUS_DOMAIN_WORDS:
                        return brand, "contains"
    return None


# ---------- Reports ----------

def report_text(r):
    """Plain-text investigation report (the email body is never included)."""
    lines = [
        "PHISHGUARD ANALYSIS REPORT",
        "=" * 50,
        f"Analysis ID    : {r.get('id', '')}",
        f"Analysis date  : {r.get('analyzed_at', '')}",
        f"Source         : {'Uploaded .eml file' if r.get('source') == 'eml' else 'Pasted text'}",
        f"Subject        : {r.get('subject') or '(none)'}",
        f"Sender         : {r.get('sender') or '(none)'}",
        f"Reply-To       : {r.get('reply_to') or '(none)'}",
        f"Recipient      : {r.get('recipient') or '(none)'}",
        "",
        f"Classification : {r.get('classification', '')}",
        f"Risk score     : {r.get('risk_score', 0)}/100 ({r.get('risk_level', '')})",
        f"Confidence     : {r.get('confidence', '')}",
        "",
        "Summary:",
        f"  {r.get('summary', '')}",
        "",
        "DETECTED INDICATORS",
    ]
    indicators = r.get("indicators", [])
    if not indicators:
        lines.append("  None detected.")
    for ind in indicators:
        lines.append(f"- {ind['name']} [{ind['severity']}] (+{ind.get('contribution', 0)} points)")
        lines.append(f"  Category : {ind['category']}")
        lines.append("  Evidence :")
        lines.extend(f"    * {e}" for e in ind["evidence"])
        lines.append(f"  Why      : {ind['explanation']}")
        lines.append("")
    lines.append("URLS (displayed as plain text, never opened)")
    if not r.get("urls"):
        lines.append("  No URLs found.")
    for u in r.get("urls", []):
        lines.append(f"- {u['url']}")
        lines.append(f"  Domain: {u['domain']} | Status: {u['status']}")
        for f in u["flags"]:
            lines.append(f"    * {f['detail']}")
    lines.append("")
    lines.append("ATTACHMENTS (metadata only, never opened or scanned)")
    if not r.get("attachments"):
        lines.append("  No attachments found.")
    for a in r.get("attachments", []):
        lines.append(f"- {a['filename']} | {a['mime_type']} | {a['status']}")
        lines.append(f"  Reason: {'; '.join(a['reasons'])}")
    lines.append("")
    lines.append("RECOMMENDED ACTIONS")
    lines.extend(f"- {rec}" for rec in r.get("recommendations", []))
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def report_json(r):
    """JSON report containing the fields listed in the project specification (no email body)."""
    report = {
        "report": "PhishGuard",
        "analysis_id": r.get("id"),
        "analysis_date": r.get("analyzed_at"),
        "subject": r.get("subject"),
        "sender": r.get("sender"),
        "classification": r.get("classification"),
        "risk_score": r.get("risk_score"),
        "risk_level": r.get("risk_level"),
        "confidence": r.get("confidence"),
        "summary": r.get("summary"),
        "detected_indicators": [
            {"name": i["name"], "category": i["category"], "severity": i["severity"],
             "evidence": i["evidence"], "explanation": i["explanation"],
             "risk_contribution": i.get("contribution", 0)}
            for i in r.get("indicators", [])
        ],
        "urls": [{"url": u["url"], "domain": u["domain"], "status": u["status"],
                  "flags": [f["detail"] for f in u["flags"]]} for u in r.get("urls", [])],
        "attachments": r.get("attachments", []),
        "recommendations": r.get("recommendations", []),
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)
