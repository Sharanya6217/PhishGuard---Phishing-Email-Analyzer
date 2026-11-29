"""Orchestrates the analysis modules and builds the final, explainable result."""

from analyzer.attachment_analyzer import analyze_attachments
from analyzer.content_analyzer import analyze_content
from analyzer.header_analyzer import analyze_headers
from analyzer.risk_scorer import CLASS_HIGH_RISK, CLASS_SAFE, assess
from analyzer.sender_analyzer import analyze_sender
from analyzer.url_analyzer import analyze_urls
from utils.helpers import DISCLAIMER, SEVERITY_ORDER, new_analysis_id, now_str


def _recommendations(indicators, classification):
    keys = {i["key"] for i in indicators}
    recs = []

    def add(text):
        if text not in recs:
            recs.append(text)

    if keys & {"suspicious_url", "ip_url", "url_shortener", "insecure_http"}:
        add("Do not click the links in this email. If you need the service, type its official address "
            "yourself or use a bookmark you already trust.")
    if "credential_language" in keys:
        add("Do not enter your password, OTP or any login details through a link or form in this email.")
    if "suspicious_attachment" in keys:
        add("Do not open, run or enable macros in the attachment(s). Keep them only for your security team to examine.")
    if "financial_language" in keys:
        add("Do not make payments, share bank details or transfer funds based on this email. Confirm any "
            "payment request by calling a phone number you already know.")
    if keys & {"display_name_impersonation", "suspicious_sender_domain"}:
        add("Verify the sender through the organisation's official website or a phone number you already "
            "trust, not the contact details inside this email.")
    if keys & {"reply_to_mismatch", "return_path_mismatch"}:
        add("Check the Reply-To and Return-Path addresses. Do not reply to a different address without "
            "verifying it first.")
    if keys & {"spf_fail", "dkim_fail", "dmarc_fail"}:
        add("The email failed one or more authentication checks, so the claimed sender cannot be trusted.")
    if "social_engineering_language" in keys:
        add("Be cautious of requests for secrecy, gift cards or unexpected rewards. Confirm such requests with "
            "the person through a separate, trusted channel.")
    if "urgency_language" in keys:
        add("Take your time. Artificial deadlines are a common pressure tactic, so verify before acting.")
    if classification != CLASS_SAFE:
        add("Report the email to your IT or security team, including the original message if you can.")
    if classification == CLASS_HIGH_RISK:
        add("Delete the email once your security team confirms it is not needed for an investigation.")
    if classification == CLASS_SAFE:
        add("No major indicators were detected. Automated analysis cannot guarantee safety, so still verify "
            "any unexpected request through a trusted channel.")
    return recs


def _summary(indicators, assessment):
    if not indicators:
        return ("No phishing indicators were detected by the automated checks. This does not guarantee "
                "that the email is safe.")
    names = list(dict.fromkeys(i["name"] for i in indicators))[:4]
    return (f"{assessment['classification']}. Risk score {assessment['risk_score']}/100 "
            f"({assessment['risk_level']}). Main findings: {', '.join(names)}.")


def analyze_email(data):
    """Run every analyzer on the normalised email dictionary and return one result dictionary."""
    sender_res = analyze_sender(data)
    header_res = analyze_headers(data)
    content_res = analyze_content(data)
    url_res = analyze_urls(data)
    att_res = analyze_attachments(data)

    indicators = []
    for res in (sender_res, header_res, content_res, url_res, att_res):
        indicators.extend(res["indicators"])
    indicators.sort(key=lambda i: SEVERITY_ORDER[i["severity"]], reverse=True)

    auth = header_res["info"]["auth"]
    assessment = assess(indicators, data, auth)
    recommendations = _recommendations(indicators, assessment["classification"])

    notes = (sender_res["info"]["notes"] + header_res["notes"] + url_res["notes"] + att_res["notes"])
    sender_info = dict(sender_res["info"])
    sender_info.pop("notes", None)

    return {
        "id": new_analysis_id(),
        "analyzed_at": now_str(),
        "source": data.get("source"),
        "subject": data.get("subject", ""),
        "sender": data.get("sender", ""),
        "display_name": data.get("display_name", ""),
        "recipient": data.get("recipient", ""),
        "reply_to": data.get("reply_to", ""),
        "return_path": data.get("return_path", ""),
        "date": data.get("date", ""),
        "classification": assessment["classification"],
        "risk_score": assessment["risk_score"],
        "raw_score": assessment["raw_score"],
        "risk_level": assessment["risk_level"],
        "score_breakdown": assessment["score_breakdown"],
        "confidence": assessment["confidence"],
        "confidence_score": assessment["confidence_score"],
        "confidence_reasons": assessment["confidence_reasons"],
        "summary": _summary(indicators, assessment),
        "indicators": indicators,
        "sender_info": sender_info,
        "header_info": header_res["info"],
        "auth": auth,
        "urls": url_res["urls"],
        "attachments": att_res["attachments"],
        "matched_phrases": content_res["matched_phrases"],
        "highlights": content_res["highlights"],
        "headers": data.get("headers", []),
        "html_available": data.get("has_html", False),
        "notes": notes,
        "recommendations": recommendations,
        "disclaimer": DISCLAIMER,
        "body_text": data.get("body_text", "") or "",  # in memory only; never saved unless opted in
    }
