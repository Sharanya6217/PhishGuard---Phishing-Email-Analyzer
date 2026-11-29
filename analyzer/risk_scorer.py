"""Transparent risk scoring.

Each distinct signal adds its points once. Repeated indicators with the same signal key add nothing.
The total is capped at 100. Classification uses the score AND the kinds of evidence found.
Confidence is reported separately and describes how much evidence was available, not how risky the email is.
"""

CLASS_SAFE = "Likely Safe – No major indicators detected"
CLASS_SUSPICIOUS = "Suspicious"
CLASS_PHISHING = "Likely Phishing"
CLASS_HIGH_RISK = "High-Risk / Potentially Malicious"
CLASSIFICATIONS = [CLASS_SAFE, CLASS_SUSPICIOUS, CLASS_PHISHING, CLASS_HIGH_RISK]
RISK_LEVELS = ["Low", "Moderate", "High", "Critical"]

# Points per signal. The first group comes from the specification table.
# The second group are weights the specification did not define; they were chosen here and are
# documented in README.md so they can be tuned.
WEIGHTS = {
    # Specification weights
    "suspicious_sender_domain": 15,
    "display_name_impersonation": 20,
    "reply_to_mismatch": 15,
    "suspicious_url": 20,
    "credential_language": 20,
    "urgency_language": 10,
    "suspicious_attachment": 20,
    "spf_fail": 10,
    "dkim_fail": 10,
    "dmarc_fail": 10,
    "ip_url": 15,
    "url_shortener": 10,
    "domain_structure": 10,
    # Additional weights (not defined in the specification)
    "return_path_mismatch": 10,
    "financial_language": 15,
    "social_engineering_language": 10,
    "writing_style": 5,
    "insecure_http": 5,
    "url_encoding": 5,
}


def risk_level(score):
    if score <= 20:
        return "Low"
    if score <= 40:
        return "Moderate"
    if score <= 70:
        return "High"
    return "Critical"


def score_indicators(indicators):
    """Assign contributions in place and return (capped_score, raw_total, breakdown)."""
    seen = set()
    total = 0
    breakdown = []
    for ind in indicators:
        key = ind["key"]
        points = WEIGHTS.get(key, 0)
        if key in seen:
            ind["contribution"] = 0
            ind["contribution_note"] = "Same signal already counted above, so no extra points were added."
            continue
        seen.add(key)
        ind["contribution"] = points
        ind["contribution_note"] = f"Adds {points} points to the score."
        total += points
        breakdown.append({"indicator": ind["name"], "points": points})
    return min(total, 100), total, breakdown


def classify(score, indicators):
    has_critical = any(i["severity"] == "Critical" for i in indicators)
    has_high = any(i["severity"] == "High" for i in indicators)
    if score >= 71 or (has_critical and score >= 41):
        return CLASS_HIGH_RISK
    if score >= 41:
        return CLASS_PHISHING
    if score >= 10 or has_critical or has_high:
        return CLASS_SUSPICIOUS
    return CLASS_SAFE


def confidence(data, auth):
    """Confidence in the analysis (evidence available), separate from the risk score."""
    points = 40
    reasons = []
    if data.get("source") == "eml":
        points += 25
        reasons.append("Full .eml file with headers available (+25)")
    else:
        reasons.append("Pasted text only: no headers, so authentication cannot be checked (+0)")
    if any(status != "Not available" for status in auth.values()):
        points += 15
        reasons.append("Authentication results present (+15)")
    if data.get("links") or data.get("attachments"):
        points += 10
        reasons.append("Links or attachments available to inspect (+10)")
    if len((data.get("body_text") or "").strip()) >= 50:
        points += 10
        reasons.append("Enough body text to analyse (+10)")
    level = "High" if points >= 80 else "Medium" if points >= 55 else "Low"
    return level, points, reasons


def assess(indicators, data, auth):
    score, raw_total, breakdown = score_indicators(indicators)
    conf_level, conf_points, conf_reasons = confidence(data, auth)
    return {
        "risk_score": score,
        "raw_score": raw_total,
        "risk_level": risk_level(score),
        "classification": classify(score, indicators),
        "score_breakdown": breakdown,
        "confidence": conf_level,
        "confidence_score": conf_points,
        "confidence_reasons": conf_reasons,
    }
