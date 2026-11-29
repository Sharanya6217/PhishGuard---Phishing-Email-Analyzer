"""Email header analysis: Return-Path consistency and SPF / DKIM / DMARC results.

Authentication is only reported as Pass or Fail when the message actually contains that evidence.
Missing evidence is reported as 'Not available', never as a failure.
"""

import re

from utils.helpers import domain_of, make_indicator, registered_domain

NOT_AVAILABLE = "Not available"
_MECHANISMS = ("spf", "dkim", "dmarc")
_PATTERNS = {m: re.compile(rf"\b{m}\s*=\s*(\w+)", re.I) for m in _MECHANISMS}
_FAIL_VALUES = {"fail", "softfail", "hardfail", "permerror"}


def _map_value(value):
    value = value.lower()
    if value == "pass":
        return "Pass"
    if value in _FAIL_VALUES:
        return "Fail"
    return "Unknown"  # none, neutral, temperror, policy, etc.


def auth_statuses(auth_text, received_spf):
    """Return ({mechanism: status}, {mechanism: raw value}) for spf, dkim and dmarc."""
    statuses, raw = {}, {}
    for mech, pattern in _PATTERNS.items():
        match = pattern.search(auth_text or "")
        if match:
            statuses[mech] = _map_value(match.group(1))
            raw[mech] = match.group(1).lower()
    if "spf" not in statuses and received_spf and received_spf.strip():
        first = received_spf.strip().split()[0].lower()
        statuses["spf"] = _map_value(first)
        raw["spf"] = first
    for mech in _MECHANISMS:
        statuses.setdefault(mech, NOT_AVAILABLE)
        raw.setdefault(mech, None)
    return statuses, raw


def analyze_headers(data):
    source = data.get("source")
    auth_text = data.get("auth_results", "") or ""
    received_spf = data.get("received_spf", "") or ""
    statuses, raw = auth_statuses(auth_text, received_spf)

    sender = data.get("sender", "") or ""
    sender_reg = registered_domain(domain_of(sender))
    rp = data.get("return_path", "") or ""
    rp_reg = registered_domain(domain_of(rp))

    notes = []
    if source != "eml":
        notes.append("Pasted text has no email headers, so SPF, DKIM and DMARC cannot be verified. "
                     "Upload the original .eml file to check headers.")
    elif not auth_text and not received_spf:
        notes.append("No Authentication-Results or Received-SPF header was found, so authentication "
                     "cannot be verified from this email.")

    indicators = []
    if rp_reg and sender_reg and rp_reg != sender_reg:
        indicators.append(make_indicator(
            "return_path_mismatch", "Return-Path mismatch", "Email Authentication", "Medium",
            [f"From domain: {sender_reg}", f"Return-Path domain: {rp_reg}"],
            "The bounce address (Return-Path) belongs to a different domain than the visible sender. "
            "Spoofing and bulk-mailing tools often do this.",
            "Return-Path header"))

    for mech, key in (("spf", "spf_fail"), ("dkim", "dkim_fail"), ("dmarc", "dmarc_fail")):
        if statuses[mech] == "Fail":
            indicators.append(make_indicator(
                key, f"{mech.upper()} authentication failed", "Email Authentication", "High",
                [f"{mech.upper()}={raw.get(mech) or 'fail'} (reported by the receiving mail server)"],
                f"The receiving server reported that {mech.upper()} did not validate this message for "
                "the sender's domain, so the sender may be forged. A failure is a strong warning sign, "
                "but a pass does not prove the email is safe.",
                "Authentication-Results header"))

    info = {
        "from": sender or "(not provided)",
        "reply_to": data.get("reply_to") or "(not provided)",
        "return_path": rp or "(not present)",
        "received_hops": len(data.get("received", []) or []),
        "headers_available": source == "eml",
        "auth": statuses,
        "auth_raw": raw,
    }
    return {"info": info, "indicators": indicators, "notes": notes}
