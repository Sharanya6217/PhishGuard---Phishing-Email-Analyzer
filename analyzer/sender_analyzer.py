"""Sender analysis: display name vs address, brand impersonation, lookalike domains,
suspicious domain structure and Reply-To mismatch.

Unfamiliar domains are never labelled malicious. Only concrete, explainable patterns raise indicators.
"""

import re

from utils.helpers import (EXECUTIVE_TITLES, FREE_EMAIL_PROVIDERS, SUSPICIOUS_DOMAIN_WORDS,
                           SUSPICIOUS_TLDS, brands_in_text, domain_brand_match, domain_of,
                           is_official, make_indicator, normalize_lookalike, registered_domain)

_EMBEDDED_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def analyze_sender(data):
    sender = data.get("sender", "") or ""
    display = (data.get("display_name", "") or "").strip()
    reply_to = data.get("reply_to", "") or ""
    domain = domain_of(sender)
    reg = registered_domain(domain)
    rt_domain = registered_domain(domain_of(reply_to))
    indicators = []

    info = {
        "sender": sender or "(not provided)",
        "display_name": display or "(none)",
        "domain": domain or "(none)",
        "registered_domain": reg or "(none)",
        "reply_to": reply_to or "(not provided)",
        "reply_to_domain": rt_domain or "(none)",
        "return_path": data.get("return_path") or "(not present)",
        "notes": [],
    }
    if not sender:
        info["notes"].append("No sender address was provided.")

    # 1. Display name checks -------------------------------------------------
    if display:
        embedded = _EMBEDDED_EMAIL.findall(display)
        if any(registered_domain(d) != reg for d in embedded):
            indicators.append(make_indicator(
                "display_name_impersonation", "Display name and email mismatch",
                "Sender Impersonation", "High",
                [f"Display name: {display}",
                 f"Address inside the display name points to {embedded[0]}, "
                 f"but the message was sent from {reg or 'an unknown domain'}"],
                "The display name shows an email address that differs from the address that really sent "
                "the message. Attackers use this to make a message look trustworthy.",
                "Display name"))

        for brand in brands_in_text(display):
            if reg and is_official(reg, brand):
                continue  # a genuine mention of this brand; check the next brand instead of stopping
            if reg in FREE_EMAIL_PROVIDERS:
                name = "Free email provider used for impersonation"
                why = (f"The display name claims to be {brand}, but the message was sent from a free "
                       f"email service ({reg}). Genuine {brand} messages come from {brand}'s own domain.")
            else:
                name = "Possible brand impersonation (display name)"
                why = (f"The display name mentions {brand}, but the sender domain "
                       f"({reg or 'unknown'}) is not an official {brand} domain.")
            indicators.append(make_indicator(
                "display_name_impersonation", name, "Sender Impersonation", "High",
                [f"Display name mentions '{brand}'", f"Sent from {reg or 'unknown domain'}"],
                why, "Display name"))
            break

        if EXECUTIVE_TITLES.search(display) and reg in FREE_EMAIL_PROVIDERS and not embedded:
            indicators.append(make_indicator(
                "display_name_impersonation", "Executive title from a free email account",
                "Sender Impersonation", "High",
                [f"Display name: {display}", f"Sent from free email provider {reg}"],
                "Senior executives normally send from company addresses. An executive title combined with "
                "a free email account is a common CEO-fraud (business email compromise) pattern.",
                "Display name"))

    # 2. Sender domain: lookalike / brand-in-domain ----------------------------
    if reg:
        match = domain_brand_match(reg)
        if match:
            brand, kind = match
            sld = reg.split(".")[0]
            substituted = normalize_lookalike(sld) != sld
            if kind == "lookalike":
                name = "Lookalike sender domain (typosquatting)"
                why = (f"The sender domain uses character substitutions or a one-letter change to imitate "
                       f"{brand}'s official domain.")
            else:
                name = "Possible Brand Impersonation"
                why = (f"The sender domain contains the name '{brand}' but is not an official {brand} domain.")
                if substituted:
                    why = ("The sender domain contains a character substitution and resembles a well-known "
                           f"company domain ({brand}), but it is not an official {brand} domain.")
            indicators.append(make_indicator(
                "suspicious_sender_domain", name, "Sender Impersonation", "High",
                [f"Sender domain: {reg}", f"Resembles the official {brand} domain"],
                why, "Sender domain"))

        # 3. Domain structure ----------------------------------------------------
        structure = []
        sld = reg.split(".")[0]
        hyphens = sld.count("-")
        if hyphens >= 2:
            structure.append(f"{hyphens} hyphens in the domain name")
        if re.search(r"[a-z]", sld) and re.search(r"\d", sld):
            structure.append("mixes letters and digits")
        if len(sld) >= 25:
            structure.append(f"very long domain name ({len(sld)} characters)")
        words = [w for w in re.split(r"[-_]", sld) if w in SUSPICIOUS_DOMAIN_WORDS]
        if words and "-" in sld:
            structure.append("account-related words in the domain: " + ", ".join(words))
        if len(domain.split(".")) - len(reg.split(".")) >= 3:
            structure.append("many subdomain levels")
        tld = reg.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            structure.append(f"top-level domain often abused in throwaway sites (.{tld})")
        if structure:
            severity = "Medium" if len(structure) >= 2 else "Low"
            indicators.append(make_indicator(
                "domain_structure", "Suspicious domain structure", "Sender Analysis", severity,
                structure,
                "The domain name has patterns often seen in impersonation or throwaway domains. "
                "This alone does not prove the sender is malicious.",
                "Sender domain"))

    # 4. Reply-To mismatch ----------------------------------------------------
    if reply_to and rt_domain and reg and rt_domain != reg:
        indicators.append(make_indicator(
            "reply_to_mismatch", "Reply-To mismatch", "Sender Analysis", "Medium",
            [f"From domain: {reg}", f"Reply-To domain: {rt_domain}"],
            "Replies would be delivered to a different domain than the one that sent the message. "
            "Attackers often use a free or lookalike address here so that your reply reaches them.",
            "Reply-To header"))

    return {"info": info, "indicators": indicators}
