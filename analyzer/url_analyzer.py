"""URL analysis based only on the text of each link.

Links are NEVER fetched, opened or resolved. Verdicts are structural only and are not
threat-intelligence results.
"""

import re
from urllib.parse import urlsplit

from utils.helpers import (SEVERITY_ORDER, SUSPICIOUS_TLDS, URL_SHORTENERS, brands_in_text,
                           domain_brand_match, is_official, make_indicator, registered_domain)

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PERCENT = re.compile(r"%[0-9a-f]{2}", re.I)
_DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)

# Indicator group metadata: (display name, explanation)
GROUP_INFO = {
    "suspicious_url": ("Suspicious URL",
                       "The link shows impersonation, a deceptive structure, an unusual scheme or link text "
                       "that does not match the real destination. Do not visit it."),
    "ip_url": ("IP address used instead of a domain",
               "Legitimate services use domain names. Raw IP addresses are often used to host phishing pages "
               "and avoid domain reputation checks."),
    "url_shortener": ("URL shortening service",
                      "A shortener hides the real destination, so you cannot tell where the link goes "
                      "before clicking it."),
    "insecure_http": ("Unencrypted HTTP link",
                      "The link uses http:// rather than https://. Login pages should always use HTTPS, but "
                      "HTTPS alone does not make a site trustworthy."),
    "domain_structure": ("Suspicious domain structure (URL)",
                         "The domain has patterns common in throwaway or impersonation sites, such as many "
                         "subdomains, special characters or an uncommon top-level domain."),
    "url_encoding": ("Heavy URL encoding",
                     "Many percent-encoded characters can hide the real content of a link from a quick "
                     "visual check."),
}


def analyze_url(url, display_text=""):
    flags = []

    def flag(key, severity, detail):
        flags.append({"key": key, "severity": severity, "detail": detail})

    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        netloc = parts.netloc
        path_query = parts.path + "?" + parts.query
    except ValueError:
        scheme, host, netloc, path_query = "", "", "", ""
        flag("suspicious_url", "High", "The address could not be parsed as a valid URL")

    is_ip = bool(_IPV4.match(host)) or ":" in host
    reg = "" if is_ip else registered_domain(host)

    if scheme and scheme not in ("http", "https"):
        flag("suspicious_url", "High", f"Unusual scheme '{scheme}:' (not a normal web link)")
    if scheme == "http":
        flag("insecure_http", "Low", "Uses http:// instead of https://")
    if is_ip:
        flag("ip_url", "High", f"Host is a raw IP address ({host})")
    if host and (reg in URL_SHORTENERS or host in URL_SHORTENERS):
        flag("url_shortener", "Medium", f"Shortened link ({host}) hides the real destination")
    if "@" in netloc:
        flag("suspicious_url", "High", "Contains '@' in the address, which can disguise the real destination")
    if _PERCENT.search(netloc):
        flag("suspicious_url", "High", "Percent-encoded characters inside the domain name")
    encoded = len(_PERCENT.findall(path_query))
    if encoded >= 3:
        flag("url_encoding", "Low", f"{encoded} percent-encoded characters in the path or query")

    if host and not is_ip and reg:
        extra_levels = len(host.split(".")) - len(reg.split("."))
        if extra_levels >= 3:
            flag("domain_structure", "Medium", f"{extra_levels} subdomain levels before {reg}")
        if "_" in host or host.count("-") >= 3:
            flag("domain_structure", "Medium", "Unusual special characters or many hyphens in the domain")
        tld = reg.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            flag("domain_structure", "Low", f"Uncommon top-level domain (.{tld})")

        match = domain_brand_match(host)
        if match:
            brand, kind = match
            label = "Lookalike domain" if kind == "lookalike" else "Brand name in an unofficial domain"
            flag("suspicious_url", "High", f"{label}: imitates {brand} ({reg})")
        else:
            for brand in brands_in_text(host.replace(".", " ").replace("-", " ")):
                if not is_official(reg, brand):
                    flag("suspicious_url", "High",
                         f"Brand name '{brand}' appears in a domain that is not {brand}'s ({reg})")
                break

    if display_text and reg and not is_ip:
        shown = {registered_domain(d) for d in _DOMAIN_IN_TEXT.findall(display_text.lower())}
        shown.discard("")
        if shown and reg not in shown:
            flag("suspicious_url", "High",
                 f"Link text shows {', '.join(sorted(shown))} but the link points to {reg}")

    levels = {f["severity"] for f in flags}
    if "High" in levels:
        status = "High-Risk"
    elif "Medium" in levels:
        status = "Suspicious"
    else:
        status = "Low"

    if flags:
        explanation = " ".join(f["detail"] + "." for f in flags)
    else:
        explanation = ("No suspicious structure was found in the link text. This does not confirm the link "
                       "is safe: it was not visited or checked against threat intelligence.")

    return {
        "url": url,
        "display_text": display_text or "",
        "domain": host or "(could not be parsed)",
        "registered_domain": reg or "(none)",
        "status": status,
        "flags": flags,
        "explanation": explanation,
    }


def analyze_urls(data):
    results, seen = [], set()
    for link in data.get("links", []) or []:
        url = (link.get("href") or "").strip()
        if not url or url.lower().startswith(("mailto:", "tel:")):
            continue
        if url in seen:
            continue
        seen.add(url)
        results.append(analyze_url(url, link.get("text", "") or ""))

    groups = {}
    for result in results:
        for f in result["flags"]:
            groups.setdefault(f["key"], []).append((result, f))

    indicators = []
    for key, items in groups.items():
        name, explanation = GROUP_INFO[key]
        severity = max((f["severity"] for _, f in items), key=lambda s: SEVERITY_ORDER[s])
        evidence = [f"{r['url']} -> {f['detail']}" for r, f in items][:8]
        indicators.append(make_indicator(key, name, "URL Analysis", severity, evidence,
                                         explanation, "Links in the email"))

    notes = ["Links are displayed as plain text and were not opened, visited or resolved."]
    return {"urls": results, "indicators": indicators, "notes": notes}
