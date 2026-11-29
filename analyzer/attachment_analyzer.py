"""Attachment analysis based on metadata only (filename, extension, declared MIME type).

Attachments are never opened, executed or malware-scanned.
"""

import mimetypes
import re

from utils.helpers import (ARCHIVE_EXTENSIONS, DOCUMENT_EXTENSIONS, EXECUTABLE_EXTENSIONS,
                           MACRO_EXTENSIONS, SCRIPT_EXTENSIONS, SEVERITY_ORDER, make_indicator)

_LURE_WORDS = re.compile(r"invoice|payment|payroll|receipt|refund|urgent|update|order|statement|delivery",
                         re.I)
_DOCUMENT_MIME_PREFIXES = ("application/pdf", "image/", "application/msword",
                           "application/vnd.openxmlformats", "application/vnd.ms-")
_DANGEROUS = EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS

# Ranking used internally: 0 = no escalation, 1 = Suspicious, 2 = High-Risk, 3 = Critical
_SEVERITY_FROM_LEVEL = {0: "Low", 1: "Medium", 2: "High", 3: "Critical"}
_STATUS_FROM_LEVEL = {0: "Low", 1: "Suspicious", 2: "High-Risk", 3: "High-Risk"}


def _assess(att):
    name = (att.get("filename") or "(unnamed)").strip()
    mime = (att.get("mime_type") or "application/octet-stream").lower()
    parts = name.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    level = 0
    reasons = []

    def bump(lvl, reason):
        nonlocal level
        reasons.append(reason)
        level = max(level, lvl)

    if ext in _DANGEROUS:
        bump(3, f"Executable or script file type (.{ext}) can run code on the device")
    if ext in MACRO_EXTENSIONS:
        bump(2, f"Macro-enabled Office document (.{ext}) can run embedded code")
    if ext in ARCHIVE_EXTENSIONS:
        bump(2 if ext in {"iso", "img"} else 1,
             f"Archive or disk image (.{ext}) can hide executable content from quick inspection")
    if len(parts) >= 3 and parts[-2] in DOCUMENT_EXTENSIONS and ext in _DANGEROUS | MACRO_EXTENSIONS | ARCHIVE_EXTENSIONS:
        bump(3, f"Double extension: looks like a .{parts[-2]} file but ends in .{ext}")
    if ext in _DANGEROUS and mime.startswith(_DOCUMENT_MIME_PREFIXES):
        bump(3, f"Declared as {mime} but has an executable or script extension (.{ext})")

    guessed, _ = mimetypes.guess_type(name)
    if guessed and mime != "application/octet-stream" and guessed.split("/")[0] != mime.split("/")[0]:
        bump(0, f"Declared MIME type {mime} does not match the extension (expected {guessed})")

    if _LURE_WORDS.search(name) and level >= 1:
        reasons.append("Filename uses a common lure word (invoice, payment, update ...)")

    return {
        "filename": name,
        "extension": f".{ext}" if ext else "(none)",
        "mime_type": mime,
        "size": att.get("size"),
        "level": level,
        "severity": _SEVERITY_FROM_LEVEL[level],
        "status": _STATUS_FROM_LEVEL[level],
        "reasons": reasons or ["No risky file type or naming pattern found in metadata"],
    }


def analyze_attachments(data):
    raw_attachments = data.get("attachments", []) or []
    assessed = [_assess(a) for a in raw_attachments]
    flagged = [a for a in assessed if a["status"] != "Low"]

    indicators = []
    if flagged:
        worst = max(flagged, key=lambda a: SEVERITY_ORDER[a["severity"]])
        evidence = [f"{a['filename']}: {'; '.join(a['reasons'])}" for a in flagged]
        indicators.append(make_indicator(
            "suspicious_attachment", "Suspicious attachment", "Attachment Analysis",
            worst["severity"], evidence,
            "One or more attachments use file types, naming patterns or declarations commonly used to "
            "deliver malware. Do not open them. This assessment is based on metadata only.",
            "Attachments"))

    notes = ["Attachments were inspected by metadata only. They were not opened, executed or malware-scanned."]
    if not raw_attachments:
        notes.append("No attachments were found." if data.get("source") == "eml"
                     else "Pasted text cannot contain attachments. Upload a .eml file to inspect them.")

    return {"attachments": assessed, "indicators": indicators, "notes": notes}
