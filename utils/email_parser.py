"""Parse pasted email text and uploaded .eml files into one normalised dictionary.

HTML bodies are never rendered. They are converted to plain text and their links are
collected, so the analyzer can inspect them without any risk of executing markup.
"""

import re
from email import message_from_bytes, policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from utils.helpers import MAX_BODY_CHARS

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)


class EmlParseError(ValueError):
    """Raised when an uploaded file cannot be treated as an email."""


class _HTMLText(HTMLParser):
    """Collects visible text and <a href> links. Scripts and styles are ignored."""

    SKIP_TAGS = {"script", "style", "head", "title"}
    BREAK_TAGS = {"br", "p", "div", "li", "tr", "h1", "h2", "h3"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.links = []
        self._skip = 0
        self._href = None
        self._link_text = []

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP_TAGS:
            self._skip += 1
        if tag in self.BREAK_TAGS:
            self.parts.append("\n")
        if tag == "a":
            href = dict(attrs).get("href")
            self._href = href.strip() if href else None
            self._link_text = []

    def handle_endtag(self, tag):
        if tag in self.SKIP_TAGS and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append({"href": self._href, "text": "".join(self._link_text).strip()})
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._link_text.append(data)


def html_to_text(html_source):
    parser = _HTMLText()
    parser.feed(html_source)
    parser.close()
    text = "".join(parser.parts)
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text, parser.links


def extract_urls(text):
    """Return unique URLs found in plain text. Trailing punctuation is removed."""
    urls = []
    for match in _URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(".,;:!?")
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in urls:
            urls.append(url)
    return urls


def _links_from_text(text):
    return [{"href": u, "text": ""} for u in extract_urls(text)]


def paste_to_email(sender_raw, recipient, reply_to, subject, body):
    """Convert the Paste Email form fields into the common email dictionary."""
    display, address = parseaddr(sender_raw or "")
    _, reply_addr = parseaddr(reply_to or "")
    body = (body or "")[:MAX_BODY_CHARS]
    return {
        "source": "paste",
        "display_name": display.strip(),
        "sender": address,
        "recipient": (recipient or "").strip(),
        "reply_to": reply_addr,
        "return_path": "",
        "subject": (subject or "").strip(),
        "date": "",
        "headers": [],
        "received": [],
        "auth_results": "",
        "received_spf": "",
        "body_text": body,
        "links": _links_from_text(body),
        "attachments": [],
        "has_html": False,
    }


def parse_eml(data: bytes) -> dict:
    """Parse raw .eml bytes. Raises EmlParseError with a user-friendly message on bad input."""
    if not data or not data.strip():
        raise EmlParseError("The uploaded file is empty.")
    if b"\x00" in data[:2048]:
        raise EmlParseError("This looks like a binary file, not a plain-text .eml email.")
    try:
        msg = message_from_bytes(data, policy=policy.default)
    except Exception as exc:  # the email library is tolerant, but guard anyway
        raise EmlParseError(f"The file could not be read as an email: {exc}") from exc

    if not any(msg.get(h) for h in ("From", "To", "Subject", "Date", "Message-ID")):
        raise EmlParseError("This does not look like a valid .eml email (no standard email headers found).")

    display, sender = parseaddr(str(msg.get("From", "") or ""))
    recipients = ", ".join(addr for _, addr in getaddresses([str(msg.get("To", "") or "")]) if addr)
    _, reply_to = parseaddr(str(msg.get("Reply-To", "") or ""))
    _, return_path = parseaddr(str(msg.get("Return-Path", "") or ""))

    plain_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({"filename": filename or "(unnamed)", "mime_type": ctype,
                                "size": len(payload)})
            continue
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        (plain_parts if ctype == "text/plain" else html_parts).append(content)

    plain = "\n".join(plain_parts)
    html_text, html_links = html_to_text("\n".join(html_parts)) if html_parts else ("", [])
    body = (plain if plain.strip() else html_text)[:MAX_BODY_CHARS]

    links = list(html_links)
    for item in _links_from_text(body):
        if not any(link["href"] == item["href"] for link in links):
            links.append(item)

    headers = [(str(k), str(v)) for k, v in msg.items()][:150]

    return {
        "source": "eml",
        "display_name": display.strip(),
        "sender": sender,
        "recipient": recipients,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": str(msg.get("Subject", "") or "").strip(),
        "date": str(msg.get("Date", "") or "").strip(),
        "headers": headers,
        "received": [str(v) for v in msg.get_all("Received", [])],
        "auth_results": str(msg.get("Authentication-Results", "") or ""),
        "received_spf": str(msg.get("Received-SPF", "") or ""),
        "body_text": body,
        "links": links,
        "attachments": attachments,
        "has_html": bool(html_parts),
    }
