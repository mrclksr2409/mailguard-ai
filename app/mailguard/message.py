"""Parsed e-mail representation shared by all checks."""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email.message import EmailMessage
from html.parser import HTMLParser
from urllib.parse import urlsplit

_URL_RE = re.compile(r"""\bhttps?://[^\s<>"'()\[\]]+""", re.IGNORECASE)
_RECEIVED_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]")
_RECEIVED_FROM_RE = re.compile(r"^\s*from\s+(\S+)", re.IGNORECASE)


@dataclass
class Link:
    url: str
    text: str = ""  # visible text for HTML links, empty for plain-text URLs

    @property
    def host(self) -> str:
        try:
            host = urlsplit(self.url).hostname or ""
        except ValueError:
            return ""
        return host.lower().rstrip(".")


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    payload: bytes = b""


@dataclass
class ReceivedHop:
    raw: str
    helo: str
    ip: str | None


class _HTMLTextExtractor(HTMLParser):
    _SKIP = {"script", "style", "head", "title"}
    _BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "table", "td"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[Link] = []
        self._skip = 0
        self._href: str | None = None
        self._link_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip += 1
        if tag in self._BLOCK:
            self.parts.append("\n")
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if href.lower().startswith(("http://", "https://")):
                self._href = href.strip()
                self._link_text = []

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append(Link(self._href, " ".join("".join(self._link_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._link_text.append(data)

    def text(self) -> str:
        text = "".join(self.parts)
        text = re.sub(r"[ \t\r\f\v]+", " ", text)
        text = re.sub(r"\n\s*\n+", "\n\n", text)
        return text.strip()


def html_to_text(html: str) -> tuple[str, list[Link]]:
    parser = _HTMLTextExtractor()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed HTML must never break evaluation
        pass
    return parser.text(), parser.links


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


@dataclass
class ParsedMessage:
    raw: bytes
    msg: EmailMessage
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to: list[str] = field(default_factory=list)
    return_path: str = ""
    subject: str = ""
    message_id: str = ""
    text: str = ""
    html: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    received: list[ReceivedHop] = field(default_factory=list)

    def header(self, name: str) -> str:
        value = self.msg.get(name)
        return "" if value is None else str(value)

    def headers(self, name: str) -> list[str]:
        return [str(v) for v in (self.msg.get_all(name) or [])]

    def fingerprint(self) -> str:
        """Identifies this delivered copy: every delivery adds its own Received lines (time, queue ID),
        moving a mail between folders keeps them. Empty if there are none."""
        received = self.headers("Received")
        if not received:
            return ""
        parts = [" ".join(v.split()) for v in (*received, self.message_id, self.header("Date"))]
        return hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:32]

    def first_external_hop(self, trusted_networks: list[str] | None = None) -> ReceivedHop | None:
        """First Received hop (top-down) with a public IP outside trusted networks."""
        nets = []
        for n in trusted_networks or []:
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                continue
        for hop in self.received:
            if not hop.ip or not _is_public_ip(hop.ip):
                continue
            ip = ipaddress.ip_address(hop.ip)
            if any(ip in n for n in nets):
                continue
            return hop
        return None

    @property
    def body_text(self) -> str:
        """Plain text body; falls back to text extracted from HTML."""
        if self.text.strip():
            return self.text
        return html_to_text(self.html)[0] if self.html else ""


def _addr_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(".>")


def _safe_get_content(part) -> str:
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
        return content
    except Exception:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")


def parse_message(raw: bytes) -> ParsedMessage:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    pm = ParsedMessage(raw=raw, msg=msg)  # type: ignore[arg-type]

    try:
        from_header = str(msg.get("From", ""))
    except Exception:
        from_header = ""
    name, addr = email.utils.parseaddr(from_header)
    pm.from_name = name.strip()
    pm.from_addr = addr.strip().lower()
    pm.from_domain = _addr_domain(pm.from_addr)

    try:
        pm.reply_to = [a.lower() for _, a in email.utils.getaddresses(msg.get_all("Reply-To") or []) if a]
    except Exception:
        pm.reply_to = []
    rp = str(msg.get("Return-Path", "") or "")
    pm.return_path = email.utils.parseaddr(rp)[1].lower()
    try:
        pm.subject = str(msg.get("Subject", "") or "")
    except Exception:
        pm.subject = ""
    pm.message_id = str(msg.get("Message-ID", "") or "").strip()

    for value in msg.get_all("Received") or []:
        text = " ".join(str(value).split())
        helo_m = _RECEIVED_FROM_RE.match(text)
        ip = None
        # only consider the "from" clause (before " by ")
        from_part = text.split(" by ", 1)[0]
        for cand in _RECEIVED_IP_RE.findall(from_part):
            try:
                ipaddress.ip_address(cand)
                ip = cand
                break
            except ValueError:
                continue
        pm.received.append(ReceivedHop(raw=text, helo=helo_m.group(1) if helo_m else "", ip=ip))

    texts, htmls = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            pm.attachments.append(Attachment(
                filename=filename or "", content_type=ctype, size=len(payload), payload=payload,
            ))
            continue
        if ctype == "text/plain":
            texts.append(_safe_get_content(part))
        elif ctype == "text/html":
            htmls.append(_safe_get_content(part))
        elif ctype.startswith(("application/", "image/", "audio/", "video/")):
            payload = part.get_payload(decode=True) or b""
            pm.attachments.append(Attachment(filename="", content_type=ctype, size=len(payload),
                                             payload=payload))

    pm.text = "\n".join(texts)
    pm.html = "\n".join(htmls)

    seen: set[str] = set()
    if pm.html:
        _, html_links = html_to_text(pm.html)
        for link in html_links:
            pm.links.append(link)
            seen.add(link.url)
    for url in _URL_RE.findall(pm.text):
        url = url.rstrip(".,;:!?")
        if url not in seen:
            pm.links.append(Link(url))
            seen.add(url)
    return pm
