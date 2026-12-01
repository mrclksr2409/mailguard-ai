"""Learning by forwarding: spam@<hostname> / kein-spam@<hostname>.

The user forwards a mail that mailguard judged wrongly to one of the learn
addresses. They live under the relay hostname (not the user's domain), so the
mailbox provider routes them via DNS to us instead of delivering locally.

* Forwarded as attachment (message/rfc822): exact – the original Message-ID
  finds the relay decision and its stored word hashes. Several mails can be
  attached to one forward; each is learned.
* Forwarded inline: the original sender and subject are read from the quoted
  header block and matched against recent relay decisions.

Only senders of the relay's own domains (or [relay] learn_senders) whose mail
passes DMARC, or aligned SPF/DKIM, may train – otherwise anybody could teach
the filter that their spam is fine. Learn mails are never delivered.
"""

from __future__ import annotations

import email.policy
import email.utils
import logging
import re
from dataclasses import dataclass

from mailguard.message import parse_message

log = logging.getLogger("mailguard.relay")

LABELS = {"spam": "Spam", "ham": "kein Spam"}

_FROM_RE = re.compile(r"^[ \t>*]*(?:from|von|de|da)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SUBJ_RE = re.compile(r"^[ \t>*]*(?:subject|betreff|objet|oggetto)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_FWD_MARK = re.compile(r"(forwarded message|weitergeleitete nachricht|original message|ursprüngliche nachricht|"
                       r"originalnachricht|begin forwarded message|anfang der weitergeleiteten)", re.IGNORECASE)
_ADDR_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@dataclass
class Original:
    msg: object | None = None     # ParsedMessage of an attached original
    message_id: str = ""
    from_addr: str = ""
    subject: str | None = None


def _domain_matches(domain: str, allowed: str) -> bool:
    domain, allowed = domain.lower(), allowed.lower().lstrip("@")
    return domain == allowed or domain.endswith("." + allowed)


def sender_allowed(relay, domains: list[str], msg, envelope_from: str, state: dict) -> tuple[bool, str]:
    """May this forwarder train the filter? (own domain / learn_senders, and authenticated)"""
    sender = (msg.from_addr or "").lower()
    dom = msg.from_domain or ""
    if not sender:
        return False, "kein Absender"
    listed = [x for x in relay.learn_senders if "@" in x.lstrip("@")]
    listed_domains = [x for x in relay.learn_senders if "@" not in x.lstrip("@")]
    if not (sender in listed or any(_domain_matches(dom, d) for d in [*domains, *listed_domains])):
        return False, f"{sender} gehört nicht zu den Relay-Domains (oder [relay] learn_senders)"
    dmarc = (state.get("dmarc") or {}).get("result")
    if dmarc == "pass":
        return True, "DMARC pass"
    if dmarc == "fail":
        return False, f"DMARC fail für {dom}"
    spf = state.get("spf") or {}
    if spf.get("result") == "pass" and _domain_matches(spf.get("domain") or "", dom):
        return True, "SPF pass"
    for d in state.get("dkim") or []:
        if d.get("result") == "pass" and _domain_matches(d.get("domain") or "", dom):
            return True, "DKIM pass"
    return False, f"Absender {sender} nicht bestätigt (weder DMARC, SPF noch DKIM pass)"


MAX_ATTACHED = 100   # mails per learn mail – more is surely a mistake


def _rfc822_parts(part):
    """Attached mails of the forward itself – not the mails quoted inside those attachments."""
    if part.get_content_type() == "message/rfc822":
        yield part
        return
    if part.is_multipart():
        for sub in part.get_payload() or []:
            yield from _rfc822_parts(sub)


def find_originals(msg) -> list[Original]:
    """All forwarded mails: every message/rfc822 attachment, else the one quoted inline."""
    out: list[Original] = []
    for part in _rfc822_parts(msg.msg):
        payload = part.get_payload()
        inner = payload[0] if isinstance(payload, list) and payload else None
        if inner is None:
            continue
        om = parse_message(inner.as_bytes(policy=email.policy.SMTP))
        out.append(Original(msg=om, message_id=om.message_id, from_addr=om.from_addr, subject=om.subject))
        if len(out) >= MAX_ATTACHED:
            break
    return out or [_inline_original(msg)]


def find_original(msg) -> Original:
    """The (first) forwarded mail."""
    return find_originals(msg)[0]


def _inline_original(msg) -> Original:
    """Sender and subject from the quoted header block of an inline forward."""
    text = msg.body_text or ""
    mark = _FWD_MARK.search(text)
    block = text[mark.start():] if mark else text
    m = _FROM_RE.search(block)
    addr = ""
    if m:
        name, parsed = email.utils.parseaddr(m.group(1).strip())
        found = _ADDR_RE.search(parsed or m.group(1))
        addr = found.group(0).lower() if found else ""
    s = _SUBJ_RE.search(block)
    subject = s.group(1).strip() if s else (msg.subject or "")
    return Original(from_addr=addr, subject=subject)


def handle(rt, msg, envelope_from: str, labels: list[str], state: dict) -> str:
    """Learn from one forwarded mail. Returns a short description for the log."""
    from mailguard.learning import Learner
    cfg = rt.config
    label = labels[0]
    if len(set(labels)) > 1:
        return "an spam- und kein-spam-Adresse zugleich – ignoriert"
    ok, why = sender_allowed(cfg.relay, [d.name for d in cfg.domains], msg, envelope_from, state)
    if not ok:
        return f"nicht gelernt: {why}"
    learner: Learner | None = rt.services.learner
    if learner is None:
        return "nicht gelernt: Lernen ist ausgeschaltet ([learning])"
    originals = find_originals(msg)
    results = [_learn_one(rt, learner, msg, orig, label) for orig in originals]
    if len(results) == 1:
        r = results[0]
        if r is None:
            return ("nicht gelernt: Original nicht erkannt – bitte als Anlage weiterleiten "
                    "(„Als Anhang weiterleiten“)")
        address, how, extra = r
        return f"gelernt als {LABELS[label]}: {address} ({how}, {why}){extra}"
    done = [r for r in results if r is not None]
    out = f"gelernt als {LABELS[label]}: {len(done)} von {len(results)} Mails ({why})"
    if done:
        out += ": " + "; ".join(f"{a} ({h}){x}" for a, h, x in done)
    if len(done) < len(results):
        out += f" – {len(results) - len(done)} nicht erkannt"
    return out


def _learn_one(rt, learner, msg, orig: Original, label: str) -> tuple[str, str, str] | None:
    """Learn one forwarded mail: (address, how, extra), or None if it cannot be identified."""
    row = rt.services.db.find_relay_message(message_id=orig.message_id, from_addr=orig.from_addr,
                                            subject=orig.subject)
    item = learner.item(row["mailbox"], row["message_id"] or "") if row is not None else None
    mailbox = row["mailbox"] if row is not None else f"relay:{msg.from_domain}"
    address = (row["from_addr"] if row is not None else "") or orig.from_addr
    if item is None and orig.msg is None and not address:
        return None
    res = learner.feedback(mailbox, label, item=item, msg=orig.msg, address=address)
    how = "Original-Bewertung" if item else ("angehängte Mail" if orig.msg is not None else "nur Absender")
    extra = " – Absender auf die Allowlist gesetzt" if res.get("allowlisted") else ""
    return address or "?", how, extra
