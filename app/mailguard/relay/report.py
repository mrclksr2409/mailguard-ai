"""Periodic quarantine report by e-mail.

Contains only metadata (sender, subject, score, short reasons) - never the
content of the held mails, and links are not made clickable except the
release link pointing to the local dashboard.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from mailguard.config import parse_schedule
from mailguard.engine import VERDICT_LABELS
from mailguard.relay.quarantine import reinject

log = logging.getLogger(__name__)

KV_LAST = "relay:report_last"


def last_slot(schedule: str, now: datetime) -> datetime | None:
    """Most recent scheduled time <= now (local time), None for 'off'."""
    parsed = parse_schedule(schedule)
    if parsed is None or parsed[0] == "off":
        return None
    kind, day, hour, minute = parsed
    slot = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if kind == "daily":
        return slot if slot <= now else slot - timedelta(days=1)
    back = (now.weekday() - day) % 7
    slot -= timedelta(days=back)
    return slot if slot <= now else slot - timedelta(days=7)


def is_due(schedule: str, last_sent: str, now: datetime) -> bool:
    slot = last_slot(schedule, now)
    if slot is None:
        return False
    if not last_sent:
        return True
    try:
        last = datetime.fromisoformat(last_sent)
    except ValueError:
        return True
    return last < slot


def build_reports(rows, cfg) -> list[tuple[str, str, str, list[int]]]:
    """[(to, subject, text, ids)] for the given quarantine rows."""
    relay = cfg.relay
    groups: dict[str, list] = {}
    admins = [a for a in relay.report_to if a != "recipients"]
    for row in rows:
        targets = set(admins)
        if "recipients" in relay.report_to:
            targets |= set(json.loads(row["recipients"]))
        for t in targets:
            groups.setdefault(t.lower(), []).append(row)
    out = []
    for to, items in sorted(groups.items()):
        n = len(items)
        subject = f"Quarantänebericht: {n} zurückgehaltene Mail{'s' if n != 1 else ''}"
        lines = [
            f"mailguard hat seit dem letzten Bericht {n} Mail{'s' if n != 1 else ''} "
            f"an {'deine Domains' if to in admins else to} zurückgehalten.",
            "Ist eine erwünschte Mail dabei, kannst du sie über den Link freigeben – sie wird dann",
            "ganz normal zugestellt und mailguard lernt daraus.",
            "",
        ]
        for row in items:
            lines += [
                "-" * 70,
                f"Von:      {_safe(row['from_addr'] or row['envelope_from'] or '(unbekannt)')}",
                f"An:       {', '.join(json.loads(row['recipients']))}",
                f"Betreff:  {_safe(row['subject'] or '(ohne Betreff)')}",
                f"Datum:    {row['created_at'][:16].replace('T', ' ')} UTC",
                f"Ergebnis: {VERDICT_LABELS.get(row['verdict'], row['verdict'])} (Score {row['score']:g})",
            ]
            for r in top_reasons(json.loads(row["reasons"])):
                lines.append(f"          - {_safe(r)}")
            if relay.web_url:
                lines.append(f"Freigeben: {relay.web_url}/q/{row['id']}/{row['token']}")
        lines += [
            "-" * 70,
            "",
            f"Zurückgehaltene Mails werden nach {relay.quarantine_days} Tagen automatisch gelöscht.",
        ]
        if relay.web_url:
            lines.append(f"Alle Mails in der Quarantäne: {relay.web_url}/quarantine")
            lines.append("(Die Links funktionieren nur im lokalen Netz bzw. per VPN.)")
        out.append((to, subject, "\n".join(lines) + "\n", [r["id"] for r in items]))
    return out


_POINTS_RE = re.compile(r"\(([+-]?\d+(?:\.\d+)?)\)$")


def top_reasons(reasons: list[str], n: int = 3) -> list[str]:
    """The reasons that added the most points."""
    scored = []
    for r in reasons:
        m = _POINTS_RE.search(r)
        if m and float(m.group(1)) > 0:
            scored.append((float(m.group(1)), r))
    return [r for _, r in sorted(scored, key=lambda x: -x[0])[:n]]


def _safe(text: str) -> str:
    """Defuse anything that a mail client would turn into a link."""
    text = " ".join(str(text).split())[:150]
    return text.replace("http://", "hxxp://").replace("https://", "hxxps://").replace("www.", "www[.]")


def send_report(cfg, to: str, subject: str, text: str, notify=None) -> None:
    relay = cfg.relay
    sender = relay.report_from or f"postmaster@{relay.hostname or 'localhost'}"
    msg = EmailMessage()
    msg["From"] = f"mailguard <{sender}>"
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=relay.hostname or None)
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    raw = msg.as_bytes()
    domain = to.rsplit("@", 1)[-1]
    own = cfg.domain(domain) is not None
    if not own and notify is not None and notify.smtp_host:
        # external address: better via the configured SMTP account than directly from this IP
        import smtplib
        import ssl
        ctx = ssl.create_default_context()
        cls = smtplib.SMTP_SSL if notify.smtp_port == 465 else smtplib.SMTP
        kwargs = {"context": ctx} if notify.smtp_port == 465 else {}
        with cls(notify.smtp_host, notify.smtp_port, timeout=30, **kwargs) as s:
            if notify.smtp_port != 465 and notify.smtp_starttls:
                s.starttls(context=ctx)
            if notify.smtp_username:
                s.login(notify.smtp_username, notify.smtp_password)
            s.sendmail(notify.mail_from or sender, [to], raw)
        return
    reinject(relay.reinject_port, "", [to], raw)


def run_reports(db, cfg, now: datetime | None = None, force: bool = False) -> int:
    """Send due reports. Returns the number of report mails sent."""
    now = now or datetime.now()
    if not force and not is_due(cfg.relay.report_schedule, db.kv_get(KV_LAST), now):
        return 0
    rows = db.quarantine_unreported()
    sent = 0
    failed = False
    for to, subject, text, ids in build_reports(rows, cfg):
        try:
            send_report(cfg, to, subject, text, cfg.notify)
            sent += 1
        except Exception as exc:
            failed = True
            log.warning("Quarantänebericht an %s nicht versendet: %s", to, exc)
    if rows and not failed:
        db.quarantine_mark_reported([r["id"] for r in rows])
    if not failed:
        db.kv_set(KV_LAST, now.isoformat(timespec="seconds"))
    if sent:
        log.info("Quarantänebericht versendet: %d Mail(s) über %d Eintrag/Einträge", sent, len(rows))
    return sent
