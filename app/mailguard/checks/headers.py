"""Header anomalies: Reply-To/Return-Path mismatch, display name spoofing, Message-ID, Date."""

from __future__ import annotations

import email.utils
import re
from datetime import datetime, timedelta, timezone

from mailguard.checks import TAG_PHISHING, CheckContext, CheckResult, domain_of, org_domain

NAME = "headers"

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "yahoo.de", "gmx.de", "gmx.net", "web.de", "t-online.de", "aol.com", "icloud.com",
    "mail.ru", "yandex.ru", "proton.me", "protonmail.com", "freenet.de", "mail.com",
}
SUSPICIOUS_MAILERS = ("phpmailer", "atomic mail sender", "sendblaster", "mass mailer",
                      "outlook express", "emailer pro", "turbo-mailer", "ultimate mailer")
_EMAIL_IN_NAME_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    cfg = ctx.config.checks
    from_dom = msg.from_domain
    protected = {org_domain(d) for d in cfg.protected_domains}

    if not msg.from_addr:
        res.add(3.0, "From-Header fehlt oder ist ungültig")
    else:
        # Reply-To pointing elsewhere
        for rt in msg.reply_to:
            rt_dom = domain_of(rt)
            if rt_dom and org_domain(rt_dom) != org_domain(from_dom):
                if rt_dom in FREEMAIL and from_dom not in FREEMAIL:
                    res.add(2.5, f"Reply-To zeigt auf Freemailer {rt_dom}", TAG_PHISHING)
                else:
                    res.add(1.5, f"Reply-To-Domain {rt_dom} weicht von From-Domain {from_dom} ab")
                break

        rp_dom = domain_of(msg.return_path)
        if rp_dom and org_domain(rp_dom) != org_domain(from_dom):
            res.add(0.5, f"Return-Path-Domain {rp_dom} weicht von From ab")

        # Display name spoofing
        name = msg.from_name
        if name:
            m = _EMAIL_IN_NAME_RE.search(name)
            if m and org_domain(m.group(1).lower()) != org_domain(from_dom):
                res.add(3.0, f"Anzeigename enthält fremde Adresse ({m.group(1)})", TAG_PHISHING)
            if org_domain(from_dom) not in protected:
                lname = name.lower()
                for pname in cfg.protected_names:
                    if pname and pname.lower() in lname:
                        res.add(4.0, f"Anzeigename '{name}' imitiert geschützten Namen, "
                                     f"Absender ist aber {from_dom}", TAG_PHISHING)
                        break
                for pdom in protected:
                    if pdom and pdom in lname:
                        res.add(3.0, f"Anzeigename nennt {pdom}, Absender ist {from_dom}", TAG_PHISHING)
                        break

    # Message-ID
    mid = msg.message_id
    if not mid:
        res.add(1.5, "Message-ID fehlt")
    elif not re.fullmatch(r"<[^<>@\s]+@[^<>@\s]+>", mid):
        res.add(1.0, "Message-ID hat ungewöhnliches Format")

    # Date
    date_hdr = msg.header("Date")
    if not date_hdr:
        res.add(1.0, "Date-Header fehlt")
    else:
        try:
            dt = email.utils.parsedate_to_datetime(date_hdr)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            if dt > now + timedelta(days=1):
                res.add(2.0, "Date liegt in der Zukunft")
            elif dt < now - timedelta(days=365 * 5):
                res.add(1.0, "Date liegt mehr als 5 Jahre zurück")
        except (TypeError, ValueError, IndexError):
            res.add(1.0, "Date-Header nicht lesbar")

    mailer = (msg.header("X-Mailer") or msg.header("User-Agent")).lower()
    if mailer and any(s in mailer for s in SUSPICIOUS_MAILERS):
        res.add(1.0, f"Verdächtiger Mailer: {mailer[:60]}")

    if not msg.header("To") and not msg.header("Cc"):
        res.add(0.5, "Kein To/Cc-Header (nur Bcc)")
    return res
