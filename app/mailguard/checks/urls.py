"""URL analysis: link text vs. target, shorteners, IP targets, very young domains."""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from mailguard.checks import TAG_PHISHING, CheckContext, CheckResult, org_domain

NAME = "urls"
log = logging.getLogger(__name__)

DEFAULT_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "v.gd", "shorte.st", "bl.ink",
]
_DOMAIN_IN_TEXT_RE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.IGNORECASE)
MAX_RDAP_LOOKUPS = 3


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _domain_age_days(domain: str, ctx: CheckContext) -> int | None:
    client = ctx.http_client
    if client is None:
        return None
    try:
        r = client.get(f"https://rdap.org/domain/{domain}", timeout=5.0, follow_redirects=True)
        if r.status_code != 200:
            return None
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - dt).days
    except Exception as exc:
        log.debug("RDAP für %s fehlgeschlagen: %s", domain, exc)
    return None


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    cfg = ctx.config.checks
    shorteners = set(cfg.url_shorteners or DEFAULT_SHORTENERS)
    mismatch = short = ip_hits = userinfo = 0
    domains: list[str] = []

    for link in msg.links:
        host = link.host
        if not host:
            continue
        try:
            netloc = urlsplit(link.url).netloc
        except ValueError:
            netloc = ""
        if "@" in netloc and userinfo == 0:
            res.add(2.0, f"URL mit Benutzerangabe (Verschleierung): {netloc[:60]}", TAG_PHISHING)
            userinfo += 1
        if _is_ip(host):
            if ip_hits < 2:
                res.add(2.0, f"Link auf IP-Adresse {host}")
            ip_hits += 1
            continue
        if host in shorteners or org_domain(host) in shorteners:
            if short < 2:
                res.add(1.0, f"URL-Shortener {host}")
            short += 1
        if link.text:
            m = _DOMAIN_IN_TEXT_RE.search(link.text.strip())
            if m and " " not in link.text.strip():
                shown = m.group(1).lower()
                if org_domain(shown) != org_domain(host) and mismatch < 2:
                    res.add(2.0, f"Linktext zeigt {shown}, Ziel ist {host}", TAG_PHISHING)
                    mismatch += 1
        d = org_domain(host)
        if d not in domains:
            domains.append(d)

    if cfg.rdap_young_domain_days > 0:
        for d in domains[:MAX_RDAP_LOOKUPS]:
            age = _domain_age_days(d, ctx)
            if age is not None and age < cfg.rdap_young_domain_days:
                res.add(2.0, f"Link-Domain {d} ist erst {age} Tage alt")
                break
    return res
