"""DNSBL/URIBL: sender IP and link domains against configurable block lists.

Note: Spamhaus refuses queries via large public resolvers (1.1.1.1, 8.8.8.8, ...)
and answers with 127.255.255.x. Such answers are treated as "not listed" and
logged once as a warning.
"""

from __future__ import annotations

import ipaddress
import logging

from mailguard.checks import CheckContext, CheckResult, org_domain
from mailguard.dnsutil import reverse_ip

NAME = "dnsbl"
log = logging.getLogger(__name__)

_warned: set[str] = set()
MAX_URI_LOOKUPS = 10


def _listed(answers: list[str] | None, zone: str) -> bool:
    if not answers:
        return False
    hits = []
    for a in answers:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if str(ip).startswith("127.255.255.") or (str(ip).startswith("127.0.1.") and str(ip).endswith(".255")):
            if zone not in _warned:
                _warned.add(zone)
                log.warning("DNSBL %s verweigert die Abfrage (%s) – öffentlicher Resolver? "
                            "Eigenen Resolver oder Spamhaus-DQS-Key nutzen.", zone, ip)
            continue
        if str(ip).startswith("127."):
            hits.append(a)
    return bool(hits)


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    cfg = ctx.config.checks

    hop = msg.first_external_hop(cfg.trusted_networks)
    if hop and hop.ip and cfg.dnsbl_lists:
        rev = reverse_ip(hop.ip)
        hits = [zone for zone in cfg.dnsbl_lists if _listed(ctx.dns.a(f"{rev}.{zone}"), zone)]
        for zone in hits:
            res.add(4.0, f"Absender-IP {hop.ip} gelistet auf {zone}")

    if cfg.uribl_lists:
        domains = []
        for link in msg.links:
            host = link.host
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            d = org_domain(host)
            if d and d not in domains:
                domains.append(d)
        domains = domains[:MAX_URI_LOOKUPS]
        total = 0.0
        for d in domains:
            for zone in cfg.uribl_lists:
                if _listed(ctx.dns.a(f"{d}.{zone}"), zone):
                    if total < 8.0:
                        res.add(4.0, f"Link-Domain {d} gelistet auf {zone}")
                        total += 4.0
                    break
    return res
