"""Diagnostics for the relay mode: DNS (MX, A, PTR) and delivery targets."""

from __future__ import annotations

import smtplib
import socket
import ssl
from dataclasses import dataclass
from typing import Callable

import dns.exception
import dns.resolver
import dns.reversename


@dataclass
class Finding:
    ok: bool | None      # True = ok, False = problem, None = hint
    text: str


def public_ip(timeout: float = 5.0) -> str | None:
    """Our public IPv4 as seen from outside (OpenDNS 'myip' trick, no HTTP service involved)."""
    try:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = ["208.67.222.222", "208.67.220.220"]
        r.lifetime = timeout
        return str(r.resolve("myip.opendns.com", "A")[0])
    except Exception:
        return None


def _resolver(cfg) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    if cfg.general.dns_servers:
        r.nameservers = cfg.general.dns_servers
    r.lifetime = max(3.0, cfg.general.dns_timeout)
    return r


def check_dns(cfg, domain: str, my_ip: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    host = cfg.relay.hostname
    res = _resolver(cfg)
    if not host:
        return [Finding(False, "[relay] hostname ist nicht gesetzt")]
    try:
        mx = sorted((r.preference, str(r.exchange).rstrip(".").lower()) for r in res.resolve(domain, "MX"))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        mx = []
    except dns.exception.DNSException as exc:
        return [Finding(False, f"MX-Abfrage für {domain} fehlgeschlagen: {exc}")]
    if not mx:
        out.append(Finding(False, f"{domain} hat keinen MX-Record – eintragen: {domain}. MX 10 {host}."))
    else:
        names = ", ".join(f"{n} ({p})" for p, n in mx)
        if mx[0][1] == host:
            others = [n for p, n in mx if n != host and p <= mx[0][0]]
            out.append(Finding(True, f"MX von {domain}: {names}"))
            if others:
                out.append(Finding(None, f"Weitere MX mit gleicher Priorität ({', '.join(others)}) umgehen den Filter"))
        elif any(n == host for _, n in mx):
            out.append(Finding(None, f"MX von {domain}: {names} – {host} ist nicht der bevorzugte MX, "
                                     "Mails gehen zuerst an andere Server"))
        else:
            out.append(Finding(False, f"MX von {domain} zeigt nicht auf {host}: {names}"))
    try:
        addrs = sorted({str(r) for r in res.resolve(host, "A")})
    except dns.exception.DNSException:
        addrs = []
    if not addrs:
        out.append(Finding(False, f"{host} hat keinen A-Record"))
    else:
        out.append(Finding(True, f"{host} → {', '.join(addrs)}"))
        my_ip = my_ip if my_ip is not None else public_ip()
        if my_ip:
            if my_ip in addrs:
                out.append(Finding(True, f"Öffentliche IP dieses Anschlusses ({my_ip}) passt"))
            else:
                out.append(Finding(False, f"Öffentliche IP dieses Anschlusses ist {my_ip}, {host} zeigt aber auf "
                                          f"{', '.join(addrs)}"))
        try:
            ptr = str(res.resolve(dns.reversename.from_address(addrs[0]), "PTR")[0]).rstrip(".").lower()
            if ptr == host:
                out.append(Finding(True, f"Reverse-DNS {addrs[0]} → {ptr}"))
            else:
                out.append(Finding(None, f"Reverse-DNS {addrs[0]} → {ptr} (für eingehende Mails unkritisch)"))
        except dns.exception.DNSException:
            out.append(Finding(None, f"Kein Reverse-DNS für {addrs[0]} (für eingehende Mails unkritisch)"))
    out.append(Finding(None, "Ob Port 25 von außen erreichbar ist, lässt sich nur von außen prüfen, "
                             f"z. B. mit: swaks --to test@{domain} --server {host}"))
    return out


def _lan_ip() -> str | None:
    """The address of the interface that carries outgoing traffic (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
    except OSError:
        return None


def _can_connect(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_listener(cfg, lan_ip: Callable[[], str | None] = _lan_ip,
                   can_connect: Callable[[str, int], bool] = _can_connect) -> list[Finding]:
    """Is Postfix reachable on the network interface, not only on 127.0.0.1?"""
    relay = cfg.relay
    if not relay.enabled:
        return [Finding(None, "Relay ist ausgeschaltet – Postfix nimmt nur lokal Mails an")]
    ip = lan_ip()
    if not ip or ip.startswith("127."):
        return [Finding(None, "Netzwerkadresse dieses Containers nicht ermittelbar – Port-Test übersprungen")]
    if can_connect(ip, relay.port):
        return [Finding(True, f"Postfix nimmt auf {ip}:{relay.port} Verbindungen an")]
    if can_connect("127.0.0.1", relay.port):
        return [Finding(False, f"Postfix lauscht nur auf 127.0.0.1:{relay.port}, nicht auf {ip} – "
                               "von außen nicht erreichbar. Abhilfe: systemctl restart postfix")]
    return [Finding(False, f"Postfix nimmt auf Port {relay.port} keine Verbindungen an – läuft Postfix? "
                           "(systemctl status postfix)")]


_BLOCKLIST_HINTS = ("spamhaus", "blocked using", "blocklist", "blacklist", "dnsbl", "rbl")


def _blocklist_hint(text: str, host: str) -> Finding | None:
    low = text.lower()
    if not any(h in low for h in _BLOCKLIST_HINTS):
        return None
    lookup = ""
    if "spamhaus" in low:
        lookup = " Prüfen und Austragung beantragen: https://check.spamhaus.org (bei PBL: Selbstaustragung für " \
                 "feste IPs)."
    return Finding(None, f"{host} lehnt die IP dieses Anschlusses wegen einer Blockliste ab, nicht den Empfänger."
                         f"{lookup} Dauerhaft hilft ein eigenes Reverse-DNS beim Provider (IP → hostname) oder "
                         "eine Freigabe der IP beim Zielanbieter. Alternativ: Zustellung über Port 587 mit "
                         "Anmeldung (deliver_username) oder delivery = imap.")


def _user_unknown(code: int, text: str) -> bool:
    low = text.lower()
    return code in (550, 551, 553) and ("5.1.1" in low or "user unknown" in low or "unknown user" in low
                                        or "does not exist" in low or "no such user" in low)


def test_smtp_target(dom, timeout: float = 20.0, helo: str | None = None) -> list[Finding]:
    """Probe the delivery target like Postfix would: same HELO name (the relay hostname)."""
    out: list[Finding] = []
    host, port = dom.deliver_host, dom.deliver_port
    probe = dom.recipient_list[0] if dom.recipient_list else f"postmaster@{dom.name}"
    helo = helo or socket.getfqdn()
    try:
        s = smtplib.SMTP(host, port, timeout=timeout)
    except (OSError, smtplib.SMTPException) as exc:
        out = [Finding(False, f"Verbindung zu {host}:{port} fehlgeschlagen: {exc}")]
        hint = _blocklist_hint(str(exc), host)
        return out + [hint] if hint else out
    try:
        code, banner = s.ehlo(helo)
        out.append(Finding(True, f"Verbunden mit {host}:{port}"))
        if s.has_extn("starttls"):
            try:
                s.starttls(context=ssl.create_default_context())
                s.ehlo(helo)
                out.append(Finding(True, "STARTTLS mit gültigem Zertifikat"))
            except ssl.SSLError as exc:
                out.append(Finding(False if dom.deliver_tls == "encrypt" else None,
                                   f"STARTTLS-Zertifikat nicht prüfbar: {exc}"))
                return out
        elif dom.deliver_tls == "encrypt":
            out.append(Finding(False, "Server bietet kein STARTTLS, deliver_tls = encrypt"))
        if dom.deliver_username:
            try:
                s.login(dom.deliver_username, dom.deliver_password)
                out.append(Finding(True, f"Anmeldung als {dom.deliver_username} erfolgreich"))
            except smtplib.SMTPException as exc:
                out.append(Finding(False, f"Anmeldung fehlgeschlagen: {exc}"))
                return out
        s.mail("")
        code, resp = s.rcpt(probe)
        text = resp.decode(errors="replace") if isinstance(resp, bytes) else str(resp)
        if 200 <= code < 300:
            out.append(Finding(True, f"Empfänger {probe} wird angenommen ({code})"))
        elif _user_unknown(code, text) and not dom.recipient_list:
            # the server knows the domain, it only has no postmaster mailbox – delivery works
            out.append(Finding(None, f"Testadresse {probe} gibt es dort nicht ({code}) – der Server nimmt aber "
                                     f"Mails für {dom.name} an. Für einen vollständigen Test eine echte Adresse "
                                     "unter recipient_list eintragen (oder postmaster@ beim Anbieter anlegen)"))
        else:
            out.append(Finding(False, f"Empfänger {probe} abgelehnt: {code} {text}"))
            hint = _blocklist_hint(text, host)
            if hint:
                out.append(hint)
        s.rset()
    except (OSError, smtplib.SMTPException) as exc:
        out.append(Finding(False, f"SMTP-Fehler: {exc}"))
        hint = _blocklist_hint(str(exc), host)
        if hint:
            out.append(hint)
    finally:
        try:
            s.quit()
        except Exception:
            pass
    return out


def check_server(cfg) -> list[Finding]:
    """Checks that concern the relay as a whole: listening on the network, Spamhaus via our DNS."""
    from mailguard.relay.resolver import check_resolvers
    return check_listener(cfg) + check_resolvers(cfg)


def test_imap_targets(cfg, dom) -> list[Finding]:
    from mailguard.collector import connect
    out: list[Finding] = []
    names = sorted(set(dom.mailbox_map.values()) | ({dom.catchall_mailbox} if dom.catchall_mailbox else set()))
    for name in names:
        try:
            mb = cfg.mailbox(name)
        except KeyError:
            out.append(Finding(False, f"Postfach {name} fehlt"))
            continue
        try:
            client = connect(mb, timeout=20)
            client.logout()
            addrs = [a for a, n in dom.mailbox_map.items() if n == name]
            if dom.catchall_mailbox == name:
                addrs.append(f"alle anderen @{dom.name}")
            out.append(Finding(True, f"Postfach {name} ({mb.username}) erreichbar – für {', '.join(addrs)}"))
        except Exception as exc:
            out.append(Finding(False, f"Postfach {name}: Login fehlgeschlagen: {exc}"))
    return out


def test_delivery(cfg, dom) -> list[Finding]:
    if dom.delivery == "imap":
        return test_imap_targets(cfg, dom)
    return test_smtp_target(dom, helo=cfg.relay.hostname or None)
