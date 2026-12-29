"""Own DNS resolver for the relay (unbound on 127.0.0.1).

Spamhaus refuses queries that arrive via large public resolvers (Google, Cloudflare,
many provider and router forwarders) and answers them with 127.255.255.x. Postfix'
postscreen and mailguard's DNSBL check then silently see "not listed" for everything.
A local recursive resolver asks the root servers itself, so Spamhaus sees our own IP.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable

import dns.exception
import dns.resolver

from mailguard.relay.diagnose import Finding

TEST_NAME = "2.0.0.127.zen.spamhaus.org"   # permanent test entry, always listed
RESOLV_CONF = "/etc/resolv.conf"
PVE_IGNORE = "/etc/.pve-ignore.resolv.conf"  # Proxmox leaves resolv.conf alone if this exists
MARKER = "# mailguard: lokaler DNS-Resolver (unbound)"


def system_nameservers(path: str = RESOLV_CONF) -> list[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            return [line.split()[1] for line in fh if line.strip().startswith("nameserver") and len(line.split()) > 1]
    except OSError:
        return []


def spamhaus_status(nameservers: list[str] | None = None, timeout: float = 5.0) -> tuple[bool | None, str]:
    """(True, ...) Spamhaus answers, (False, ...) queries are refused, (None, ...) DNS error."""
    r = dns.resolver.Resolver(configure=nameservers is None)
    if nameservers:
        r.nameservers = nameservers
    r.lifetime = timeout
    try:
        answers = sorted(str(a) for a in r.resolve(TEST_NAME, "A"))
    except dns.resolver.NXDOMAIN:
        return False, "Spamhaus kennt den Testeintrag nicht (NXDOMAIN) – DNS wird umgeschrieben?"
    except dns.exception.DNSException as exc:
        return None, f"DNS-Abfrage fehlgeschlagen: {exc}"
    if any(a.startswith("127.255.255.") for a in answers):
        return False, f"Spamhaus verweigert Abfragen über diesen DNS-Server ({', '.join(answers)})"
    if any(a.startswith("127.0.0.") for a in answers):
        return True, "Spamhaus-Abfragen funktionieren"
    return None, f"Unerwartete Antwort von Spamhaus: {', '.join(answers)}"


def check_resolvers(cfg) -> list[Finding]:
    """Spamhaus reachability for Postfix (system resolver) and mailguard (dns_servers, if set)."""
    out: list[Finding] = []
    sys_ns = system_nameservers()
    ok, text = spamhaus_status(None)
    where = f"System-DNS {', '.join(sys_ns) or '?'} (Postfix/postscreen)"
    if ok:
        out.append(Finding(True, f"{where}: {text}"))
    else:
        out.append(Finding(False if ok is False else None,
                           f"{where}: {text} – Spamhaus-Blocklisten sind damit wirkungslos. "
                           "Abhilfe: mailguard relay setup-dns (eigener Resolver)"))
    own = [ns for ns in (cfg.general.dns_servers or []) if ns not in sys_ns]
    if own:
        ok, text = spamhaus_status(own)
        if not ok:
            out.append(Finding(False if ok is False else None,
                               f"DNS-Server aus [general] dns_servers ({', '.join(own)}, mailguard Stufe 1): {text} "
                               "– dns_servers leeren oder auf 127.0.0.1 setzen"))
    return out


Runner = Callable[..., subprocess.CompletedProcess]


def _run(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)


def setup_local_resolver(run: Runner = _run, resolv_conf: str = RESOLV_CONF, pve_ignore: str = PVE_IGNORE,
                         status: Callable[..., tuple[bool | None, str]] = spamhaus_status,
                         wait: float = 15.0, install: bool = True) -> list[Finding]:
    """Install unbound and point the system at it – but only once it demonstrably works.
    install=False (the resolv.conf guard): never install anything, only repair resolv.conf."""
    out: list[Finding] = []
    etc = os.path.dirname(resolv_conf) or "/"
    if system_nameservers(resolv_conf) == ["127.0.0.1"] and status(["127.0.0.1"])[0]:
        return [Finding(True, "Lokaler DNS-Resolver aktiv, Spamhaus-Abfragen funktionieren"), *pin_dhcp(etc)]
    if not shutil.which("unbound"):
        if not install:
            return [Finding(None, "unbound ist nicht installiert – resolv.conf bleibt unverändert")]
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        r = run(["apt-get", "install", "-y", "-q", "unbound"], env=env)
        if r.returncode != 0:                # stale package lists are the usual reason
            run(["apt-get", "update", "-q"], env=env)
            r = run(["apt-get", "install", "-y", "-q", "unbound"], env=env)
        if r.returncode != 0:
            return [Finding(False, f"unbound konnte nicht installiert werden: {(r.stderr or r.stdout).strip()[-300:]}")]
    if install:
        run(["systemctl", "enable", "unbound"])
        run(["systemctl", "restart", "unbound"])
    deadline = time.monotonic() + wait
    ok, text = status(["127.0.0.1"])
    while not ok and time.monotonic() < deadline:
        time.sleep(1)
        ok, text = status(["127.0.0.1"])
    if not ok:
        return [Finding(False, f"unbound auf 127.0.0.1 antwortet nicht wie erwartet ({text}) – "
                               "DNS-Einstellungen bleiben unverändert")]
    out.append(Finding(True, "unbound läuft, Spamhaus-Abfragen über 127.0.0.1 funktionieren"))

    if os.path.islink(resolv_conf):
        out.append(Finding(None, f"{resolv_conf} wird von einem anderen Dienst verwaltet (Symlink) – dort "
                                 "127.0.0.1 als DNS-Server eintragen, z. B. in Proxmox unter Container → DNS"))
        return out
    try:
        with open(resolv_conf, encoding="utf-8") as fh:
            old = fh.read()
    except OSError:
        old = ""
    keep = [line for line in old.splitlines() if line.strip().startswith(("search", "domain", "options"))]
    overwritten = bool(old) and not old.startswith(MARKER) and os.path.exists(resolv_conf + ".mailguard-bak")
    if old and not old.startswith(MARKER):
        shutil.copyfile(resolv_conf, resolv_conf + ".mailguard-bak")
    if overwritten:
        was = ", ".join(line.split()[1] for line in old.splitlines()
                        if line.strip().startswith("nameserver") and len(line.split()) > 1) or "?"
        out.append(Finding(None, f"{resolv_conf} war von außen überschrieben worden (nameserver {was}) – "
                                 "wird wieder auf 127.0.0.1 gesetzt"))
    with open(resolv_conf, "w", encoding="utf-8") as fh:
        fh.write("\n".join([MARKER, "nameserver 127.0.0.1", *keep]) + "\n")
    try:
        open(pve_ignore, "a").close()
    except OSError:
        pass
    out.append(Finding(True, f"{resolv_conf} zeigt auf 127.0.0.1 (Sicherung: {resolv_conf}.mailguard-bak)"))
    out += pin_dhcp(etc)
    # Postfix daemons read resolv.conf at start
    run(["systemctl", "try-restart", "postfix"])
    return out


def dns_answers(nameservers: list[str], timeout: float = 4.0) -> bool:
    """Do these DNS servers resolve anything at all?"""
    if not nameservers:
        return False
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = nameservers
    r.lifetime = timeout
    try:
        return bool(list(r.resolve("org.", "NS")))
    except (dns.exception.DNSException, OSError):
        return False


@dataclass
class Healed:
    findings: list[Finding] = field(default_factory=list)
    changed: bool = False                    # resolv.conf points somewhere else now
    repairs: list[str] = field(default_factory=list)
    missing: bool = False                    # unbound is not installed


def heal_resolver(run: Runner = _run, resolv_conf: str = RESOLV_CONF, pve_ignore: str = PVE_IGNORE,
                  status: Callable[..., tuple[bool | None, str]] = spamhaus_status,
                  answers: Callable[[list[str]], bool] = dns_answers, wait: float = 15.0) -> Healed:
    """Keep name resolution alive: restart a dead unbound, put 127.0.0.1 back into resolv.conf, and
    if unbound stays dead use the previous DNS servers until it works again. Without any DNS the
    relay could neither check nor deliver a single mail."""
    out = Healed()
    if not shutil.which("unbound"):
        out.missing = True
        return out
    local = ["127.0.0.1"]
    before = system_nameservers(resolv_conf)

    def alive() -> bool:
        return bool(status(local)[0]) or answers(local)

    ok, text = status(local)
    if ok is None and not answers(local):
        run(["systemctl", "reset-failed", "unbound"])
        run(["systemctl", "restart", "unbound"])
        deadline = time.monotonic() + wait
        while not (up := alive()) and time.monotonic() < deadline:
            time.sleep(1)
        if up:
            out.repairs.append("DNS-Resolver unbound antwortete nicht und wurde neu gestartet")
            ok, text = status(local)
        else:
            old = [ns for ns in system_nameservers(resolv_conf + ".mailguard-bak") if not ns.startswith("127.")]
            if before != local:
                out.findings.append(Finding(False, "Der lokale DNS-Resolver (unbound) antwortet nicht – DNS läuft "
                                                   f"übergangsweise über {', '.join(before) or '?'}, "
                                                   "Spamhaus-Blocklisten können wirkungslos sein"))
            elif not os.path.islink(resolv_conf) and answers(old):
                shutil.copyfile(resolv_conf + ".mailguard-bak", resolv_conf)
                out.changed = True
                out.repairs.append(f"unbound antwortet nicht – DNS übergangsweise auf {', '.join(old)} umgestellt")
                out.findings.append(Finding(False, "Der lokale DNS-Resolver (unbound) startet nicht – Details: "
                                                   "journalctl -u unbound -n 50"))
            else:
                out.findings.append(Finding(False, "Keine Namensauflösung möglich (Internetverbindung prüfen)"))
            return out
    if ok and before != local:
        out.findings += setup_local_resolver(run, resolv_conf, pve_ignore, status, wait=0, install=False)
        if system_nameservers(resolv_conf) == local:
            out.changed = True
            out.repairs.append(f"/etc/resolv.conf stand auf {', '.join(before) or 'keinem Server'} – wieder auf den "
                               "lokalen DNS-Resolver gesetzt")
    elif ok:
        out.findings.append(Finding(True, "Lokaler DNS-Resolver aktiv, Spamhaus-Abfragen funktionieren"))
    else:
        out.findings.append(Finding(ok, text))
    return out


DHCLIENT_HOOK = "dhcp/dhclient-enter-hooks.d/zz-mailguard-resolv"
DHCLIENT_HOOK_TEXT = (f"{MARKER}\n# dhclient soll /etc/resolv.conf nicht überschreiben – sonst geht der lokale\n"
                      "# Resolver bei jeder DHCP-Erneuerung verloren und Spamhaus verweigert die Abfragen.\n"
                      "make_resolv_conf() { :; }\n")
DHCPCD_LINE = "nohook resolv.conf"


def pin_dhcp(etc: str = "/etc") -> list[Finding]:
    """Stop DHCP clients from rewriting resolv.conf with the router's DNS server (idempotent)."""
    out: list[Finding] = []
    if os.path.isdir(os.path.join(etc, "dhcp")):
        hook = os.path.join(etc, DHCLIENT_HOOK)
        try:
            with open(hook, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = ""
        if current != DHCLIENT_HOOK_TEXT:
            try:
                os.makedirs(os.path.dirname(hook), exist_ok=True)
                with open(hook, "w", encoding="utf-8") as fh:
                    fh.write(DHCLIENT_HOOK_TEXT)
                out.append(Finding(True, "dhclient überschreibt resolv.conf nicht mehr "
                                         f"({hook})"))
            except OSError as exc:
                out.append(Finding(None, f"dhclient-Hook konnte nicht angelegt werden: {exc}"))
    dhcpcd = os.path.join(etc, "dhcpcd.conf")
    if os.path.isfile(dhcpcd):
        try:
            with open(dhcpcd, encoding="utf-8") as fh:
                text = fh.read()
            if not any(line.strip() == DHCPCD_LINE for line in text.splitlines()):
                with open(dhcpcd, "a", encoding="utf-8") as fh:
                    fh.write(("" if text.endswith("\n") or not text else "\n") + f"{MARKER}\n{DHCPCD_LINE}\n")
                out.append(Finding(True, f"dhcpcd überschreibt resolv.conf nicht mehr ({dhcpcd})"))
        except OSError as exc:
            out.append(Finding(None, f"{dhcpcd} konnte nicht angepasst werden: {exc}"))
    return out
