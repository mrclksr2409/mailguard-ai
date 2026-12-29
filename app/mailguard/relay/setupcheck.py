"""Guided setup check for the relay mode: everything a working MX needs, step by step.

Each step lists what was found and, if something is missing, exactly what to do –
including the DNS record to enter. Used by the dashboard (/relay/setup) and by
``mailguard relay doctor``. All outside effects go through module-level helpers so
tests can replace them.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import dns.exception
import dns.resolver
import dns.reversename

from mailguard.relay import diagnose
from mailguard.relay.diagnose import Finding


@dataclass
class Step:
    key: str
    title: str
    findings: list[Finding] = field(default_factory=list)
    fix: list[str] = field(default_factory=list)        # what to do, in plain words
    records: list[str] = field(default_factory=list)    # DNS records / commands to copy
    links: list[tuple[str, str]] = field(default_factory=list)  # (label, dashboard path)

    @property
    def status(self) -> str:
        if any(f.ok is False for f in self.findings):
            return "fail"
        if any(f.ok is None for f in self.findings):
            return "warn"
        return "ok"

    def add(self, ok: bool | None, text: str) -> None:
        self.findings.append(Finding(ok, text))


# --- replaceable helpers ---------------------------------------------------------------

def systemctl_active(unit: str) -> str:
    try:
        out = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def postfix_installed() -> bool:
    return bool(shutil.which("postfix")) or Path("/usr/sbin/postfix").exists()


def can_connect(host: str, port: int) -> bool:
    return diagnose._can_connect(host, port, timeout=4.0)


def lookup(cfg, name: str, rtype: str) -> list[str] | None:
    """Answers as strings; [] = no such record, None = DNS error."""
    try:
        ans = diagnose._resolver(cfg).resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        return None
    if rtype == "TXT":
        return [b"".join(r.strings).decode(errors="replace") for r in ans]
    if rtype == "MX":
        return [f"{r.preference} {str(r.exchange).rstrip('.').lower()}" for r in ans]
    return [str(r).rstrip(".").lower() for r in ans]


def zen_listing(ip: str) -> list[str] | None:
    """Spamhaus ZEN answers for our IP via the system resolver ([] = not listed, None = unknown)."""
    name = ".".join(reversed(ip.split("."))) + ".zen.spamhaus.org"
    try:
        r = dns.resolver.Resolver()
        r.lifetime = 5.0
        return sorted(str(a) for a in r.resolve(name, "A"))
    except dns.resolver.NXDOMAIN:
        return []
    except dns.exception.DNSException:
        return None


def spf_result(ip: str, domain: str, helo: str) -> str | None:
    try:
        import spf
        return spf.check2(i=ip, s=f"postmaster@{domain}", h=helo, timeout=10)[0]
    except Exception:  # noqa: BLE001 - only a hint
        return None


def public_ip() -> str | None:
    return diagnose.public_ip()


def lan_ip() -> str | None:
    return diagnose._lan_ip()


def tls_files(relay) -> tuple[str, str]:
    from mailguard.relay.postfix import tls_files as _tls
    return _tls(relay)


def check_resolvers(cfg) -> list[Finding]:
    from mailguard.relay.resolver import check_resolvers as _cr
    return _cr(cfg)


def test_delivery(cfg, dom) -> list[Finding]:
    return diagnose.test_delivery(cfg, dom)


# --- steps -----------------------------------------------------------------------------

def step_base(cfg) -> Step:
    st = Step("base", "Grundinstallation")
    relay = cfg.relay
    if postfix_installed():
        st.add(True, "Postfix ist installiert")
    else:
        st.add(False, "Postfix ist nicht installiert")
        st.fix.append("Wird automatisch installiert, sobald das Relay eingeschaltet ist (dauert ein paar Minuten). "
                      "Sofort bzw. von Hand im Container:")
        st.records.append("mailguard relay setup")
    if relay.hostname:
        st.add(True, f"Öffentlicher Name (hostname): {relay.hostname}")
    else:
        st.add(False, "Kein öffentlicher Name (hostname) eingetragen")
        st.fix.append("Unter Relay → Einstellungen den Namen eintragen, unter dem der Server aus dem Internet "
                      "erreichbar ist, z. B. mailguard.meine-domain.de. Nicht die Domain selbst nehmen.")
        st.links.append(("Relay-Einstellungen", "/relay/settings#relay"))
    active = [d for d in cfg.domains if d.enabled]
    if active:
        st.add(True, f"Domains: {', '.join(d.name for d in active)}")
    else:
        st.add(False, "Keine aktive Domain angelegt")
        st.fix.append("Eine Domain anlegen – am Anfang mit Dry-Run (nur markieren, nichts zurückhalten).")
        st.links.append(("Domain hinzufügen", "/relay/domain/new"))
    if relay.enabled:
        st.add(True, "Relay ist eingeschaltet")
    else:
        st.add(False, "Relay ist ausgeschaltet")
        st.fix.append("Unter Relay → Einstellungen „Relay aktiv“ anhaken und speichern.")
        st.links.append(("Relay-Einstellungen", "/relay/settings#relay"))
    if postfix_installed():
        for unit in ("postfix", "mailguard-relay"):
            state = systemctl_active(unit)
            if state == "active":
                st.add(True, f"Dienst {unit} läuft")
            elif relay.enabled:
                st.add(False, f"Dienst {unit}: {state}")
                st.fix.append("mailguard startet ausgefallene Dienste alle paar Minuten selbst neu. Sofort reparieren "
                              "bzw. Log ansehen:")
                st.records += ["mailguard heal", f"journalctl -u {unit} -n 50"]
            else:
                st.add(None, f"Dienst {unit}: {state} (Relay ist aus)")
    if relay.enabled and systemctl_active("mailguard-heal.timer") != "active":
        st.add(None, "Selbstheilung ist nicht aktiv – ausgefallene Dienste werden nicht automatisch neu gestartet")
        st.fix.append("Selbstheilung einschalten:")
        st.records.append("mailguard heal")
    return st


def llm_status(cfg) -> tuple[bool | None, str]:
    """Outcome of the last AI request and the daily limit, read-only from the database."""
    import json
    import sqlite3
    from datetime import date
    from urllib.parse import quote
    con = sqlite3.connect(f"file:{quote(cfg.general.database)}?mode=ro", uri=True, timeout=5)
    try:
        row = con.execute("SELECT requests FROM llm_usage WHERE day=?", (date.today().isoformat(),)).fetchone()
        last = con.execute("SELECT value FROM kv WHERE key='llm_last'").fetchone()
    finally:
        con.close()
    used, limit = row[0] if row else 0, cfg.llm.daily_request_limit
    if limit and used >= limit:
        return False, f"Tageslimit der KI erreicht ({used} von {limit} Anfragen)"
    error = json.loads(last[0]).get("error") if last else ""
    if error and "KI-Anfragen erreicht" not in error:       # that one is judged by the counter above
        return False, f"Letzte KI-Anfrage fehlgeschlagen: {error}"
    if limit and used >= 0.8 * limit:
        return None, f"Tageslimit der KI fast erreicht ({used} von {limit} Anfragen)"
    return True, f"KI ({cfg.llm.provider}, {cfg.llm.model}): {used} Anfragen heute" + (f" von {limit}" if limit else "")


def step_llm(cfg) -> Step:
    st = Step("llm", "KI-Bewertung")
    ok, text = llm_status(cfg)
    st.add(ok, text)
    if ok is not True:
        if cfg.scoring.llm_required:
            st.add(None, "„Keine Mail ohne KI-Urteil“ ist an: ohne KI werden Mails nicht zugestellt, sondern vom "
                         "Absender später erneut versucht")
        st.fix.append("Tageslimit (0 = unbegrenzt), Zugangsdaten und Modell unter Einstellungen → KI prüfen und dort "
                      "die KI testen.")
        st.links.append(("KI-Einstellungen", "/settings/llm"))
    return st


def step_network(cfg, my_ip: str | None) -> Step:
    st = Step("network", "Erreichbarkeit (Port 25)")
    relay = cfg.relay
    if not relay.enabled:
        st.add(None, "Übersprungen – Relay ist ausgeschaltet")
        return st
    ip = lan_ip()
    if not ip or ip.startswith("127."):
        st.add(None, "Netzwerkadresse dieses Containers nicht ermittelbar")
    elif can_connect(ip, relay.port):
        st.add(True, f"Postfix nimmt im LAN auf {ip}:{relay.port} Verbindungen an")
    elif can_connect("127.0.0.1", relay.port):
        st.add(False, f"Postfix lauscht nur auf 127.0.0.1, nicht auf {ip} – von außen nicht erreichbar")
        st.fix.append("mailguard startet Postfix dann selbst neu (alle paar Minuten). Sofort:")
        st.records.append("mailguard heal")
    else:
        st.add(False, f"Postfix nimmt auf Port {relay.port} keine Verbindungen an")
        st.records += ["systemctl status postfix", "journalctl -u postfix -n 50"]
    if my_ip:
        st.add(True, f"Öffentliche IP dieses Anschlusses: {my_ip}")
        if can_connect(my_ip, 25):
            st.add(True, f"Port 25 ist über die öffentliche IP {my_ip} erreichbar")
        else:
            # many routers do not support NAT loopback – so this is only a hint
            st.add(None, f"Port 25 über {my_ip} von innen nicht erreichbar – das kann am Router liegen "
                         "(kein NAT-Loopback), muss also kein Fehler sein")
            st.fix.append(f"Im Router Port 25 (TCP) auf {ip or 'diesen Container'}:{relay.port} weiterleiten. "
                          f"Von außen prüfen, z. B. mit mxtoolbox.com → SMTP Test → {relay.hostname or my_ip}.")
    else:
        st.add(None, "Öffentliche IP nicht ermittelbar (DNS-Abfrage bei OpenDNS fehlgeschlagen)")
    return st


def step_name(cfg, my_ip: str | None) -> Step:
    st = Step("name", "Öffentlicher Name im DNS")
    host = cfg.relay.hostname
    if not host:
        st.add(None, "Übersprungen – kein hostname eingetragen")
        return st
    addrs = lookup(cfg, host, "A")
    if addrs is None:
        st.add(None, f"DNS-Abfrage für {host} fehlgeschlagen")
        return st
    if not addrs:
        st.add(False, f"{host} hat keinen A-Record")
        st.fix.append("Beim DNS-Anbieter der Domain einen A-Record anlegen:")
        st.records.append(f"{host}.  A  {my_ip or '<öffentliche IP>'}")
        return st
    st.add(True, f"{host} → {', '.join(addrs)}")
    if my_ip and my_ip not in addrs:
        st.add(False, f"{host} zeigt nicht auf die öffentliche IP dieses Anschlusses ({my_ip})")
        st.fix.append("Den A-Record korrigieren:")
        st.records.append(f"{host}.  A  {my_ip}")
    ptr = lookup(cfg, dns.reversename.from_address(addrs[0]).to_text(), "PTR")
    if ptr and ptr[0] == host:
        st.add(True, f"Reverse-DNS {addrs[0]} → {ptr[0]}")
    else:
        st.add(None, f"Reverse-DNS {addrs[0]} → {ptr[0] if ptr else 'keiner'} – für eingehende Mails egal, "
                     "für das Zustellen an fremde Server ohne Anmeldung aber ein Minuspunkt")
        st.fix.append(f"Optional: beim Internetanbieter Reverse-DNS für {addrs[0]} auf {host} setzen lassen "
                      "(bei festen IPs meist im Kundenportal).")
    return st


def step_dnsbl(cfg, my_ip: str | None) -> Step:
    st = Step("dnsbl", "DNS-Resolver und Blocklisten")
    resolver = check_resolvers(cfg)
    st.findings += resolver
    if any(f.ok is not True for f in resolver):
        st.fix.append("Eigenen DNS-Resolver einrichten – sonst verweigert Spamhaus die Abfragen und "
                      "die Blocklisten wirken nicht:")
        st.records.append("mailguard relay setup-dns")
    if cfg.relay.enabled and systemctl_active("mailguard-resolv-guard.path") != "active":
        st.add(None, "Kein Wächter für /etc/resolv.conf aktiv – ein DHCP-Client oder Proxmox kann den lokalen "
                     "Resolver jederzeit wieder austragen")
        st.fix.append("Wächter einrichten (hält 127.0.0.1 in /etc/resolv.conf fest, stellt DHCP-Clients ruhig):")
        st.records.append("mailguard relay setup-dns")
    if not my_ip:
        return st
    if any(f.ok is not True for f in resolver):
        st.add(None, f"Ob {my_ip} bei Spamhaus gelistet ist, lässt sich erst mit funktionierendem Resolver prüfen")
        return st
    listing = zen_listing(my_ip)
    if listing is None:
        st.add(None, f"Spamhaus-Abfrage für {my_ip} fehlgeschlagen")
    elif not listing:
        st.add(True, f"{my_ip} steht bei Spamhaus auf keiner Liste")
    else:
        pbl = all(a in ("127.0.0.10", "127.0.0.11") for a in listing)
        port25 = [d.name for d in cfg.domains if d.enabled and d.delivery == "smtp"
                  and not d.deliver_username and d.deliver_port == 25]
        what = "PBL (Endkunden-Anschluss)" if pbl else "Spamhaus-Blockliste"
        st.add(False if (port25 or not pbl) else None,
               f"{my_ip} steht auf der {what} ({', '.join(listing)})"
               + (f" – Zielserver von {', '.join(port25)} lehnen die Zustellung dann oft ab" if port25 else ""))
        st.fix.append(f"Auf check.spamhaus.org nach {my_ip} suchen und die Austragung beantragen "
                      "(bei PBL und fester IP: Selbstaustragung). Alternativ per Port 587 mit Anmeldung zustellen.")
    return st


def step_tls(cfg) -> Step:
    st = Step("tls", "TLS-Zertifikat")
    try:
        cert, _key = tls_files(cfg.relay)
    except PermissionError as exc:
        st.add(None, f"Zertifikat nicht prüfbar – kein Zugriff auf {exc.filename or 'den Zertifikatsordner'} "
                     "(nur root darf dort lesen)")
        st.fix.append("Als root prüfen:")
        st.records.append("mailguard relay doctor")
        return st
    if not cert:
        st.add(None, "Kein Zertifikat – Mails werden unverschlüsselt angenommen")
    elif "snakeoil" in cert:
        st.add(None, "Selbstsigniertes Zertifikat (snakeoil) – verschlüsselt, aber nicht bestätigt")
    else:
        st.add(True, f"Zertifikat: {cert}")
        return st
    st.fix.append("Optional: Let's-Encrypt-Zertifikat holen (Port 80 muss dafür kurz von außen erreichbar sein):")
    st.records.append("mailguard relay cert")
    return st


def _spf_record(records: list[str]) -> str | None:
    found = [r for r in records if r.lower().startswith("v=spf1")]
    return found[0] if found else None


def step_domain(cfg, dom, run_delivery: bool = True) -> Step:
    st = Step(f"domain:{dom.name}", f"Domain {dom.name}")
    st.links.append(("Domain bearbeiten", f"/relay/domain/{dom.name}"))
    host = cfg.relay.hostname
    if not dom.enabled:
        st.add(None, "Domain ist ausgeschaltet")
        return st
    if dom.dry_run:
        st.add(None, "Dry-Run: Mails werden nur markiert, nichts wird zurückgehalten oder abgelehnt")
        st.fix.append("Wenn die Bewertungen unter „Entscheidungen“ passen: Dry-Run in der Domain ausschalten.")

    # MX
    mx = lookup(cfg, dom.name, "MX")
    if mx is None:
        st.add(None, f"MX-Abfrage für {dom.name} fehlgeschlagen")
    elif not mx:
        st.add(False, f"{dom.name} hat keinen MX-Record")
        st.fix.append("MX-Record beim DNS-Anbieter der Domain anlegen:")
        st.records.append(f"{dom.name}.  MX  10  {host or '<hostname>'}.")
    else:
        entries = sorted((int(p), n) for p, n in (x.split() for x in mx))
        names = ", ".join(f"{n} ({p})" for p, n in entries)
        if host and entries[0][1] == host:
            st.add(True, f"MX zeigt auf {host}")
            others = [n for p, n in entries if n != host and p <= entries[0][0]]
            if others:
                st.add(None, f"Weitere MX mit gleicher Priorität umgehen den Filter: {', '.join(others)}")
                st.fix.append("Die anderen MX-Records entfernen oder mit höherer Zahl (niedrigere Priorität) eintragen.")
        else:
            st.add(False, f"MX zeigt nicht (zuerst) auf {host or 'den hostname'}: {names}")
            st.fix.append("MX-Record ändern, sodass er auf mailguard zeigt:")
            st.records.append(f"{dom.name}.  MX  10  {host or '<hostname>'}.")

    # delivery target
    if run_delivery:
        found = test_delivery(cfg, dom)
        st.findings += [Finding(f.ok, f"Zustellung: {f.text}") for f in found]
        if any(f.ok is False for f in found):
            st.fix.append("Zustellziel prüfen (Server, Port, Anmeldung) – Details stehen oben.")

    # SPF / DMARC: needed for learning by forwarding and for your own outgoing mail
    txt = lookup(cfg, dom.name, "TXT")
    spf = _spf_record(txt or []) if txt is not None else None
    learn = cfg.relay.learn_addresses()
    if txt is None:
        st.add(None, f"TXT-Abfrage für {dom.name} fehlgeschlagen")
    elif spf is None:
        st.add(False, f"{dom.name} hat keinen SPF-Eintrag – deine eigenen Mails sind für Empfänger unbestätigt"
                      + (", und Lernen per Weiterleitung scheitert an DMARC" if learn else ""))
        st.fix.append("SPF-Eintrag (TXT) für die Domain anlegen. Am besten den offiziellen Eintrag deines "
                      "Mailanbieters nehmen (meist „include:…“, steht in dessen Hilfe). Als Startpunkt:")
        sender = f"a:{dom.deliver_host}" if dom.delivery == "smtp" and dom.deliver_host else "include:<anbieter>"
        st.records.append(f'{dom.name}.  TXT  "v=spf1 {sender} ~all"')
    else:
        st.add(True, f"SPF: {spf}")
        if dom.delivery == "smtp" and dom.deliver_host:
            ips = lookup(cfg, dom.deliver_host, "A") or []
            res = spf_result(ips[0], dom.name, dom.deliver_host) if ips else None
            if res and res not in ("pass",):
                hint = (" Der Eintrag enthält „mx“ – seit der MX auf mailguard zeigt, deckt das die Server "
                        "deines Anbieters nicht mehr ab." if " mx" in f" {spf.lower()}" else "")
                st.add(None, f"SPF erlaubt {dom.deliver_host} ({ips[0]}) nicht (Ergebnis: {res}). Falls du über "
                             f"diesen Anbieter versendest, fallen deine Mails bei SPF durch.{hint}")
                st.fix.append(f"Den Versandserver deines Anbieters in den SPF aufnehmen, z. B. "
                              f"„include:…“ laut Anbieter oder „a:{dom.deliver_host}“.")
    dmarc = lookup(cfg, f"_dmarc.{dom.name}", "TXT")
    if dmarc is not None:
        rec = [r for r in dmarc if r.lower().startswith("v=dmarc1")]
        if rec:
            st.add(True, f"DMARC: {rec[0]}")
        else:
            st.add(None, f"{dom.name} hat keinen DMARC-Eintrag")
            st.fix.append("Optional, empfohlen: DMARC-Eintrag anlegen (erst einmal nur beobachten):")
            st.records.append(f'_dmarc.{dom.name}.  TXT  "v=DMARC1; p=none"')
    if learn and spf is not None:
        st.add(True, "Lernen per Weiterleitung: " + ", ".join(learn) + " (funktioniert, wenn deine Mails "
                     "SPF oder DKIM bestehen)")
    return st


def _safe(key: str, title: str, fn, *args) -> Step:
    """One broken check must not take the whole setup check down."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - reported as a finding
        st = Step(key, title)
        st.add(None, f"Prüfung fehlgeschlagen: {type(exc).__name__}: {exc}")
        return st


def run(cfg, run_delivery: bool = True) -> list[Step]:
    """All steps in the order you would set things up."""
    steps = [_safe("base", "Grundinstallation", step_base, cfg)]
    try:
        my_ip = public_ip() if cfg.relay.enabled or cfg.relay.hostname else None
    except Exception:  # noqa: BLE001
        my_ip = None
    steps.append(_safe("network", "Erreichbarkeit (Port 25)", step_network, cfg, my_ip))
    steps.append(_safe("name", "Öffentlicher Name im DNS", step_name, cfg, my_ip))
    steps.append(_safe("dnsbl", "DNS-Resolver und Blocklisten", step_dnsbl, cfg, my_ip))
    steps.append(_safe("tls", "TLS-Zertifikat", step_tls, cfg))
    if cfg.llm.provider != "none":
        steps.append(_safe("llm", "KI-Bewertung", step_llm, cfg))
    for dom in cfg.domains:
        steps.append(_safe(f"domain:{dom.name}", f"Domain {dom.name}", step_domain, cfg, dom, run_delivery))
    return steps
