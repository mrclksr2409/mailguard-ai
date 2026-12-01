"""Minimal web dashboard (``mailguard web``): overview, decisions, learning, config editing.

Plain stdlib HTTP server, intended for the local network. Login with the
password set via ``mailguard web-password``. Every change is validated with
the same rules as ``mailguard check-config`` before it is written; the
running filter service reloads the configuration automatically.
Secrets are never displayed, only replaced.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from http import cookies as http_cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from mailguard import __version__
from mailguard.config import (
    CHECK_NAMES, ChecksConfig, ConfigError, DomainConfig, GeneralConfig, LearningConfig, LLMConfig,
    MailboxConfig, NotifyConfig, RelayConfig, ScoringConfig, load_config,
)
from mailguard.configui import CHECK_LABELS, PROVIDER_LABELS, env_name_for, validate_state
from mailguard.engine import VERDICT_LABELS
from mailguard.inifile import EnvEditor, IniEditor, atomic_write

log = logging.getLogger(__name__)

SESSION_TTL = 12 * 3600
SERVICE_USER = "mailguard"

# --- password hashing -----------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 2 ** 14, 8, 1
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                              dklen=len(bytes.fromhex(digest)))
        return hmac.compare_digest(calc, bytes.fromhex(digest))
    except (ValueError, TypeError):
        return False


# --- settings schema --------------------------------------------------------------

def _d(obj, key):
    value = getattr(obj, key)
    if isinstance(value, bool):
        return value
    if isinstance(value, list):
        return ", ".join(value)
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


# (key, label, type, extra) - type: str | int | float | bool | choice | secret
SETTINGS: list[tuple[str, str, list[tuple]]] = [
    ("general", "Allgemein", [
        ("dry_run", "Dry-Run global (Default für Postfächer ohne eigene Angabe)", "bool", None),
        ("log_level", "Log-Level (DEBUG loggt Mailinhalte)", "choice", ["INFO", "DEBUG", "WARNING", "ERROR"]),
        ("dns_servers", "DNS-Server, kommagetrennt (leer = Resolver des Containers)", "str", None),
        ("retention_days", "Bewertungen aufbewahren (Tage)", "int", None),
    ]),
    ("scoring", "Schwellenwerte", [
        ("ham_below", "Ham unter Score", "float", None),
        ("spam_from", "Spam ab Score", "float", None),
        ("llm_on_grayzone_only", "KI nur in der Grauzone fragen", "bool", None),
        ("llm_weight", "Gewicht des KI-Ergebnisses", "float", None),
        ("phishing_confidence", "Phishing-Ordner ab KI-Confidence (0–1)", "float", None),
    ]),
    ("llm", "KI-Anbieter", [
        ("provider", "Anbieter", "choice", list(PROVIDER_LABELS)),
        ("model", "Modell", "str", None),
        ("base_url", "Base-URL (Ollama: http://127.0.0.1:11434)", "str", None),
        ("api_key", "API-Key", "secret", "MAILGUARD_LLM_KEY"),
        ("timeout_seconds", "Timeout (Sekunden)", "float", None),
        ("max_body_chars", "Max. Textlänge an die KI", "int", None),
        ("pseudonymize", "Adressen/Telefon/IBAN pseudonymisieren", "bool", None),
        ("daily_request_limit", "Max. KI-Anfragen pro Tag (0 = unbegrenzt)", "int", None),
        ("effort", "Denktiefe (nur Anthropic)", "choice", ["", "low", "medium", "high"]),
        ("think", "Denkphase (nur Ollama, langsam auf CPU)", "bool", None),
        ("context_length", "Kontextlänge (nur Ollama)", "int", None),
    ]),
    ("checks", "Prüfungen", [
        *[(name, f"Prüfung: {CHECK_LABELS.get(name, name)}", "bool", None) for name in CHECK_NAMES],
        ("trusted_authserv_id", "authserv-id des Providers (mehrere kommagetrennt)", "str", None),
        ("protected_domains", "Eigene Domains", "str", None),
        ("protected_names", "Geschützte Namen (z. B. Geschäftsführung)", "str", None),
        ("dnsbl_lists", "IP-Blocklisten", "str", None),
        ("uribl_lists", "Link-Blocklisten", "str", None),
        ("allow_senders", "Feste Allowlist", "str", None),
        ("block_senders", "Feste Blocklist", "str", None),
        ("rdap_young_domain_days", "Junge Link-Domains prüfen (Tage, 0 = aus)", "int", None),
    ]),
    ("learning", "Lernen", [
        ("autolearn", "Eindeutige Fälle automatisch lernen", "bool", None),
        ("allow_after_corrections", "Allowlist nach so vielen Korrekturen (0 = nie)", "int", None),
        ("bayes_min_messages", "Bayes aktiv ab je … Spam/Ham", "int", None),
        ("confirm_after_days", "Unberührter Spam gilt nach … Tagen als bestätigt", "int", None),
    ]),
    ("notify", "Benachrichtigungen", [
        ("enabled", "Aktiv", "bool", None),
        ("type", "Art", "choice", ["webhook", "ntfy", "gotify", "email"]),
        ("notify_on", "Bei (phishing, spam, suspect)", "str", None),
        ("url", "URL (Webhook/ntfy/Gotify)", "str", None),
        ("token", "Token", "secret", "MAILGUARD_NOTIFY_TOKEN"),
        ("smtp_host", "SMTP-Server", "str", None),
        ("smtp_port", "SMTP-Port", "int", None),
        ("smtp_username", "SMTP-Benutzer", "str", None),
        ("smtp_password", "SMTP-Passwort", "secret", "MAILGUARD_SMTP_PW"),
        ("mail_from", "Absender", "str", None),
        ("mail_to", "Empfänger", "str", None),
    ]),
]
RELAY_SETTINGS: list[tuple[str, str, list[tuple]]] = [
    ("relay", "Relay-Einstellungen", [
        ("enabled", "Relay aktiv (Postfix nimmt auf Port 25 Mails für die Domains an)", "bool", None),
        ("hostname", "Öffentlicher Name des Mailservers (MX-Record), z. B. mx.meine-domain.de", "str", None),
        ("port", "Port für eingehende Mails (Port-Forwarding aus dem Internet)", "int", None),
        ("smtp_time_budget", "Sekunden, die die KI während der SMTP-Sitzung brauchen darf", "int", None),
        ("on_failure", "Wenn mailguard nicht läuft", "choice", ["tempfail", "accept"]),
        ("postscreen", "Bots vor dem SMTP-Dialog abweisen (postscreen)", "bool", None),
        ("max_message_size_mb", "Maximale Mailgröße (MB)", "int", None),
        ("quarantine_days", "Quarantäne aufbewahren (Tage)", "int", None),
        ("report_schedule", "Quarantänebericht: off | daily 08:00 | weekly mon 08:00", "str", None),
        ("report_to", "Bericht an: recipients (jeder Empfänger seine Mails) und/oder Adressen", "str", None),
        ("report_from", "Absender des Berichts (leer = postmaster@hostname)", "str", None),
        ("web_url", "Adresse dieses Dashboards für Freigabe-Links, z. B. http://192.168.1.50:8080", "str", None),
        ("learn_spam_address", "Lern-Adresse für Spam (Teil vor @hostname, leer = aus)", "str", None),
        ("learn_ham_address", "Lern-Adresse für „kein Spam“ (Teil vor @hostname, leer = aus)", "str", None),
        ("learn_senders", "Wer außer den Relay-Domains lernen darf (Adressen/Domains, kommagetrennt)", "str", None),
        ("tls_cert_file", "TLS-Zertifikat (leer = Let's Encrypt, sonst selbstsigniert)", "str", None),
        ("tls_key_file", "TLS-Schlüssel", "str", None),
    ]),
]

DOMAIN_FIELDS = [
    ("enabled", "Domain aktiv", "bool", None),
    ("delivery", "Zustellung nach der Prüfung", "choice", ["imap", "smtp"]),
    ("mailbox_map", "IMAP: Empfänger -> Postfach, kommagetrennt (z. B. ich@meine-domain.de -> privat)", "text", None),
    ("catchall_mailbox", "IMAP: alle anderen Empfänger in dieses Postfach (leer = ablehnen)", "str", None),
    ("deliver_to", "SMTP: Zielserver host[:port], z. B. mail.intern.lan:25", "str", None),
    ("deliver_tls", "SMTP: Verschlüsselung zum Zielserver", "choice", ["may", "encrypt", "none"]),
    ("deliver_username", "SMTP: Benutzer (optional)", "str", None),
    ("deliver_password", "SMTP: Passwort", "secret", None),
    ("recipients", "SMTP: gültige Empfänger", "choice", ["verify", "list", "catchall"]),
    ("recipient_list", "SMTP: Empfängerliste (bei „Liste“), kommagetrennt", "text", None),
    ("on_suspect", "Verdacht", "choice", ["tag", "quarantine"]),
    ("on_spam", "Spam", "choice", ["quarantine", "tag", "reject"]),
    ("on_phishing", "Phishing", "choice", ["quarantine", "reject", "tag"]),
    ("dry_run", "Dry-Run (alles zustellen und nur markieren)", "bool", None),
]

QUARANTINE_STATES = {"held": "zurückgehalten", "released": "freigegeben", "deleted": "gelöscht",
                     "expired": "abgelaufen"}

CHOICE_LABELS = {
    "tag": "zustellen & markieren (IMAP: in den passenden Ordner)",
    "quarantine": "Quarantäne",
    "reject": "schon beim Absender ablehnen",
    "imap": "per IMAP direkt ins Postfach (empfohlen bei externen Anbietern)",
    "smtp": "per SMTP an einen Mailserver",
    "may": "TLS, wenn angeboten",
    "encrypt": "nur verschlüsselt",
    "none": "unverschlüsselt",
    "verify": "beim Zielserver nachfragen",
    "list": "feste Liste",
    "catchall": "alle annehmen",
    "tempfail": "Absender soll es später erneut versuchen (empfohlen)",
    "accept": "ungefiltert annehmen",
}

_DEFAULTS = {"general": GeneralConfig(), "scoring": ScoringConfig(), "llm": LLMConfig(),
             "checks": ChecksConfig(), "learning": LearningConfig(), "notify": NotifyConfig(),
             "relay": RelayConfig()}

MAILBOX_FIELDS = [
    ("host", "IMAP-Server", "str", None),
    ("port", "Port", "int", None),
    ("security", "Verschlüsselung", "choice", ["ssl", "starttls"]),
    ("username", "Benutzername", "str", None),
    ("password", "Passwort", "secret", None),
    ("watch_folders", "Überwachte Ordner (kommagetrennt)", "str", None),
    ("spam_folder", "Spam-Ordner", "str", None),
    ("phishing_folder", "Phishing-Ordner", "str", None),
    ("suspect_folder", "Verdacht-Ordner", "str", None),
    ("move_suspect", "Verdacht-Mails verschieben", "bool", None),
    ("set_flags", "IMAP-Keywords setzen", "bool", None),
    ("learn", "Aus meinen Verschiebungen lernen", "bool", None),
    ("dry_run", "Dry-Run (nur bewerten, nichts verschieben)", "bool", None),
    ("enabled", "Postfach aktiv", "bool", None),
    ("poll_interval", "Abgleich spätestens alle … Sekunden", "int", None),
]


def default_for(section: str, key: str):
    if section == "checks" and key in CHECK_NAMES:
        return True
    obj = _DEFAULTS.get(section)
    return _d(obj, key) if obj is not None and hasattr(obj, key) else ""


# --- HTML helpers ---------------------------------------------------------------------

def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


CSS = """
body{font-family:system-ui,sans-serif;margin:0;background:#f4f5f7;color:#222}
header{background:#1f2d3d;color:#fff;padding:.6rem 1rem;display:flex;gap:1.2rem;align-items:center;flex-wrap:wrap}
header a{color:#cfe3ff;text-decoration:none}header b{margin-right:1rem}
main{padding:1rem;max-width:1200px;margin:auto}
.card{background:#fff;border-radius:6px;padding:1rem;margin-bottom:1rem;box-shadow:0 1px 2px #0002}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:1rem}
table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border-bottom:1px solid #ddd;padding:.3rem .4rem;text-align:left;vertical-align:top}
.ham{color:#17803d}.suspect{color:#b36b00}.spam{color:#c0392b}.phishing{color:#8e1b9c;font-weight:bold}
.flash{padding:.6rem;border-radius:4px;margin-bottom:.8rem}.ok{background:#dff5e3}.err{background:#fbe0e0}.warn{background:#fff3cd}
label{display:block;margin:.4rem 0 .1rem;font-size:.9rem}input[type=text],input[type=password],input[type=number],select,textarea{width:100%;padding:.3rem;box-sizing:border-box}
.row{display:flex;gap:.5rem;align-items:center}.row input[type=checkbox]{width:auto}
button{padding:.35rem .8rem;cursor:pointer}button.danger{background:#c0392b;color:#fff;border:0}button.small{padding:.1rem .45rem;font-size:.8rem;margin-top:.2rem}
small{color:#666}details summary{cursor:pointer}code{background:#eee;padding:0 .2rem}
.badge{display:inline-block;padding:0 .4rem;border-radius:3px;font-size:.8rem;background:#e3e7ee}
.badge.ok{background:#dff5e3}.badge.warn{background:#fff3cd}.badge.err{background:#fbe0e0}
"""


@dataclass
class Response:
    status: int = 200
    body: str = ""
    headers: dict = field(default_factory=dict)
    content_type: str = "text/html; charset=utf-8"


def redirect(location: str) -> Response:
    return Response(303, "", {"Location": location})


# --- application --------------------------------------------------------------------------

class WebApp:
    def __init__(self, config_path: str, env_path: str):
        self.config_path = config_path
        self.env_path = env_path
        self.sessions: dict[str, dict] = {}
        self.failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._db = None

    # -- state ----------------------------------------------------------------

    def ini(self) -> IniEditor:
        return IniEditor.load(self.config_path)

    def env(self) -> EnvEditor:
        return EnvEditor.load(self.env_path)

    def config(self):
        try:
            return validate_state(self.ini(), self.env(), check_secrets=False)
        except ConfigError:
            return None

    def db(self):
        if self._db is None:
            from mailguard.db import open_database
            cfg = self.config()
            path = cfg.general.database if cfg else GeneralConfig().database
            self._db = open_database(path)
        return self._db

    def save(self, ini: IniEditor, env: EnvEditor) -> list[str]:
        """Validate and write; returns problems (empty = saved)."""
        try:
            validate_state(ini, env, check_secrets=True)
        except ConfigError as exc:
            return exc.problems
        atomic_write(self.env_path, env.text(), owner=SERVICE_USER)
        atomic_write(self.config_path, ini.text(), owner=SERVICE_USER)
        return []

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None

    # -- sessions ----------------------------------------------------------------

    def password_hash(self) -> str:
        return self.ini().get("web", "password_hash", "")

    def session(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self._lock:
            s = self.sessions.get(token)
            if s is None or s["expires"] < time.time():
                self.sessions.pop(token, None)
                return None
            s["expires"] = time.time() + SESSION_TTL
            return s

    def login(self, password: str, ip: str) -> str | None:
        now = time.time()
        with self._lock:
            recent = [t for t in self.failures.get(ip, []) if now - t < 300]
            self.failures[ip] = recent
            if len(recent) >= 5:
                return None
        stored = self.password_hash()
        if stored and verify_password(password, stored):
            token = secrets.token_urlsafe(32)
            with self._lock:
                self.sessions[token] = {"csrf": secrets.token_urlsafe(16), "expires": now + SESSION_TTL,
                                        "flash": []}
                self.failures.pop(ip, None)
            return token
        with self._lock:
            self.failures.setdefault(ip, []).append(now)
        time.sleep(0.5)
        return None

    # -- dispatch -----------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, form: dict, cookie_token: str | None,
               ip: str) -> Response:
        if path == "/login":
            return self.page_login(method, form, ip)
        if path.startswith("/q/"):
            return self.page_release_link(method, path, ip)
        sess = self.session(cookie_token)
        if sess is None:
            return redirect("/login")
        if path == "/logout":
            with self._lock:
                self.sessions.pop(cookie_token, None)
            return redirect("/login")
        if method == "POST" and not hmac.compare_digest(form.get("csrf", ""), sess["csrf"]):
            return Response(403, self.layout(sess, "Fehler", "<p>Ungültiges Formular-Token – Seite neu laden.</p>"))
        try:
            parts = [p for p in path.split("/") if p]
            if not parts:
                return self.page_overview(sess)
            if parts[0] == "messages":
                if method == "POST" and len(parts) == 3 and parts[2] == "learn" and parts[1].isdigit():
                    return self._learn_message(sess, int(parts[1]), form)
                return self.page_messages(sess, query)
            if parts[0] == "learning":
                return self.page_learning(sess, method, parts[1:], form)
            if parts[0] == "mailbox":
                return self.page_mailbox(sess, method, parts[1:], form)
            if parts[0] == "settings":
                return self.page_settings(sess, method, form, query)
            if parts[0] == "config":
                return self.page_raw_config(sess, method, form)
            if parts[0] == "service":
                return self.page_service(sess)
            if parts[0] == "relay":
                return self.page_relay(sess, method, parts[1:], form)
            if parts[0] == "quarantine":
                return self.page_quarantine(sess, method, parts[1:], form, query)
        except Exception as exc:
            log.exception("Fehler in %s", path)
            return Response(500, self.layout(sess, "Fehler", f"<pre>{e(exc)}</pre>"))
        return Response(404, self.layout(sess, "Nicht gefunden", "<p>Seite nicht gefunden.</p>"))

    # -- layout -------------------------------------------------------------------

    def flash(self, sess: dict, kind: str, text: str) -> None:
        sess["flash"].append((kind, text))

    def layout(self, sess: dict | None, title: str, body: str) -> str:
        nav = ""
        flashes = ""
        if sess is not None:
            nav = ("<a href='/'>Übersicht</a><a href='/messages'>Entscheidungen</a><a href='/learning'>Lernen &amp; "
                   "Listen</a><a href='/settings'>Einstellungen</a><a href='/config'>config.ini</a>"
                   "<a href='/relay'>Relay</a><a href='/quarantine'>Quarantäne</a><a href='/service'>Dienst &amp; Log</a><a href='/logout' style='margin-left:auto'>Abmelden</a>")
            for kind, text in sess.pop("flash", []):
                flashes += f"<div class='flash {e(kind)}'>{text}</div>"
            sess["flash"] = []
        return (f"<!doctype html><html lang='de'><head><meta charset='utf-8'><meta name='viewport' "
                f"content='width=device-width,initial-scale=1'><title>{e(title)} – mailguard</title>"
                f"<style>{CSS}</style></head><body><header><b>mailguard-ai {e(__version__)}</b>{nav}</header>"
                f"<main><h2>{e(title)}</h2>{flashes}{body}</main></body></html>")

    def csrf(self, sess: dict) -> str:
        return f"<input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"

    # -- pages: login -------------------------------------------------------------

    def page_login(self, method: str, form: dict, ip: str) -> Response:
        if not self.password_hash():
            return Response(200, self.layout(None, "Dashboard einrichten",
                "<div class='card'><p>Für das Dashboard ist noch kein Passwort gesetzt.</p>"
                "<p>Im Container ausführen:</p><pre>mailguard web-password</pre></div>"))
        msg = ""
        if method == "POST":
            token = self.login(form.get("password", ""), ip)
            if token:
                r = redirect("/")
                r.headers["Set-Cookie"] = (f"mg_session={token}; HttpOnly; SameSite=Strict; Path=/; "
                                           f"Max-Age={SESSION_TTL}")
                return r
            msg = "<div class='flash err'>Falsches Passwort (nach 5 Fehlversuchen 5 Minuten Sperre).</div>"
        return Response(200, self.layout(None, "Anmelden",
            f"{msg}<div class='card' style='max-width:360px'><form method='post'>"
            "<label>Passwort</label><input type='password' name='password' autofocus>"
            "<p><button>Anmelden</button></p></form></div>"))

    # -- pages: overview ----------------------------------------------------------

    def page_overview(self, sess: dict) -> Response:
        ini = self.ini()
        cfg = self.config()
        db = self.db()
        body = ""
        if cfg is None:
            try:
                validate_state(ini, self.env(), check_secrets=False)
            except ConfigError as exc:
                body += ("<div class='flash err'>Die Konfiguration ist fehlerhaft:<br>"
                         + "<br>".join(e(p) for p in exc.problems) + "</div>")
        active = _systemctl_active("mailguard")
        body += (f"<div class='card'>Filterdienst: <b class='{'ham' if active == 'active' else 'spam'}'>"
                 f"{e(active)}</b> · KI: <b>{e(PROVIDER_LABELS.get(ini.get('llm', 'provider', 'none'), '?'))}</b>"
                 f" {e(ini.get('llm', 'model', ''))}")
        req, tok = db.llm_usage_today()
        body += f" · KI-Anfragen heute: {req} ({tok} Tokens)</div>"

        overview = db.mailbox_overview(7)
        body += "<h3>Postfächer <small>(letzte 7 Tage)</small></h3><div class='grid'>"
        names = [s.split(":", 1)[1] for s in ini.sections() if s.startswith("mailbox:")]
        for name in names:
            sec = f"mailbox:{name}"
            dry = _bool(ini.get(sec, "dry_run", ""), _bool(ini.get("general", "dry_run", ""), True))
            enabled = _bool(ini.get(sec, "enabled", ""), True)
            stats = overview.get(name, {"verdicts": {}, "last": None})
            counts = " · ".join(f"<span class='{k}'>{VERDICT_LABELS[k]}: {stats['verdicts'].get(k, 0)}</span>"
                                for k in ("ham", "suspect", "spam", "phishing"))
            state = "deaktiviert" if not enabled else ("Dry-Run" if dry else "aktiv")
            body += (f"<div class='card'><b><a href='/mailbox/{quote(name)}'>{e(name)}</a></b> "
                     f"<span class='badge'>{state}</span><br><small>{e(ini.get(sec, 'username', ''))} @ "
                     f"{e(ini.get(sec, 'host', ''))}</small><p>{counts}</p>"
                     f"<small>Letzte Bewertung: {e(stats['last'] or '–')}</small><br>"
                     f"<a href='/messages?mailbox={quote(name)}'>Entscheidungen ansehen</a></div>")
        body += "<div class='card'><a href='/mailbox/new'>+ Postfach hinzufügen</a></div></div>"

        domains = [sec.split(":", 1)[1] for sec in ini.sections() if sec.startswith("domain:")]
        if domains or _bool(ini.get("relay", "enabled", ""), False):
            relay_on = _bool(ini.get("relay", "enabled", ""), False)
            held = db.quarantine_counts().get("held", 0)
            relay_stats: dict[str, int] = {}
            for key, stats in overview.items():
                if key.startswith("relay:"):
                    for k, n in stats["verdicts"].items():
                        relay_stats[k] = relay_stats.get(k, 0) + n
            counts = " · ".join(f"<span class='{k}'>{VERDICT_LABELS[k]}: {relay_stats.get(k, 0)}</span>"
                                for k in ("ham", "suspect", "spam", "phishing"))
            body += (f"<h3>Relay (MX) <small>(letzte 7 Tage)</small></h3><div class='card'>"
                     f"<span class='badge'>{'aktiv' if relay_on else 'aus'}</span> {len(domains)} Domain(s): "
                     f"{e(', '.join(domains) or '–')}<p>{counts}</p><a href='/quarantine'>Quarantäne: {held} "
                     f"zurückgehalten</a> · <a href='/relay'>Relay verwalten</a> · <a href='/relay/setup'>Einrichtung prüfen</a>"
                     f"{self._learn_addresses_html(cfg)}</div>")

        from mailguard.learning import Learner
        learner = Learner(db, cfg.learning if cfg else LearningConfig())
        nspam, nham = learner.counts()
        need = (cfg.learning.bayes_min_messages if cfg else 20)
        with db._lock:
            corrections = db.conn.execute("SELECT COUNT(*) FROM learn_items WHERE state='ham'").fetchone()[0]
            watched = db.conn.execute("SELECT COUNT(*) FROM learn_items WHERE state='open' AND folder!=''").fetchone()[0]
        body += (f"<h3>Lernstand</h3><div class='card'>Bayes-Filter: <b>{nspam}</b> Spam / <b>{nham}</b> Ham – "
                 f"{'aktiv' if nspam >= need and nham >= need else f'aktiv ab je {need}'} · Korrekturen: "
                 f"{corrections} · beobachtete Mails: {watched} · <a href='/learning'>Details</a></div>")

        rows = db.messages(limit=15)
        body += "<h3>Letzte Entscheidungen</h3>" + self._messages_table(rows, sess, back="/")
        return Response(200, self.layout(sess, "Übersicht", body))

    def _messages_table(self, rows, sess: dict | None = None, back: str = "/messages") -> str:
        learned: dict = {}
        relay_rows = [r for r in rows if (r["mailbox"] or "").startswith("relay:")]
        if sess is not None and relay_rows:
            from mailguard.learning import Learner
            learned = Learner(self.db()).items_state([(r["mailbox"], r["message_id"] or "") for r in relay_rows])
        out = ("<div class='card'><table><tr><th>Zeit (UTC)</th><th>Postfach</th><th>Ergebnis</th><th>Score</th>"
               "<th>Von</th><th>Betreff</th><th>Aktion</th></tr>")
        for r in rows:
            reasons = json.loads(r["reasons"] or "[]")
            llm = f"<br><small>KI: {e(r['llm_class'])} {r['llm_conf']:.2f}</small>" if r["llm_class"] else ""
            out += (f"<tr><td>{e(r['created_at'][:16].replace('T', ' '))}</td><td>{e(r['mailbox'])}</td>"
                    f"<td class='{e(r['verdict'])}'>{e(VERDICT_LABELS.get(r['verdict'], r['verdict']))}{llm}</td>"
                    f"<td>{r['score']:g}</td><td>{e(r['from_addr'])}</td>"
                    f"<td><details><summary>{e(r['subject'] or '(ohne Betreff)')}</summary><small>"
                    + "<br>".join(e(x) for x in reasons) + f"</small></details></td><td><small>{e(r['action'])}"
                    "</small>" + self._learn_buttons(r, sess, learned, back) + "</td></tr>")
        return out + "</table></div>"

    def _learn_buttons(self, r, sess: dict | None, learned: dict, back: str) -> str:
        """'Spam' / 'Kein Spam' for relay decisions (IMAP mailboxes learn from moving mails)."""
        if sess is None or not (r["mailbox"] or "").startswith("relay:"):
            return ""
        state = learned.get((r["mailbox"], r["message_id"] or ""))
        note = {"spam": "<br><small class='spam'>gelernt: Spam</small>",
                "ham": "<br><small class='ham'>gelernt: kein Spam</small>"}.get(state or "", "")
        out = note
        for label, text in (("spam", "Spam"), ("ham", "Kein Spam")):
            if state == label:
                continue
            out += (f"<form method='post' action='/messages/{int(r['id'])}/learn' style='display:inline'>"
                    f"{self.csrf(sess)}<input type='hidden' name='label' value='{label}'>"
                    f"<input type='hidden' name='back' value='{e(back)}'>"
                    f"<button class='small{' danger' if label == 'spam' else ''}'>{text}</button></form> ")
        return ("" if note else "<br>") + out

    def _learn_message(self, sess: dict, row_id: int, form: dict) -> Response:
        from mailguard.learning import Learner
        label = form.get("label", "")
        back = form.get("back", "/messages")
        if not back.startswith("/") or back.startswith("//"):
            back = "/messages"
        db = self.db()
        row = db.message_row(row_id)
        if row is None or label not in ("spam", "ham") or not (row["mailbox"] or "").startswith("relay:"):
            self.flash(sess, "err", "Eintrag nicht gefunden")
            return redirect(back)
        cfg = self.config()
        learner = Learner(db, cfg.learning if cfg else LearningConfig())
        item = learner.item(row["mailbox"], row["message_id"] or "")
        res = learner.feedback(row["mailbox"], label, item=item, address=row["from_addr"] or "")
        what = "Spam" if label == "spam" else "kein Spam"
        how = "" if item else " (nur Absender – Wortdaten dieser Mail sind nicht gespeichert)"
        extra = " – Absender steht jetzt auf der Allowlist" if res.get("allowlisted") else ""
        self.flash(sess, "ok", f"Als {what} gelernt: {e(row['from_addr'] or '?')}{how}{extra}")
        return redirect(back)

    # -- pages: messages ------------------------------------------------------------

    def page_messages(self, sess: dict, query: dict) -> Response:
        mailbox = query.get("mailbox", "")
        verdict = query.get("verdict", "")
        search = query.get("q", "")
        limit = min(int(query.get("limit", "200") or 200), 2000)
        sections = self.ini().sections()
        names = ([s.split(":", 1)[1] for s in sections if s.startswith("mailbox:")]
                 + ["relay:" + s.split(":", 1)[1] for s in sections if s.startswith("domain:")])
        opts = "".join(f"<option {'selected' if n == mailbox else ''}>{e(n)}</option>" for n in names)
        vopts = "".join(f"<option value='{k}' {'selected' if k == verdict else ''}>{v}</option>"
                        for k, v in VERDICT_LABELS.items())
        body = (f"<form class='card row' method='get'><select name='mailbox'><option value=''>alle Postfächer</option>"
                f"{opts}</select><select name='verdict'><option value=''>alle Ergebnisse</option>{vopts}</select>"
                f"<input type='text' name='q' placeholder='Absender oder Betreff' value='{e(search)}'>"
                f"<button>Filtern</button></form>")
        rows = self.db().messages(limit=limit, mailbox=mailbox or None, verdict=verdict or None,
                                  search=search or None)
        body += f"<p><small>{len(rows)} Einträge · Begründung per Klick auf den Betreff</small></p>"
        qs = "&".join(f"{k}={quote(v)}" for k, v in (("mailbox", mailbox), ("verdict", verdict), ("q", search)) if v)
        body += self._messages_table(rows, sess, back="/messages" + (f"?{qs}" if qs else ""))
        return Response(200, self.layout(sess, "Entscheidungen", body))

    # -- pages: learning & lists -------------------------------------------------------

    def page_learning(self, sess: dict, method: str, parts: list[str], form: dict) -> Response:
        db = self.db()
        cfg = self.config()
        from mailguard.learning import Learner
        learner = Learner(db, cfg.learning if cfg else LearningConfig())
        if method == "POST":
            action = parts[0] if parts else ""
            value = form.get("value", "").strip().lower().lstrip("@")
            if action == "list" and value:
                kind = form.get("kind")
                if kind in ("allow", "block"):
                    if form.get("op") == "remove":
                        db.list_remove(kind, value)
                        self.flash(sess, "ok", f"{e(value)} aus der {'Allow' if kind == 'allow' else 'Block'}list entfernt")
                    else:
                        db.list_add(kind, value, "web", note=form.get("note") or None)
                        self.flash(sess, "ok", f"{e(value)} zur {'Allow' if kind == 'allow' else 'Block'}list hinzugefügt")
            elif action == "reputation" and value:
                with db._lock, db.conn:
                    db.conn.execute("DELETE FROM reputation WHERE sender=?", (value,))
                self.flash(sess, "ok", f"Reputation von {e(value)} zurückgesetzt")
            elif action == "reset" and form.get("what") in ("bayes", "reputation", "all"):
                what = form["what"]
                learner.reset(bayes=what in ("bayes", "all"), reputation=what in ("reputation", "all"))
                self.flash(sess, "warn", f"Gelerntes zurückgesetzt: {e(what)}")
            return redirect("/learning")

        nspam, nham = learner.counts()
        need = cfg.learning.bayes_min_messages if cfg else 20
        body = (f"<div class='card'>Bayes-Filter: <b>{nspam}</b> Spam / <b>{nham}</b> Ham gelernt – "
                f"{'<b class=ham>aktiv</b>' if nspam >= need and nham >= need else f'aktiv ab je {need}'}<br>"
                "<small>Vortrainieren im Container: <code>mailguard learn bootstrap &lt;postfach&gt;</code></small></div>")

        body += "<h3>Absender-Reputation</h3><div class='card'><table><tr><th>Absender</th><th>Score</th>" \
                "<th>erwünscht</th><th>Spam</th><th>zuletzt</th><th></th></tr>"
        for sender, score, ham, spam, updated in learner.top_reputation(200):
            cls = "ham" if score < 0 else "spam"
            body += (f"<tr><td>{e(sender)}</td><td class='{cls}'>{score:+.1f}</td><td>{ham}</td><td>{spam}</td>"
                     f"<td>{e(updated[:10])}</td><td><form method='post' action='/learning/reputation'>{self.csrf(sess)}"
                     f"<input type='hidden' name='value' value='{e(sender)}'><button>zurücksetzen</button></form></td></tr>")
        body += "</table><small>negativ = vertrauenswürdig, positiv = Spam-Absender</small></div>"

        for kind, label in (("allow", "Allowlist"), ("block", "Blocklist")):
            fixed = (cfg.checks.allow_senders if kind == "allow" else cfg.checks.block_senders) if cfg else []
            body += f"<h3>{label}</h3><div class='card'><table><tr><th>Eintrag</th><th>Quelle</th><th>seit</th><th>Notiz</th><th></th></tr>"
            for v in fixed:
                body += f"<tr><td>{e(v)}</td><td>Config</td><td></td><td></td><td><small>unter Einstellungen</small></td></tr>"
            for entry in db.list_entries(kind):
                body += (f"<tr><td>{e(entry.value)}</td><td>{e(entry.source)}</td><td>{e(entry.created_at[:10])}</td>"
                         f"<td>{e(entry.note)}</td><td><form method='post' action='/learning/list'>{self.csrf(sess)}"
                         f"<input type='hidden' name='kind' value='{kind}'><input type='hidden' name='op' value='remove'>"
                         f"<input type='hidden' name='value' value='{e(entry.value)}'><button>entfernen</button></form></td></tr>")
            body += (f"</table><form class='row' method='post' action='/learning/list'>{self.csrf(sess)}"
                     f"<input type='hidden' name='kind' value='{kind}'><input type='text' name='value' "
                     f"placeholder='Adresse oder Domain'><input type='text' name='note' placeholder='Notiz (optional)'>"
                     f"<button>hinzufügen</button></form></div>")

        body += (f"<h3>Zurücksetzen</h3><div class='card'><form class='row' method='post' action='/learning/reset' "
                 f"onsubmit=\"return confirm('Wirklich zurücksetzen?')\">{self.csrf(sess)}<select name='what'>"
                 "<option value='bayes'>Bayes-Filter</option><option value='reputation'>Reputation</option>"
                 "<option value='all'>alles</option></select><button class='danger'>zurücksetzen</button></form></div>")
        return Response(200, self.layout(sess, "Lernen & Listen", body))

    # -- pages: mailboxes ---------------------------------------------------------------

    def _mailbox_values(self, ini: IniEditor, name: str) -> dict:
        sec = f"mailbox:{name}"
        d = MailboxConfig(name=name or "x")
        ssl = _bool(ini.get(sec, "ssl", ""), True)
        values = {}
        for key, _label, kind, _extra in MAILBOX_FIELDS:
            if key == "security":
                values[key] = "ssl" if ssl else "starttls"
            elif key == "password":
                values[key] = ""
            elif key == "dry_run":
                values[key] = _bool(ini.get(sec, key, ""), _bool(ini.get("general", "dry_run", ""), True))
            elif kind == "bool":
                values[key] = _bool(ini.get(sec, key, ""), getattr(d, key))
            else:
                values[key] = ini.get(sec, key, _d(d, key))
        if not ini.get(sec, "port", ""):
            values["port"] = "993" if ssl else "143"
        return values

    def page_mailbox(self, sess: dict, method: str, parts: list[str], form: dict) -> Response:
        is_new = not parts or parts[0] == "new"
        name = "" if is_new else parts[0]
        ini, env = self.ini(), self.env()
        sec = f"mailbox:{name}"
        if not is_new and not ini.has_section(sec):
            return Response(404, self.layout(sess, "Nicht gefunden", "<p>Postfach nicht gefunden.</p>"))
        action = parts[1] if len(parts) > 1 else ""

        if method == "POST" and action == "delete":
            if ini.get(sec, "password", "") == f"${{{env_name_for(name)}}}":
                env.delete(env_name_for(name))
            ini.remove_section(sec)
            # removing must not be blocked by unrelated problems elsewhere in the config
            self._save_unchecked(ini, env)
            self.flash(sess, "ok", f"Postfach {e(name)} entfernt (die Mails selbst bleiben unberührt)")
            return redirect("/")

        if method == "POST" and action == "test":
            return self._mailbox_test(sess, name)

        if method == "POST":
            if is_new:
                name = form.get("name", "").strip()
                import re
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
                    self.flash(sess, "err", "Ungültiger Name (Buchstaben, Ziffern, - und _)")
                    return redirect("/mailbox/new")
                sec = f"mailbox:{name}"
                if ini.has_section(sec):
                    self.flash(sess, "err", f"Postfach {e(name)} gibt es schon")
                    return redirect("/mailbox/new")
                ini.add_section(sec)
            current = self._mailbox_values(ini, name)
            for key, _label, kind, _extra in MAILBOX_FIELDS:
                if key == "security":
                    ssl = form.get("security", "ssl") == "ssl"
                    ini.set(sec, "ssl", "true" if ssl else "false")
                    ini.set(sec, "starttls", "false" if ssl else "true")
                elif key == "password":
                    if form.get("password"):
                        var = env_name_for(name)
                        env.set(var, form["password"])
                        ini.set(sec, "password", f"${{{var}}}")
                elif kind == "bool":
                    value = key in form
                    if is_new or value != current[key]:
                        ini.set(sec, key, "true" if value else "false")
                else:
                    value = form.get(key, "").strip()
                    if is_new or value != str(current[key]):
                        ini.set(sec, key, value)
            problems = self.save(ini, env)
            if problems:
                self.flash(sess, "err", "Nicht gespeichert:<br>" + "<br>".join(e(p) for p in problems))
                return Response(200, self._mailbox_form(sess, name, is_new, form))
            self.flash(sess, "ok", f"Postfach {e(name)} gespeichert – der Filterdienst übernimmt die Änderung "
                                   "automatisch (innerhalb weniger Sekunden)")
            return redirect(f"/mailbox/{quote(name)}")

        return Response(200, self._mailbox_form(sess, name, is_new))

    def _save_unchecked(self, ini: IniEditor, env: EnvEditor) -> list[str]:
        atomic_write(self.env_path, env.text(), owner=SERVICE_USER)
        atomic_write(self.config_path, ini.text(), owner=SERVICE_USER)
        return []

    def _mailbox_form(self, sess: dict, name: str, is_new: bool, posted: dict | None = None) -> str:
        ini = self.ini()
        values = self._mailbox_values(ini, name) if not is_new else {
            "host": "imap.ionos.de", "port": "993", "security": "ssl", "username": "", "password": "",
            "watch_folders": "INBOX", "spam_folder": "Spam", "phishing_folder": "Phishing",
            "suspect_folder": "Verdacht", "move_suspect": True, "set_flags": True, "learn": True,
            "dry_run": True, "enabled": True, "poll_interval": "120"}
        if posted:
            for key, _l, kind, _x in MAILBOX_FIELDS:
                values[key] = (key in posted) if kind == "bool" else posted.get(key, values.get(key, ""))
        has_pw = bool(ini.get(f"mailbox:{name}", "password", "")) if not is_new else False
        body = f"<form method='post' class='card'>{self.csrf(sess)}"
        if is_new:
            body += ("<label>Kurzname (z. B. privat, arbeit)</label>"
                     f"<input type='text' name='name' value='{e((posted or {}).get('name', ''))}'>")
        body += _render_fields(MAILBOX_FIELDS, values, secret_set={"password": has_pw})
        body += "<p><button>Speichern</button></p></form>"
        if not is_new:
            body += (f"<div class='card row'><form method='post' action='/mailbox/{quote(name)}/test'>{self.csrf(sess)}"
                     "<button>Verbindung testen &amp; Ordner anzeigen</button></form>"
                     f"<form method='post' action='/mailbox/{quote(name)}/delete' onsubmit=\"return confirm("
                     f"'Postfach {e(name)} aus der Konfiguration entfernen?')\">{self.csrf(sess)}"
                     "<button class='danger'>Postfach entfernen</button></form></div>")
        return self.layout(sess, "Neues Postfach" if is_new else f"Postfach {name}", body)

    def _mailbox_test(self, sess: dict, name: str) -> Response:
        from mailguard.collector import connect
        from mailguard.config import load_env_file
        load_env_file(self.env_path, override=True)
        try:
            cfg = load_config(self.config_path)
            mb = cfg.mailbox(name)
            client = connect(mb, timeout=20)
            folders = sorted(f[2] for f in client.list_folders())
            caps = set(client.capabilities())
            client.logout()
            missing = [f for f in mb.watch_folders + [mb.spam_folder, mb.phishing_folder] if f and f not in folders]
            self.flash(sess, "ok", f"Login erfolgreich (IDLE: {'ja' if b'IDLE' in caps else 'nein'}). Ordner: "
                                   + ", ".join(e(f) for f in folders)
                                   + (f"<br>Noch nicht vorhanden (wird angelegt): {e(', '.join(missing))}" if missing else ""))
        except Exception as exc:
            self.flash(sess, "err", f"Verbindung fehlgeschlagen: {e(exc)}")
        return redirect(f"/mailbox/{quote(name)}")

    # -- pages: settings ----------------------------------------------------------------

    def page_settings(self, sess: dict, method: str, form: dict, query: dict) -> Response:
        ini, env = self.ini(), self.env()
        if method == "POST":
            section = form.get("section", "")
            spec = next((f for s, _t, f in SETTINGS + RELAY_SETTINGS if s == section), None)
            if spec is None:
                return redirect("/settings")
            back = "/relay" if section == "relay" else f"/settings#{section}"
            if form.get("test_llm"):
                return self._llm_test(sess)
            for key, _label, kind, extra in spec:
                current = ini.get(section, key, None)
                if kind == "secret":
                    if form.get(key):
                        ref = ini.get(section, key, "")
                        var = ref[2:-1] if ref.startswith("${") and ref.endswith("}") else extra
                        env.set(var, form[key])
                        ini.set(section, key, f"${{{var}}}")
                    continue
                if kind == "bool":
                    value = "true" if key in form else "false"
                    effective = _bool(current or "", default_for(section, key) is True or
                                      str(default_for(section, key)).lower() == "true")
                    if (value == "true") != effective:
                        ini.set(section, key, value)
                    continue
                value = form.get(key, "").strip()
                if value != (current if current is not None else str(default_for(section, key))):
                    ini.set(section, key, value)
            problems = self.save(ini, env)
            if problems:
                self.flash(sess, "err", "Nicht gespeichert:<br>" + "<br>".join(e(p) for p in problems))
            else:
                self.flash(sess, "ok", "Gespeichert – der Filterdienst übernimmt die Änderung automatisch")
            return redirect(back)

        body = ""
        for section, title, spec in SETTINGS:
            values, secret_set = {}, {}
            for key, _label, kind, extra in spec:
                raw = ini.get(section, key, None)
                if kind == "secret":
                    secret_set[key] = bool(raw)
                    values[key] = ""
                elif kind == "bool":
                    d = default_for(section, key)
                    values[key] = _bool(raw or "", d is True or str(d).lower() == "true")
                else:
                    values[key] = raw if raw is not None else default_for(section, key)
            extra_btn = ("<button name='test_llm' value='1'>KI testen (gespeicherter Stand)</button>"
                         if section == "llm" else "")
            body += (f"<form method='post' class='card' id='{section}'>{self.csrf(sess)}"
                     f"<input type='hidden' name='section' value='{section}'><h3>{e(title)}</h3>"
                     + _render_fields(spec, values, secret_set)
                     + f"<p class='row'><button>Speichern</button>{extra_btn}</p></form>")
        return Response(200, self.layout(sess, "Einstellungen", body))

    def _llm_test(self, sess: dict) -> Response:
        from mailguard.config import load_env_file
        from mailguard.llm import LLMGate, create_provider
        from mailguard.message import parse_message
        load_env_file(self.env_path, override=True)
        try:
            cfg = load_config(self.config_path, check_secrets=False)
            if cfg.llm.provider == "none":
                self.flash(sess, "warn", "Kein KI-Anbieter gewählt")
                return redirect("/settings#llm")
            gate = LLMGate(cfg.llm, create_provider(cfg.llm))
            start = time.monotonic()
            result, note = gate.classify(parse_message(
                b"From: Paket Service <info@dhl-zustellung-info.example>\r\nSubject: Ihr Paket konnte nicht "
                b"zugestellt werden\r\n\r\nBitte bestaetigen Sie Ihre Adresse und zahlen Sie 1,99 EUR "
                b"Gebuehr innerhalb von 24 Stunden: http://dhl-paket.example/track\r\n"), [])
            gate.close()
            took = time.monotonic() - start
            if result:
                self.flash(sess, "ok", f"KI antwortet in {took:.1f}s: <b>{e(result.classification)}</b> "
                                       f"({result.confidence:.2f}) – {e(result.summary)}")
            else:
                self.flash(sess, "err", f"KI-Test fehlgeschlagen nach {took:.1f}s: {e(note)}")
        except Exception as exc:
            self.flash(sess, "err", f"KI-Test fehlgeschlagen: {e(exc)}")
        return redirect("/settings#llm")

    # -- pages: raw config ---------------------------------------------------------------

    def page_raw_config(self, sess: dict, method: str, form: dict) -> Response:
        if method == "POST":
            text = form.get("text", "").replace("\r\n", "\n")
            problems = self.save(IniEditor(text), self.env())
            if problems:
                self.flash(sess, "err", "Nicht gespeichert:<br>" + "<br>".join(e(p) for p in problems))
                return Response(200, self._raw_form(sess, text))
            self.flash(sess, "ok", "config.ini gespeichert – der Filterdienst übernimmt die Änderung automatisch")
            return redirect("/config")
        return Response(200, self._raw_form(sess, self.ini().text()))

    def _raw_form(self, sess: dict, text: str) -> str:
        names = ", ".join(e(k) for k in self.env().items())
        body = (f"<form method='post' class='card'>{self.csrf(sess)}<p><small>Direkte Bearbeitung von "
                f"{e(self.config_path)}. Wird vor dem Speichern geprüft. Secrets stehen in {e(self.env_path)} "
                f"(vorhanden: {names or '–'}) und werden hier nicht angezeigt.</small></p>"
                f"<textarea name='text' rows='40' style='font-family:monospace'>{e(text)}</textarea>"
                "<p><button>Prüfen &amp; speichern</button></p></form>")
        return self.layout(sess, "config.ini", body)

    # -- pages: relay (MX) -------------------------------------------------------------

    @staticmethod
    def _learn_addresses_html(cfg) -> str:
        """Where to forward misjudged mails (spam@<hostname> …) – easy to mistype as spam@<domain>."""
        learn = cfg.relay.learn_addresses() if cfg else {}
        if not learn:
            return ""
        label = {"spam": "Spam", "ham": "Kein Spam"}
        items = " · ".join(f"{label[kind]}: <code>{e(addr)}</code>" for addr, kind in learn.items())
        return (f"<p><small>Falsch bewertet? Weiterleiten (am besten als Anhang) an {items} – "
                f"nicht an die Adresse unter der eigenen Domain, die kennt dein Mailanbieter nicht.</small></p>")

    def page_relay_setup(self, sess: dict, method: str, form: dict) -> Response:
        """Guided setup check: every step with findings and what to do about it."""
        from mailguard.relay import setupcheck
        if method == "POST":
            from mailguard.config import load_env_file
            load_env_file(self.env_path, override=True)
            try:
                cfg = load_config(self.config_path, check_secrets=False)
            except ConfigError as exc:
                self.flash(sess, "err", "Die Konfiguration ist fehlerhaft:<br>" + "<br>".join(e(p) for p in exc.problems))
                return redirect("/relay/setup")
            steps = setupcheck.run(cfg, run_delivery=form.get("delivery") == "on")
            with self._lock:
                self._setup_result = (time.strftime("%d.%m.%Y %H:%M:%S"), steps)
            return redirect("/relay/setup")
        with self._lock:
            result = getattr(self, "_setup_result", None)
        body = ("<div class='card'>Die Prüfung geht alles durch, was der Relay-Modus braucht – in der Reihenfolge, "
                "in der man es einrichtet. Bei jedem Problem steht dabei, was zu tun ist; DNS-Einträge zum Abtippen. "
                "Nach einer Änderung einfach erneut prüfen (DNS-Änderungen brauchen manchmal ein paar Minuten)."
                f"<form method='post' action='/relay/setup' style='margin-top:.6rem'>{self.csrf(sess)}"
                "<label class='row'><input type='checkbox' name='delivery' checked> Zustellziele mit testen "
                "(Verbindung zum Mailserver bzw. IMAP-Login, dauert etwas länger)</label>"
                "<button>Einrichtung jetzt prüfen</button></form></div>")
        if result is None:
            return Response(200, self.layout(sess, "Einrichtung prüfen", body))
        when, steps = result
        icon = {True: "✓", False: "✗", None: "!"}
        cls = {True: "ham", False: "spam", None: "suspect"}
        badge = {"ok": ("ok", "in Ordnung"), "warn": ("warn", "Hinweis"), "fail": ("err", "muss behoben werden")}
        good = sum(st.status == "ok" for st in steps)
        failed = [st for st in steps if st.status == "fail"]
        summary = (f"<div class='flash {'err' if failed else 'ok'}'><b>{good} von {len(steps)} Schritten in "
                   f"Ordnung</b> (geprüft {e(when)})")
        if failed:
            summary += f" – weiter mit Schritt {steps.index(failed[0]) + 1}: <b>{e(failed[0].title)}</b>"
        else:
            summary += " – keine Fehler gefunden" + (", nur Hinweise" if good < len(steps) else "")
        body += summary + "</div>"
        for n, st in enumerate(steps, 1):
            kind, label = badge[st.status]
            body += (f"<div class='card' id='{e(st.key)}'><h3 style='margin-top:0'>{n}. {e(st.title)} "
                     f"<span class='badge {kind}'>{label}</span></h3><ul style='list-style:none;padding-left:0'>")
            body += "".join(f"<li><b class='{cls[f.ok]}'>{icon[f.ok]}</b> {e(f.text)}</li>" for f in st.findings)
            body += "</ul>"
            fix = list(dict.fromkeys(st.fix))
            records = list(dict.fromkeys(st.records))
            if (fix or records) and st.status != "ok":
                body += "<div class='flash warn'><b>So geht's:</b><br>" + "<br>".join(e(x) for x in fix)
                if records:
                    body += "<pre style='background:#fff;padding:.4rem;overflow-x:auto'>" + "\n".join(
                        e(r) for r in records) + "</pre>"
                body += "</div>"
            if st.links:
                body += " · ".join(f"<a href='{e(href)}'>{e(lbl)}</a>" for lbl, href in dict.fromkeys(st.links))
            body += "</div>"
        return Response(200, self.layout(sess, "Einrichtung prüfen", body))

    def _domain_names(self, ini: IniEditor) -> list[str]:
        return [sec.split(":", 1)[1] for sec in ini.sections() if sec.startswith("domain:")]

    def page_relay(self, sess: dict, method: str, parts: list[str], form: dict) -> Response:
        if parts and parts[0] == "domain":
            return self.page_domain(sess, method, parts[1:], form)
        if parts and parts[0] == "setup":
            return self.page_relay_setup(sess, method, form)
        if method == "POST" and parts and parts[0] == "flush":
            from mailguard.relay.postfix import flush_queue
            out = flush_queue()
            self.flash(sess, "ok", "Warteschlange wird zugestellt" + (f": {e(out)}" if out else ""))
            return redirect("/relay")
        ini = self.ini()
        cfg = self.config()
        body = ("<div class='card'><b>Einrichtung prüfen:</b> geht Schritt für Schritt alles durch, was ein "
                "funktionierender Relay braucht (Postfix, Port 25, DNS, Blocklisten, MX, SPF, Zustellung) und sagt "
                "genau, was fehlt. <a href='/relay/setup'>Zur Einrichtungsprüfung →</a></div>")
        if not _bool(ini.get("relay", "enabled", ""), False):
            body += ("<div class='flash warn'>Der Relay-Modus ist aus. So geht's los:<ol>"
                     "<li>Im Container einmalig <code>mailguard relay setup</code> (installiert Postfix)</li>"
                     "<li>Unten den öffentlichen Namen (hostname) eintragen und eine Domain anlegen – "
                     "am besten mit Dry-Run</li><li>Relay aktivieren und speichern</li>"
                     "<li>Port 25 im Router auf den Container weiterleiten, MX-Record der Domain auf den "
                     "hostname setzen, „DNS prüfen“</li></ol></div>")
        states = {u: _systemctl_active(u) for u in ("postfix", "mailguard-relay")}
        body += "<div class='card'>" + " · ".join(
            f"{u}: <b class='{'ham' if st == 'active' else 'spam'}'>{e(st)}</b>" for u, st in states.items())
        from mailguard.relay.postfix import queue_summary
        q = queue_summary()
        if q["error"]:
            body += f" · Warteschlange: <small>{e(q['error'][:150])}</small>"
        else:
            body += f" · Warteschlange: <b>{q['total']}</b> Mail(s), {len(q['deferred'])} verzögert"
        counts = self.db().quarantine_counts()
        body += (f" · <a href='/quarantine'>Quarantäne: {counts.get('held', 0)}</a>"
                 f"<form method='post' action='/relay/flush' style='display:inline;margin-left:1rem'>"
                 f"{self.csrf(sess)}<button>Warteschlange jetzt zustellen</button></form>")
        if q["deferred"]:
            body += "<table><tr><th>ID</th><th>An</th><th>Grund</th></tr>" + "".join(
                f"<tr><td>{e(it['id'])}</td><td>{e(it['to'])}</td><td><small>{e(it['reason'][:200])}</small></td></tr>"
                for it in q["deferred"][:20]) + "</table>"
        body += "</div>"

        body += "<h3>Domains</h3><div class='grid'>"
        overview = self.db().mailbox_overview(7)
        for name in self._domain_names(ini):
            sec = f"domain:{name}"
            dry = _bool(ini.get(sec, "dry_run", ""), _bool(ini.get("general", "dry_run", ""), True))
            enabled = _bool(ini.get(sec, "enabled", ""), True)
            delivery = ini.get(sec, "delivery", "smtp") or "smtp"
            target = (ini.get(sec, "deliver_to", "") if delivery == "smtp"
                      else "IMAP: " + (ini.get(sec, "mailbox_map", "") or ini.get(sec, "catchall_mailbox", "")))
            stats = overview.get(f"relay:{name}", {"verdicts": {}, "last": None})
            counts_txt = " · ".join(f"<span class='{k}'>{VERDICT_LABELS[k]}: {stats['verdicts'].get(k, 0)}</span>"
                                    for k in ("ham", "suspect", "spam", "phishing"))
            state = "deaktiviert" if not enabled else ("Dry-Run" if dry else "aktiv")
            body += (f"<div class='card'><b><a href='/relay/domain/{quote(name)}'>{e(name)}</a></b> "
                     f"<span class='badge'>{state}</span><br><small>→ {e(target[:80])}</small><p>{counts_txt}</p>"
                     f"<a href='/messages?mailbox={quote('relay:' + name)}'>Entscheidungen ansehen</a></div>")
        body += "<div class='card'><a href='/relay/domain/new'>+ Domain hinzufügen</a></div></div>"
        learn = cfg.relay.learn_addresses() if cfg else {}
        if learn:
            addrs = " · ".join(f"<code>{e(a)}</code> ({'Spam' if lbl == 'spam' else 'kein Spam'})"
                               for a, lbl in learn.items())
            body += ("<div class='card'><b>Lernen per Weiterleitung:</b> " + addrs + "<br><small>Falsch bewertete "
                     "Mails an diese Adressen weiterleiten – am besten „als Anhang“, dann ist es exakt. Nur Absender "
                     "der eigenen Domains (DMARC/SPF/DKIM pass). Alternativ: Knöpfe „Spam“/„Kein Spam“ unter "
                     "<a href='/messages'>Entscheidungen</a>.</small></div>")

        for section, title, spec in RELAY_SETTINGS:
            values = {}
            for key, _label, kind, _extra in spec:
                raw = ini.get(section, key, None)
                if kind == "bool":
                    d = default_for(section, key)
                    values[key] = _bool(raw or "", d is True or str(d).lower() == "true")
                else:
                    values[key] = raw if raw is not None else default_for(section, key)
            body += (f"<form method='post' action='/settings' class='card' id='{section}'>{self.csrf(sess)}"
                     f"<input type='hidden' name='section' value='{section}'><h3>{e(title)}</h3>"
                     + _render_fields(spec, values) + "<p><button>Speichern</button></p></form>")
        body += ("<div class='card'><small>Änderungen werden automatisch an Postfix übergeben "
                 "(Dienst mailguard-relay-apply). Zertifikat von Let's Encrypt: <code>mailguard relay cert</code> "
                 "(Port 80 muss dafür von außen erreichbar sein).</small></div>")
        if cfg is None:
            body = "<div class='flash err'>Die Konfiguration ist fehlerhaft – siehe Übersicht.</div>" + body
        return Response(200, self.layout(sess, "Relay (MX)", body))

    def _domain_values(self, ini: IniEditor, name: str) -> dict:
        sec = f"domain:{name}"
        d = DomainConfig(name=name or "x")
        values = {}
        for key, _label, kind, _extra in DOMAIN_FIELDS:
            if kind == "secret":
                values[key] = ""
            elif key == "dry_run":
                values[key] = _bool(ini.get(sec, key, ""), _bool(ini.get("general", "dry_run", ""), True))
            elif kind == "bool":
                values[key] = _bool(ini.get(sec, key, ""), getattr(d, key))
            elif key == "mailbox_map":
                values[key] = ini.get(sec, key, "")
            else:
                values[key] = ini.get(sec, key, _d(d, key))
        return values

    def page_domain(self, sess: dict, method: str, parts: list[str], form: dict) -> Response:
        import re
        is_new = not parts or parts[0] == "new"
        name = "" if is_new else parts[0].lower()
        ini, env = self.ini(), self.env()
        sec = f"domain:{name}"
        if not is_new and not ini.has_section(sec):
            return Response(404, self.layout(sess, "Nicht gefunden", "<p>Domain nicht gefunden.</p>"))
        action = parts[1] if len(parts) > 1 else ""
        var = "MAILGUARD_RELAY_PW_" + re.sub(r"[^A-Z0-9]", "_", name.upper())

        if method == "POST" and action == "delete":
            if ini.get(sec, "deliver_password", "") == f"${{{var}}}":
                env.delete(var)
            ini.remove_section(sec)
            self._save_unchecked(ini, env)
            self.flash(sess, "ok", f"Domain {e(name)} entfernt – Postfix nimmt für sie keine Mails mehr an")
            return redirect("/relay")
        if method == "POST" and action in ("test", "dns"):
            return self._domain_check(sess, name, action)

        if method == "POST":
            if is_new:
                name = form.get("name", "").strip().lower().rstrip(".")
                if not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", name):
                    self.flash(sess, "err", "Ungültiger Domainname")
                    return redirect("/relay/domain/new")
                sec = f"domain:{name}"
                var = "MAILGUARD_RELAY_PW_" + re.sub(r"[^A-Z0-9]", "_", name.upper())
                if ini.has_section(sec):
                    self.flash(sess, "err", f"Domain {e(name)} gibt es schon")
                    return redirect("/relay/domain/new")
                ini.add_section(sec)
            current = self._domain_values(ini, name)
            for key, _label, kind, _extra in DOMAIN_FIELDS:
                if kind == "secret":
                    if form.get(key):
                        env.set(var, form[key])
                        ini.set(sec, key, f"${{{var}}}")
                elif kind == "bool":
                    value = key in form
                    if is_new or value != current[key]:
                        ini.set(sec, key, "true" if value else "false")
                else:
                    value = form.get(key, "").strip()
                    if kind == "text":
                        value = ", ".join(x.strip() for x in re.split(r"[,\n]", value) if x.strip())
                    if is_new or value != str(current[key]):
                        ini.set(sec, key, value)
            problems = self.save(ini, env)
            if problems:
                self.flash(sess, "err", "Nicht gespeichert:<br>" + "<br>".join(e(p) for p in problems))
                return Response(200, self._domain_form(sess, name, is_new, form))
            self.flash(sess, "ok", f"Domain {e(name)} gespeichert – Postfix und Relay-Filter übernehmen die "
                                   "Änderung automatisch")
            return redirect(f"/relay/domain/{quote(name)}")
        return Response(200, self._domain_form(sess, name, is_new))

    def _domain_form(self, sess: dict, name: str, is_new: bool, posted: dict | None = None) -> str:
        ini = self.ini()
        values = self._domain_values(ini, name) if not is_new else {
            "enabled": True, "delivery": "imap", "mailbox_map": "", "catchall_mailbox": "", "deliver_to": "",
            "deliver_tls": "may", "deliver_username": "", "deliver_password": "", "recipients": "verify",
            "recipient_list": "", "on_suspect": "tag", "on_spam": "quarantine", "on_phishing": "quarantine",
            "dry_run": True}
        if posted:
            for key, _l, kind, _x in DOMAIN_FIELDS:
                values[key] = (key in posted) if kind == "bool" else posted.get(key, values.get(key, ""))
        has_pw = bool(ini.get(f"domain:{name}", "deliver_password", "")) if not is_new else False
        mailboxes = [s.split(":", 1)[1] for s in ini.sections() if s.startswith("mailbox:")]
        body = f"<form method='post' class='card'>{self.csrf(sess)}"
        if is_new:
            body += ("<label>Domain (z. B. meine-domain.de)</label>"
                     f"<input type='text' name='name' value='{e((posted or {}).get('name', ''))}'>")
        body += (f"<p><small>Vorhandene Postfächer für IMAP-Zustellung: {e(', '.join(mailboxes) or '– keine –')} "
                 "(<a href='/mailbox/new'>Postfach anlegen</a>). Ein Postfach, das nur als Ziel dient, kann "
                 "„Postfach aktiv“ ausgeschaltet haben.</small></p>")
        body += _render_fields(DOMAIN_FIELDS, values, secret_set={"deliver_password": has_pw})
        body += "<p><button>Speichern</button></p></form>"
        if not is_new:
            q = quote(name)
            body += (f"<div class='card row'><form method='post' action='/relay/domain/{q}/test'>{self.csrf(sess)}"
                     "<button>Zustellung testen</button></form>"
                     f"<form method='post' action='/relay/domain/{q}/dns'>{self.csrf(sess)}"
                     "<button>DNS prüfen (MX, A, PTR)</button></form>"
                     f"<form method='post' action='/relay/domain/{q}/delete' onsubmit=\"return confirm("
                     f"'Domain {e(name)} entfernen?')\">{self.csrf(sess)}"
                     "<button class='danger'>Domain entfernen</button></form></div>")
        return self.layout(sess, "Neue Domain" if is_new else f"Domain {name}", body)

    def _domain_check(self, sess: dict, name: str, what: str) -> Response:
        from mailguard.config import load_env_file
        from mailguard.relay import diagnose
        load_env_file(self.env_path, override=True)
        try:
            cfg = load_config(self.config_path, check_secrets=False)
            dom = cfg.domain(name)
            if dom is None:
                raise ValueError("Domain nicht in der gespeicherten Konfiguration")
            findings = (diagnose.check_server(cfg) + diagnose.check_dns(cfg, name) if what == "dns"
                        else diagnose.test_delivery(cfg, dom))
        except Exception as exc:
            self.flash(sess, "err", f"Prüfung fehlgeschlagen: {e(exc)}")
            return redirect(f"/relay/domain/{quote(name)}")
        icon = {True: "✓", False: "✗", None: "!"}
        kind = "err" if any(f.ok is False for f in findings) else "ok"
        self.flash(sess, kind, "<br>".join(f"{icon[f.ok]} {e(f.text)}" for f in findings))
        return redirect(f"/relay/domain/{quote(name)}")

    # -- pages: quarantine ----------------------------------------------------------------

    def _quarantine(self):
        from mailguard.learning import Learner
        from mailguard.relay.quarantine import Quarantine
        cfg = self.config()
        db = self.db()
        database = cfg.general.database if cfg else GeneralConfig().database
        port = cfg.relay.reinject_port if cfg else RelayConfig().reinject_port
        return Quarantine(db, database, port, Learner(db, cfg.learning if cfg else LearningConfig()))

    def page_quarantine(self, sess: dict, method: str, parts: list[str], form: dict, query: dict) -> Response:
        q = self._quarantine()
        db = self.db()
        if method == "POST":
            ids = [int(x) for x in (form.get("ids", "") or "").split(",") if x.strip().isdigit()]
            op = form.get("op", "")
            done, errors = 0, []
            for qid in ids:
                try:
                    if op == "release":
                        q.release(qid)
                    elif op == "delete":
                        q.delete(qid)
                    done += 1
                except Exception as exc:
                    errors.append(f"#{qid}: {exc}")
            if done:
                self.flash(sess, "ok", f"{done} Mail(s) {'freigegeben und zugestellt' if op == 'release' else 'gelöscht'}")
            if errors:
                self.flash(sess, "err", "<br>".join(e(x) for x in errors))
            return redirect("/quarantine")
        if parts and parts[0].isdigit():
            return self._quarantine_detail(sess, q, int(parts[0]))
        state = query.get("state", "held")
        search = query.get("q", "")
        rows = db.quarantine_list(state=None if state == "all" else state, search=search or None, limit=500)
        sopts = "".join(f"<option value='{k}' {'selected' if k == state else ''}>{v}</option>" for k, v in
                        (("held", "zurückgehalten"), ("released", "freigegeben"), ("deleted", "gelöscht"),
                         ("expired", "abgelaufen"), ("all", "alle")))
        body = (f"<form class='card row' method='get'><select name='state'>{sopts}</select>"
                f"<input type='text' name='q' placeholder='Absender, Empfänger, Betreff' value='{e(search)}'>"
                "<button>Filtern</button></form>")
        body += "<div class='card'><table><tr><th>Zeit (UTC)</th><th>Ergebnis</th><th>Von</th><th>An</th>" \
                "<th>Betreff</th><th></th></tr>"
        for r in rows:
            rcpts = ", ".join(json.loads(r["recipients"]))
            reasons = json.loads(r["reasons"] or "[]")
            actions = ""
            if r["state"] == "held":
                actions = "".join(
                    f"<form method='post' style='display:inline'>{self.csrf(sess)}<input type='hidden' name='ids' "
                    f"value='{r['id']}'><input type='hidden' name='op' value='{op}'><button {cls}>{label}</button></form> "
                    for op, label, cls in (("release", "freigeben", ""), ("delete", "löschen", "class='danger'")))
            else:
                actions = f"<small>{e(QUARANTINE_STATES.get(r['state'], r['state']))}</small>"
            body += (f"<tr><td>{e(r['created_at'][:16].replace('T', ' '))}</td>"
                     f"<td class='{e(r['verdict'])}'>{e(VERDICT_LABELS.get(r['verdict'], r['verdict']))} {r['score']:g}</td>"
                     f"<td>{e(r['from_addr'] or r['envelope_from'])}<br><small>{e(r['client_ip'])}</small></td>"
                     f"<td>{e(rcpts)}</td><td><details><summary>{e(r['subject'] or '(ohne Betreff)')}</summary><small>"
                     + "<br>".join(e(x) for x in reasons) + f"</small></details><a href='/quarantine/{r['id']}'>"
                     f"<small>Header ansehen</small></a></td><td>{actions}</td></tr>")
        if not rows:
            body += "<tr><td colspan='6'><small>Keine Einträge.</small></td></tr>"
        body += "</table></div>"
        held = [str(r["id"]) for r in rows if r["state"] == "held"]
        if held:
            body += (f"<div class='card row'><form method='post' onsubmit=\"return confirm('Alle {len(held)} angezeigten "
                     f"Mails löschen?')\">{self.csrf(sess)}<input type='hidden' name='ids' value='{','.join(held)}'>"
                     "<input type='hidden' name='op' value='delete'><button class='danger'>alle angezeigten löschen"
                     "</button></form><small>Freigeben lernt den Absender als erwünscht, Löschen bestätigt Spam."
                     "</small></div>")
        return Response(200, self.layout(sess, "Quarantäne", body))

    def _quarantine_detail(self, sess: dict, q, qid: int) -> Response:
        row = self.db().quarantine_get(qid)
        if row is None:
            return Response(404, self.layout(sess, "Nicht gefunden", "<p>Eintrag nicht gefunden.</p>"))
        body = (f"<div class='card'><b class='{e(row['verdict'])}'>{e(VERDICT_LABELS.get(row['verdict']))}</b> "
                f"(Score {row['score']:g}) · Status: {e(QUARANTINE_STATES.get(row['state'], row['state']))} · Client-IP {e(row['client_ip'])} · "
                f"Envelope-From {e(row['envelope_from'] or '<>')}<br>An: {e(', '.join(json.loads(row['recipients'])))}"
                "<ul>" + "".join(f"<li>{e(x)}</li>" for x in json.loads(row["reasons"])) + "</ul></div>")
        if row["state"] == "held":
            try:
                head = q.raw(row).split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
            except OSError as exc:
                head = f"Datei nicht lesbar: {exc}"
            body += (f"<h3>Header</h3><div class='card'><pre style='white-space:pre-wrap;font-size:.8rem'>{e(head)}"
                     "</pre><small>Der Inhalt der Mail wird aus Sicherheitsgründen nicht angezeigt.</small></div>")
            body += "<div class='card row'>" + "".join(
                f"<form method='post' action='/quarantine'>{self.csrf(sess)}<input type='hidden' name='ids' "
                f"value='{row['id']}'><input type='hidden' name='op' value='{op}'><button {cls}>{label}</button></form>"
                for op, label, cls in (("release", "freigeben &amp; zustellen", ""),
                                       ("delete", "löschen", "class='danger'"))) + "</div>"
        return Response(200, self.layout(sess, f"Quarantäne #{qid}", body))

    def page_release_link(self, method: str, path: str, ip: str) -> Response:
        """Release link from the quarantine report: /q/<id>/<token>, no login, token is the key."""
        parts = [p for p in path.split("/") if p]
        bad = Response(404, self.layout(None, "Link ungültig",
                                        "<div class='card'>Dieser Link ist ungültig oder abgelaufen.</div>"))
        if len(parts) != 3 or not parts[1].isdigit():
            return bad
        with self._lock:
            recent = [t for t in self.failures.get(f"q:{ip}", []) if time.time() - t < 300]
            self.failures[f"q:{ip}"] = recent
            if len(recent) >= 20:
                return bad
        row = self.db().quarantine_get(int(parts[1]))
        if row is None or not hmac.compare_digest(row["token"], parts[2]):
            with self._lock:
                self.failures.setdefault(f"q:{ip}", []).append(time.time())
            return bad
        info = (f"<p><b>Von:</b> {e(row['from_addr'] or row['envelope_from'])}<br><b>An:</b> "
                f"{e(', '.join(json.loads(row['recipients'])))}<br><b>Betreff:</b> {e(row['subject'])}<br>"
                f"<b>Bewertung:</b> {e(VERDICT_LABELS.get(row['verdict']))} (Score {row['score']:g})</p>")
        if row["state"] != "held":
            return Response(200, self.layout(None, "Quarantäne", f"<div class='card'>{info}<p>Diese Mail wurde "
                                                                  f"bereits bearbeitet ({e(row['state'])}).</p></div>"))
        if method == "POST":
            try:
                self._quarantine().release(row["id"])
                msg = "<div class='flash ok'>Freigegeben – die Mail wird jetzt zugestellt.</div>"
            except Exception as exc:
                msg = f"<div class='flash err'>Freigabe fehlgeschlagen: {e(exc)}</div>"
            return Response(200, self.layout(None, "Quarantäne", f"{msg}<div class='card'>{info}</div>"))
        return Response(200, self.layout(None, "Mail freigeben",
            f"<div class='card'>{info}<form method='post'><button>Mail freigeben und zustellen</button></form>"
            "<p><small>Nur freigeben, wenn du den Absender kennst und die Mail erwartest.</small></p></div>"))

    # -- pages: service --------------------------------------------------------------------

    def page_service(self, sess: dict) -> Response:
        body = "<div class='card'>"
        for unit in ("mailguard", "mailguard-web", "mailguard-relay", "postfix", "ollama"):
            state = _systemctl_active(unit)
            if state in ("", "unknown", "inactive") and unit in ("ollama", "mailguard-relay", "postfix"):
                continue
            body += f"{e(unit)}: <b class='{'ham' if state == 'active' else 'spam'}'>{e(state)}</b><br>"
        body += "</div>"
        try:
            out = subprocess.run(["journalctl", "-u", "mailguard", "-u", "mailguard-relay", "-n", "150",
                                  "--no-pager", "-o", "short-iso"],
                                 capture_output=True, text=True, timeout=10)
            logtext = out.stdout or out.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            logtext = f"Log nicht lesbar: {exc}"
        if "No journal files" in logtext or "insufficient permissions" in logtext.lower() or not logtext.strip():
            logtext += "\n(Keine Berechtigung für das Journal – mailguard web-setup erneut ausführen)"
        body += f"<h3>Log (letzte 150 Zeilen)</h3><div class='card'><pre style='white-space:pre-wrap;font-size:.8rem'>{e(logtext)}</pre></div>"
        return Response(200, self.layout(sess, "Dienst & Log", body))


# --- rendering helpers ------------------------------------------------------------------

def _bool(value: str, default: bool) -> bool:
    v = (value or "").strip().lower()
    if v in ("1", "true", "yes", "on", "ja"):
        return True
    if v in ("0", "false", "no", "off", "nein"):
        return False
    return default


def _render_fields(spec, values: dict, secret_set: dict | None = None) -> str:
    out = ""
    for key, label, kind, extra in spec:
        value = values.get(key, "")
        if kind == "bool":
            out += (f"<label class='row'><input type='checkbox' name='{key}' {'checked' if value else ''}> "
                    f"{e(label)}</label>")
        elif kind == "choice":
            labels = PROVIDER_LABELS if key == "provider" else CHOICE_LABELS
            opts = "".join(f"<option value='{e(c)}' {'selected' if str(value) == c else ''}>{e(labels.get(c, c) or '(Standard)')}</option>"
                           for c in extra)
            out += f"<label>{e(label)}</label><select name='{key}'>{opts}</select>"
        elif kind == "secret":
            hint = "gesetzt – leer lassen = unverändert" if (secret_set or {}).get(key) else "nicht gesetzt"
            out += (f"<label>{e(label)} <small>({hint})</small></label>"
                    f"<input type='password' name='{key}' autocomplete='new-password'>")
        elif kind == "text":
            out += f"<label>{e(label)}</label><textarea name='{key}' rows='3'>{e(value)}</textarea>"
        else:
            itype = "number' step='any" if kind in ("int", "float") else "text"
            out += f"<label>{e(label)}</label><input type='{itype}' name='{key}' value='{e(value)}'>"
    return out


def _systemctl_active(unit: str) -> str:
    try:
        out = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


# --- HTTP server ------------------------------------------------------------------------

def make_handler(app: WebApp):
    class Handler(BaseHTTPRequestHandler):
        server_version = "mailguard"

        def log_message(self, fmt, *args):
            log.debug("%s %s", self.client_address[0], fmt % args)

        def _dispatch(self, method: str) -> None:
            url = urlsplit(self.path)
            query = {k: v[-1] for k, v in parse_qs(url.query).items()}
            form = {}
            if method == "POST":
                length = min(int(self.headers.get("Content-Length") or 0), 2_000_000)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                form = {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            jar = http_cookies.SimpleCookie(self.headers.get("Cookie", ""))
            token = jar["mg_session"].value if "mg_session" in jar else None
            resp = app.handle(method, url.path, query, form, token, self.client_address[0])
            data = resp.body.encode("utf-8")
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

    return Handler


def serve(config_path: str, env_path: str, listen: str, port: int) -> None:
    app = WebApp(config_path, env_path)
    httpd = ThreadingHTTPServer((listen, port), make_handler(app))
    httpd.daemon_threads = True
    log.info("Dashboard läuft auf http://%s:%d", listen, port)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()

