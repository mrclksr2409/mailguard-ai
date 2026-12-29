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
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from mailguard import __version__
from mailguard.config import (
    CHECK_NAMES, ChecksConfig, ConfigError, DomainConfig, GeneralConfig, LearningConfig, LLMConfig,
    MailboxConfig, NotifyConfig, RelayConfig, ScoringConfig, load_config,
)
from mailguard.configui import CHECK_LABELS, LLM_SCOPE_LABELS, PROVIDER_LABELS, env_name_for, validate_state
from mailguard.engine import VERDICT_LABELS
from mailguard.inifile import EnvEditor, IniEditor, atomic_write, safe_secret_name
from mailguard.webicons import icon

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
        ("llm_scope", "Welche Mails die KI bewertet", "choice", ["grayzone", "not_spam", "all"]),
        ("llm_required", "Keine Mail ohne KI-Urteil (bei KI-Ausfall später erneut prüfen)", "bool", None),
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
    **LLM_SCOPE_LABELS,
    "accept": "ungefiltert annehmen",
    "ssl": "SSL/TLS (meist Port 993)",
    "starttls": "STARTTLS (meist Port 143)",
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


# Form sections (Tabler hr-text separators): (title, [keys]); keys not listed land under "Weitere"
MAILBOX_GROUPS = [
    ("Verbindung", ["host", "port", "security", "username", "password"]),
    ("Ordner", ["watch_folders", "spam_folder", "phishing_folder", "suspect_folder"]),
    ("Verhalten", ["enabled", "dry_run", "move_suspect", "set_flags", "learn", "poll_interval"]),
]
DOMAIN_GROUPS = [
    ("Allgemein", ["enabled", "dry_run", "delivery"]),
    ("Zustellung per IMAP", ["mailbox_map", "catchall_mailbox"]),
    ("Zustellung per SMTP", ["deliver_to", "deliver_tls", "deliver_username", "deliver_password", "recipients",
                             "recipient_list"]),
    ("Was passiert mit …", ["on_suspect", "on_spam", "on_phishing"]),
]
SETTINGS_GROUPS = {
    "llm": [("Anbieter", ["provider", "model", "base_url", "api_key"]),
            ("Verhalten", ["timeout_seconds", "max_body_chars", "pseudonymize", "daily_request_limit", "effort",
                           "think", "context_length"])],
    "checks": [("Prüfungen an/aus", list(CHECK_NAMES)),
               ("Domains, Namen & Listen", ["trusted_authserv_id", "protected_domains", "protected_names",
                                            "dnsbl_lists", "uribl_lists", "allow_senders", "block_senders",
                                            "rdap_young_domain_days"])],
    "notify": [("Allgemein", ["enabled", "type", "notify_on"]),
               ("Webhook / ntfy / Gotify", ["url", "token"]),
               ("E-Mail", ["smtp_host", "smtp_port", "smtp_username", "smtp_password", "mail_from", "mail_to"])],
    "relay": [("Server", ["enabled", "hostname", "port", "postscreen", "max_message_size_mb", "smtp_time_budget",
                          "on_failure"]),
              ("Quarantäne & Bericht", ["quarantine_days", "report_schedule", "report_to", "report_from", "web_url"]),
              ("Lernen per Weiterleitung", ["learn_spam_address", "learn_ham_address", "learn_senders"]),
              ("TLS", ["tls_cert_file", "tls_key_file"])],
}


def default_for(section: str, key: str):
    if section == "checks" and key in CHECK_NAMES:
        return True
    obj = _DEFAULTS.get(section)
    return _d(obj, key) if obj is not None and hasattr(obj, key) else ""


# --- HTML helpers (Tabler, https://tabler.io) ------------------------------------------

STATIC_DIR = Path(__file__).with_name("static")
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".txt": "text/plain; charset=utf-8"}
TABLER_VERSION = "1.7.4"

VERDICT_COLORS = {"ham": "green", "suspect": "yellow", "spam": "red", "phishing": "purple"}
VERDICT_ORDER = ("ham", "suspect", "spam", "phishing")
FLASH_KINDS = {"ok": ("success", "circle-check"), "err": ("danger", "alert-circle"),
               "warn": ("warning", "alert-triangle"), "info": ("info", "info-circle")}

# Sidebar: (label, icon, href | [(label, href, extra prefixes)], prefixes)
NAV = [
    ("Übersicht", "home", "/", []),
    ("Mails", "mail", [("Entscheidungen", "/messages", []), ("Quarantäne", "/quarantine", [])], []),
    ("Postfächer (IMAP)", "inbox", "/mailboxes", ["/mailbox"]),
    ("Relay (MX)", "world", [("Status & Domains", "/relay", ["/relay/domain"]),
                             ("Relay-Einstellungen", "/relay/settings", []),
                             ("Einrichtung prüfen", "/relay/setup", [])], []),
    ("Lernen", "school", [("Lernstand & Reputation", "/learning", []), ("Allow- & Blocklist", "/lists", [])], []),
    ("Einstellungen", "settings", "/settings", ["/config"]),
    ("Dienst & Log", "activity", "/service", []),
]


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def verdict_badge(verdict: str, extra: str = "") -> str:
    color = VERDICT_COLORS.get(verdict, "secondary")
    return f"<span class='badge bg-{color}-lt'>{e(VERDICT_LABELS.get(verdict, verdict))}{extra}</span>"


def state_badge(enabled: bool, dry: bool) -> str:
    if not enabled:
        return "<span class='badge bg-secondary-lt'>deaktiviert</span>"
    if dry:
        return "<span class='badge bg-yellow-lt'>Dry-Run</span>"
    return "<span class='badge bg-green-lt'>aktiv</span>"


def status_dot(state: str) -> str:
    color = "green" if state == "active" else ("secondary" if state in ("inactive", "unknown", "") else "red")
    animated = " status-dot-animated" if state == "active" else ""
    return f"<span class='status status-{color}'><span class='status-dot{animated}'></span>{e(state or '?')}</span>"


def card(body: str, title: str = "", actions: str = "", footer: str = "", cls: str = "",
         body_cls: str = "card-body", attrs: str = "") -> str:
    head = ""
    if title or actions:
        head = (f"<div class='card-header'><h3 class='card-title'>{title}</h3>"
                + (f"<div class='card-actions'>{actions}</div>" if actions else "") + "</div>")
    inner = f"<div class='{body_cls}'>{body}</div>" if body_cls else body
    foot = f"<div class='card-footer'>{footer}</div>" if footer else ""
    return f"<div class='card {cls}' {attrs}>{head}{inner}{foot}</div>"


def stat_card(icon_name: str, color: str, value: str, label: str, href: str = "") -> str:
    value_html = f"<a href='{e(href)}' class='text-reset'>{value}</a>" if href else value
    return ("<div class='card card-sm'><div class='card-body'><div class='row align-items-center'>"
            f"<div class='col-auto'><span class='bg-{color} text-white avatar'>{icon(icon_name)}</span></div>"
            f"<div class='col'><div class='font-weight-medium'>{value_html}</div>"
            f"<div class='text-secondary'>{label}</div></div></div></div></div>")


def empty_state(icon_name: str, title: str, subtitle: str = "", action: str = "") -> str:
    return (f"<div class='empty'><div class='empty-icon'>{icon(icon_name)}</div>"
            f"<p class='empty-title'>{title}</p>"
            + (f"<p class='empty-subtitle text-secondary'>{subtitle}</p>" if subtitle else "")
            + (f"<div class='empty-action'>{action}</div>" if action else "") + "</div>")


def alert(kind: str, text: str, title: str = "", dismissible: bool = False) -> str:
    color, icon_name = FLASH_KINDS.get(kind, FLASH_KINDS["info"])
    close = "<a class='btn-close' data-bs-dismiss='alert' aria-label='Schließen'></a>" if dismissible else ""
    heading = f"<h4 class='alert-heading'>{title}</h4>" if title else ""
    return (f"<div class='alert alert-{color}{' alert-dismissible' if dismissible else ''}' role='alert'>"
            f"<div class='alert-icon'>{icon(icon_name, 'alert-icon')}</div>"
            f"<div>{heading}<div class='alert-description'>{text}</div></div>{close}</div>")


def verdict_bar(counts: dict) -> str:
    """Stacked Tabler progress bar plus legend for ham/suspect/spam/phishing counts."""
    total = sum(counts.get(k, 0) for k in VERDICT_ORDER)
    legend = "".join(f"<span class='me-3 text-nowrap'><span class='legend me-1 bg-{VERDICT_COLORS[k]}'></span>"
                     f"{VERDICT_LABELS[k]} <b>{counts.get(k, 0)}</b></span>" for k in VERDICT_ORDER)
    if not total:
        return f"<div class='progress progress-separated mb-2'></div><div class='small text-secondary'>{legend}</div>"
    bars = "".join(f"<div class='progress-bar bg-{VERDICT_COLORS[k]}' role='progressbar' "
                   f"style='width:{counts.get(k, 0) * 100 / total:.1f}%' title='{VERDICT_LABELS[k]}: {counts.get(k, 0)}'>"
                   "</div>" for k in VERDICT_ORDER if counts.get(k, 0))
    return f"<div class='progress progress-separated mb-2'>{bars}</div><div class='small'>{legend}</div>"


def confirm_modal(modal_id: str, title: str, text: str, form_open: str, button: str) -> tuple[str, str]:
    """Tabler danger modal; returns (trigger button, modal html). form_open = '<form ...>' incl. csrf."""
    trigger = (f"<button type='button' class='btn btn-outline-danger' data-bs-toggle='modal' "
               f"data-bs-target='#{modal_id}'>{icon('trash')}{button}</button>")
    modal = (f"<div class='modal modal-blur fade' id='{modal_id}' tabindex='-1' role='dialog' aria-hidden='true'>"
             "<div class='modal-dialog modal-sm modal-dialog-centered' role='document'><div class='modal-content'>"
             "<button type='button' class='btn-close' data-bs-dismiss='modal' aria-label='Schließen'></button>"
             "<div class='modal-status bg-danger'></div><div class='modal-body text-center py-4'>"
             f"{icon('alert-triangle', 'mb-2 text-danger icon-lg')}<h3>{title}</h3>"
             f"<div class='text-secondary'>{text}</div></div><div class='modal-footer'><div class='w-100'>"
             "<div class='row'><div class='col'><button type='button' class='btn w-100' data-bs-dismiss='modal'>"
             f"Abbrechen</button></div><div class='col'>{form_open}<button class='btn btn-danger w-100'>{button}"
             "</button></form></div></div></div></div></div></div></div>")
    return trigger, modal


def post_button(action: str, csrf_html: str, label: str, icon_name: str = "", cls: str = "btn",
                hidden: dict | None = None) -> str:
    fields = "".join(f"<input type='hidden' name='{e(k)}' value='{e(v)}'>" for k, v in (hidden or {}).items())
    return (f"<form method='post' action='{e(action)}' class='d-inline'>{csrf_html}{fields}"
            f"<button class='{cls}'>{icon(icon_name) if icon_name else ''}{label}</button></form>")


@dataclass
class Response:
    status: int = 200
    body: str = ""
    headers: dict = field(default_factory=dict)
    content_type: str = "text/html; charset=utf-8"
    raw: bytes | None = None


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
        self._req = threading.local()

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
        self._req.path = path
        if path.startswith("/static/"):
            return self.static(path)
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
            return Response(403, self.layout(sess, "Fehler", alert("err", "Ungültiges Formular-Token – Seite neu laden.")))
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
            if parts[0] == "lists":
                return self.page_lists(sess)
            if parts[0] == "mailboxes":
                return self.page_mailboxes(sess)
            if parts[0] == "mailbox":
                return self.page_mailbox(sess, method, parts[1:], form)
            if parts[0] == "settings":
                return self.page_settings(sess, method, form, parts[1:])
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
            return Response(500, self.layout(sess, "Fehler", card(f"<pre>{e(exc)}</pre>")))
        return self.not_found(sess, "Seite nicht gefunden.")

    def static(self, path: str) -> Response:
        """Tabler assets bundled with the package (no CDN, works offline in the LAN)."""
        rel = path[len("/static/"):]
        target = (STATIC_DIR / rel).resolve()
        if (STATIC_DIR.resolve() not in target.parents or not target.is_file()
                or target.suffix not in STATIC_TYPES):
            return Response(404, "Nicht gefunden", content_type="text/plain; charset=utf-8")
        return Response(200, "", {"Cache-Control": "public, max-age=604800"}, STATIC_TYPES[target.suffix],
                        raw=target.read_bytes())

    def not_found(self, sess: dict | None, text: str) -> Response:
        return Response(404, self.layout(sess, "Nicht gefunden", empty_state(
            "search", "Nicht gefunden", text, "<a href='/' class='btn btn-primary'>Zur Übersicht</a>")))

    # -- layout -------------------------------------------------------------------

    def flash(self, sess: dict, kind: str, text: str) -> None:
        sess["flash"].append((kind, text))

    def _head(self, title: str) -> str:
        return (f"<!doctype html><html lang='de'><head><meta charset='utf-8'><meta name='viewport' "
                f"content='width=device-width, initial-scale=1, viewport-fit=cover'><title>{e(title)} – mailguard</title>"
                f"<link href='/static/tabler/tabler.min.css?v={TABLER_VERSION}' rel='stylesheet'></head>")

    def _scripts(self) -> str:
        return f"<script src='/static/tabler/tabler.min.js?v={TABLER_VERSION}' defer></script>"

    def _theme(self) -> str:
        return f"<script src='/static/tabler/tabler-theme.min.js?v={TABLER_VERSION}'></script>"

    def _active_nav(self) -> tuple[str, str]:
        """(group label, leaf href) of the sidebar entry matching the current path (longest prefix)."""
        path = getattr(self._req, "path", "/") or "/"
        best, best_len = ("", ""), -1
        for label, _icon, target, prefixes in NAV:
            leaves = target if isinstance(target, list) else [(label, target, prefixes)]
            for _leaf, href, extra in leaves:
                for p in [href, *extra]:
                    hit = path == p if p == "/" else (path == p or path.startswith(p + "/"))
                    if hit and len(p) > best_len:
                        best, best_len = (label, href), len(p)
        return best

    def _sidebar(self) -> str:
        group, leaf = self._active_nav()
        try:
            held = self.db().quarantine_counts().get("held", 0)
        except Exception:
            held = 0
        items = ""
        for n, (label, icon_name, target, _prefixes) in enumerate(NAV):
            ico = f"<span class='nav-link-icon d-md-none d-lg-inline-block'>{icon(icon_name)}</span>"
            active = " active" if label == group else ""
            if not isinstance(target, list):
                items += (f"<li class='nav-item{active}'><a class='nav-link' href='{target}'>{ico}"
                          f"<span class='nav-link-title'>{e(label)}</span></a></li>")
                continue
            show = " show" if active else ""
            sub = ""
            for sub_label, href, _extra in target:
                badge = (f"<span class='badge badge-sm bg-red text-red-fg ms-auto'>{held}</span>"
                         if href == "/quarantine" and held else "")
                sub += (f"<a class='dropdown-item{' active' if href == leaf else ''}' href='{href}'>"
                        f"{e(sub_label)}{badge}</a>")
            items += (f"<li class='nav-item dropdown{active}'><a class='nav-link dropdown-toggle{show}' "
                      f"href='#nav-{n}' data-bs-toggle='dropdown' data-bs-auto-close='false' role='button' "
                      f"aria-expanded='{'true' if active else 'false'}'>{ico}<span class='nav-link-title'>"
                      f"{e(label)}</span></a><div class='dropdown-menu{show}'>{sub}</div></li>")
        items += ("<li class='nav-item hide-theme-dark'><a class='nav-link' href='?theme=dark' title='Dunkles Design'>"
                  f"<span class='nav-link-icon d-md-none d-lg-inline-block'>{icon('moon')}</span>"
                  "<span class='nav-link-title'>Dunkles Design</span></a></li>"
                  "<li class='nav-item hide-theme-light'><a class='nav-link' href='?theme=light' title='Helles Design'>"
                  f"<span class='nav-link-icon d-md-none d-lg-inline-block'>{icon('sun')}</span>"
                  "<span class='nav-link-title'>Helles Design</span></a></li>"
                  "<li class='nav-item'><a class='nav-link' href='/logout'>"
                  f"<span class='nav-link-icon d-md-none d-lg-inline-block'>{icon('logout')}</span>"
                  "<span class='nav-link-title'>Abmelden</span></a></li>")
        return ("<aside class='navbar navbar-vertical navbar-expand-lg' data-bs-theme='dark'>"
                "<div class='container-fluid'><button class='navbar-toggler' type='button' data-bs-toggle='collapse' "
                "data-bs-target='#sidebar-menu' aria-controls='sidebar-menu' aria-expanded='false' "
                "aria-label='Menü öffnen'><span class='navbar-toggler-icon'></span></button>"
                "<div class='navbar-brand navbar-brand-autodark'><a href='/' class='text-reset text-decoration-none'>"
                f"{icon('shield-check', 'text-primary me-1')}mailguard-ai</a></div>"
                f"<div class='collapse navbar-collapse' id='sidebar-menu'><ul class='navbar-nav pt-lg-3'>{items}"
                "</ul></div></div></aside>")

    def layout(self, sess: dict | None, title: str, body: str, actions: str = "", pretitle: str | None = None) -> str:
        if sess is None:
            return self._layout_single(title, body)
        flashes = "".join(alert(kind, text, dismissible=True) for kind, text in sess.pop("flash", []))
        sess["flash"] = []
        if pretitle is None:
            pretitle = self._active_nav()[0]
        pretitle_html = f"<div class='page-pretitle'>{e(pretitle)}</div>" if pretitle and pretitle != title else ""
        actions_html = (f"<div class='col-auto ms-auto d-print-none'><div class='btn-list'>{actions}</div></div>"
                        if actions else "")
        return (f"{self._head(title)}<body>{self._theme()}<div class='page'>{self._sidebar()}"
                "<div class='page-wrapper'><div class='page-header d-print-none'><div class='container-xl'>"
                f"<div class='row g-2 align-items-center'><div class='col'>{pretitle_html}"
                f"<h2 class='page-title'>{e(title)}</h2></div>{actions_html}</div></div></div>"
                f"<div class='page-body'><div class='container-xl'>{flashes}{body}</div></div>"
                "<footer class='footer footer-transparent d-print-none'><div class='container-xl'>"
                f"<div class='text-secondary small'>mailguard-ai {e(__version__)}</div></div></footer>"
                f"</div></div>{self._scripts()}</body></html>")

    def _layout_single(self, title: str, body: str) -> str:
        """Centered page without navigation (login, public release link)."""
        return (f"{self._head(title)}<body class='d-flex flex-column'>{self._theme()}<div class='page page-center'>"
                "<div class='container container-tight py-4'><div class='text-center mb-4'>"
                f"<span class='navbar-brand navbar-brand-autodark fs-2'>{icon('shield-check', 'text-primary me-1')}"
                f"mailguard-ai</span></div><div class='card card-md'><div class='card-body'>"
                f"<h2 class='h2 text-center mb-4'>{e(title)}</h2>{body}</div></div></div></div>"
                f"{self._scripts()}</body></html>")

    def csrf(self, sess: dict) -> str:
        return f"<input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"

    # -- pages: login -------------------------------------------------------------

    def page_login(self, method: str, form: dict, ip: str) -> Response:
        if not self.password_hash():
            return Response(200, self.layout(None, "Dashboard einrichten",
                "<p>Für das Dashboard ist noch kein Passwort gesetzt. Im Container ausführen:</p>"
                "<pre>mailguard web-password</pre>"))
        msg = ""
        if method == "POST":
            token = self.login(form.get("password", ""), ip)
            if token:
                r = redirect("/")
                r.headers["Set-Cookie"] = (f"mg_session={token}; HttpOnly; SameSite=Strict; Path=/; "
                                           f"Max-Age={SESSION_TTL}")
                return r
            msg = alert("err", "Falsches Passwort (nach 5 Fehlversuchen 5 Minuten Sperre).")
        return Response(200, self.layout(None, "Anmelden",
            f"{msg}<form method='post' autocomplete='off'><div class='mb-3'><label class='form-label'>Passwort</label>"
            "<input type='password' name='password' class='form-control' autofocus></div>"
            "<div class='form-footer'><button class='btn btn-primary w-100'>Anmelden</button></div></form>"))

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
                body += alert("err", "<br>".join(e(p) for p in exc.problems), "Die Konfiguration ist fehlerhaft")
        body += self._health_html(sess)
        active = _systemctl_active("mailguard")
        provider = PROVIDER_LABELS.get(ini.get("llm", "provider", "none"), "?")
        req, tok = db.llm_usage_today()
        relay_on = _bool(ini.get("relay", "enabled", ""), False)
        domains = self._domain_names(ini)
        held = db.quarantine_counts().get("held", 0)
        from mailguard.learning import Learner
        learner = Learner(db, cfg.learning if cfg else LearningConfig())
        nspam, nham = learner.counts()
        need = cfg.learning.bayes_min_messages if cfg else 20
        bayes_on = nspam >= need and nham >= need

        body += "<div class='row row-cards mb-3'>"
        body += f"<div class='col-sm-6 col-lg-3'>{stat_card('activity', 'green' if active == 'active' else 'red', status_dot(active), 'Filterdienst', '/service')}</div>"
        body += (f"<div class='col-sm-6 col-lg-3'>{stat_card('robot', 'primary', e(provider), f'{req} KI-Anfragen heute ({tok} Tokens)', '/settings/llm')}</div>")
        body += (f"<div class='col-sm-6 col-lg-3'>{stat_card('shield-lock', 'red' if held else 'secondary', f'{held} in Quarantäne', 'Relay ' + ('aktiv' if relay_on else 'aus'), '/quarantine')}</div>")
        body += (f"<div class='col-sm-6 col-lg-3'>{stat_card('brain', 'green' if bayes_on else 'yellow', f'{nspam} Spam / {nham} Ham', 'Bayes ' + ('aktiv' if bayes_on else f'aktiv ab je {need}'), '/learning')}</div>")
        body += "</div>"

        overview = db.mailbox_overview(7)
        rows = ""
        for name in self._mailbox_names(ini):
            sec = f"mailbox:{name}"
            dry = _bool(ini.get(sec, "dry_run", ""), _bool(ini.get("general", "dry_run", ""), True))
            enabled = _bool(ini.get(sec, "enabled", ""), True)
            stats = overview.get(name, {"verdicts": {}, "last": None})
            rows += self._source_row(icon("inbox"), f"/mailbox/{quote(name)}", name,
                                     f"IMAP · {e(ini.get(sec, 'username', ''))} @ {e(ini.get(sec, 'host', ''))}",
                                     state_badge(enabled, dry), stats, name)
        for name in domains:
            sec = f"domain:{name}"
            dry = _bool(ini.get(sec, "dry_run", ""), _bool(ini.get("general", "dry_run", ""), True))
            enabled = _bool(ini.get(sec, "enabled", ""), True) and relay_on
            stats = overview.get(f"relay:{name}", {"verdicts": {}, "last": None})
            rows += self._source_row(icon("world"), f"/relay/domain/{quote(name)}", name,
                                     f"Relay · → {e(ini.get(sec, 'deliver_to', '') or ini.get(sec, 'delivery', ''))}",
                                     state_badge(enabled, dry), stats, f"relay:{name}")
        if rows:
            table = ("<div class='table-responsive'><table class='table table-vcenter card-table'><thead><tr>"
                     "<th>Postfach / Domain</th><th>Status</th><th class='w-50'>Ergebnisse</th><th>Letzte Bewertung</th>"
                     f"</tr></thead><tbody>{rows}</tbody></table></div>")
        else:
            table = empty_state("inbox", "Noch nichts eingerichtet", "Lege ein IMAP-Postfach an oder richte den "
                                "Relay-Modus für eine ganze Domain ein.",
                                "<a href='/mailbox/new' class='btn btn-primary'>Postfach hinzufügen</a> "
                                "<a href='/relay' class='btn'>Relay einrichten</a>")
        footer = self._learn_addresses_html(cfg) if (domains or relay_on) else ""
        body += card(table, "Postfächer &amp; Domains <span class='text-secondary small ms-1'>letzte 7 Tage</span>",
                     actions="<a href='/mailboxes' class='btn btn-sm'>Postfächer</a> "
                             "<a href='/relay' class='btn btn-sm'>Relay</a>",
                     footer=footer, cls="mb-3", body_cls="" if rows else "card-body")

        recent = db.messages(limit=15)
        body += self._messages_table(recent, sess, back="/", title="Letzte Entscheidungen",
                                     actions="<a href='/messages' class='btn btn-sm'>Alle anzeigen</a>")
        return Response(200, self.layout(sess, "Übersicht", body, pretitle="mailguard-ai"))

    @staticmethod
    def _source_row(ico: str, href: str, name: str, kind: str, badge: str, stats: dict, filter_name: str) -> str:
        return (f"<tr><td><div class='d-flex align-items-center'><span class='avatar avatar-sm me-2'>{ico}</span>"
                f"<div><a href='{href}'>{e(name)}</a><div class='text-secondary small'>{kind}</div></div></div></td>"
                f"<td>{badge}</td><td>{verdict_bar(stats['verdicts'])}</td>"
                f"<td class='text-secondary small'>{e((stats['last'] or '–')[:16].replace('T', ' '))}<br>"
                f"<a href='/messages?mailbox={quote(filter_name)}'>Entscheidungen</a></td></tr>")

    def _messages_table(self, rows, sess: dict | None = None, back: str = "/messages", title: str = "",
                        actions: str = "", top: str = "") -> str:
        learned: dict = {}
        relay_rows = [r for r in rows if (r["mailbox"] or "").startswith("relay:")]
        if sess is not None and relay_rows:
            from mailguard.learning import Learner
            learned = Learner(self.db()).items_state([(r["mailbox"], r["message_id"] or "") for r in relay_rows])
        out = ("<div class='table-responsive'><table class='table table-vcenter card-table'><thead><tr>"
               "<th>Zeit (UTC)</th><th>Postfach</th><th>Ergebnis</th><th>Score</th><th>Von</th><th>Betreff</th>"
               "<th>Aktion</th></tr></thead><tbody>")
        for r in rows:
            reasons = json.loads(r["reasons"] or "[]")
            llm = (f"<div class='text-secondary small'>KI: {e(r['llm_class'])} {r['llm_conf']:.2f}</div>"
                   if r["llm_class"] else "")
            rid = f"m{int(r['id'])}"
            out += (f"<tr><td class='text-nowrap text-secondary'>{e(r['created_at'][:16].replace('T', ' '))}</td>"
                    f"<td>{e(r['mailbox'])}</td><td>{verdict_badge(r['verdict'])}{llm}</td>"
                    f"<td>{r['score']:g}</td><td class='text-break'>{e(r['from_addr'])}</td>"
                    f"<td><a class='text-reset' data-bs-toggle='collapse' href='#{rid}' role='button' "
                    f"aria-expanded='false'>{e(r['subject'] or '(ohne Betreff)')}</a>"
                    f"<div class='collapse' id='{rid}'><div class='small text-secondary mt-1'>"
                    + "<br>".join(e(x) for x in reasons) + "</div></div></td>"
                    f"<td><div class='small text-secondary'>{e(r['action'])}</div>"
                    + self._learn_buttons(r, sess, learned, back) + "</td></tr>")
        if not rows:
            out += "<tr><td colspan='7' class='text-center text-secondary py-4'>Keine Einträge.</td></tr>"
        out += "</tbody></table></div>"
        return card(top + out, title, actions, cls="mb-3", body_cls="")

    def _learn_buttons(self, r, sess: dict | None, learned: dict, back: str) -> str:
        """'Spam' / 'Kein Spam' for relay decisions (IMAP mailboxes learn from moving mails)."""
        if sess is None or not (r["mailbox"] or "").startswith("relay:"):
            return ""
        state = learned.get((r["mailbox"], r["message_id"] or ""))
        out = {"spam": "<span class='badge bg-red-lt'>gelernt: Spam</span> ",
               "ham": "<span class='badge bg-green-lt'>gelernt: kein Spam</span> "}.get(state or "", "")
        for label, text in (("spam", "Spam"), ("ham", "Kein Spam")):
            if state == label:
                continue
            color = "danger" if label == "spam" else "success"
            out += post_button(f"/messages/{int(r['id'])}/learn", self.csrf(sess), text,
                               cls=f"btn btn-sm btn-outline-{color}", hidden={"label": label, "back": back})
        return f"<div class='btn-list flex-nowrap mt-1'>{out}</div>"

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
        ini = self.ini()
        names = self._mailbox_names(ini) + ["relay:" + d for d in self._domain_names(ini)]
        opts = "".join(f"<option {'selected' if n == mailbox else ''}>{e(n)}</option>" for n in names)
        vopts = "".join(f"<option value='{k}' {'selected' if k == verdict else ''}>{v}</option>"
                        for k, v in VERDICT_LABELS.items())
        rows = self.db().messages(limit=limit, mailbox=mailbox or None, verdict=verdict or None,
                                  search=search or None)
        filt = ("<div class='card-body border-bottom py-3'><form method='get' class='row g-2'>"
                "<div class='col-md-3'><select name='mailbox' class='form-select'><option value=''>alle Postfächer"
                f"</option>{opts}</select></div><div class='col-md-3'><select name='verdict' class='form-select'>"
                f"<option value=''>alle Ergebnisse</option>{vopts}</select></div>"
                "<div class='col-md'><div class='input-icon'><span class='input-icon-addon'>"
                f"{icon('search')}</span><input type='text' name='q' class='form-control' "
                f"placeholder='Absender oder Betreff' value='{e(search)}'></div></div>"
                f"<div class='col-auto'><button class='btn btn-primary'>{icon('filter')}Filtern</button></div>"
                "</form></div>")
        qs = "&".join(f"{k}={quote(v)}" for k, v in (("mailbox", mailbox), ("verdict", verdict), ("q", search)) if v)
        body = self._messages_table(rows, sess, back="/messages" + (f"?{qs}" if qs else ""),
                                    title=f"{len(rows)} Einträge",
                                    actions="<span class='text-secondary small'>Begründung per Klick auf den Betreff"
                                            "</span>", top=filt)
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
            back = "/learning"
            if action == "list" and value:
                back = "/lists"
                kind = form.get("kind")
                if kind in ("allow", "block"):
                    if form.get("op") == "remove":
                        db.list_remove(kind, value)
                        self.flash(sess, "ok", f"{e(value)} aus der {'Allow' if kind == 'allow' else 'Block'}list entfernt")
                    else:
                        db.list_add(kind, value, "web", note=form.get("note") or None)
                        self.flash(sess, "ok", f"{e(value)} zur {'Allow' if kind == 'allow' else 'Block'}list hinzugefügt")
            elif action == "list":
                back = "/lists"
            elif action == "reputation" and value:
                with db._lock, db.conn:
                    db.conn.execute("DELETE FROM reputation WHERE sender=?", (value,))
                self.flash(sess, "ok", f"Reputation von {e(value)} zurückgesetzt")
            elif action == "reset" and form.get("what") in ("bayes", "reputation", "all"):
                what = form["what"]
                learner.reset(bayes=what in ("bayes", "all"), reputation=what in ("reputation", "all"))
                self.flash(sess, "warn", f"Gelerntes zurückgesetzt: {e(what)}")
            return redirect(back)

        nspam, nham = learner.counts()
        need = cfg.learning.bayes_min_messages if cfg else 20
        bayes_on = nspam >= need and nham >= need
        with db._lock:
            corrections = db.conn.execute("SELECT COUNT(*) FROM learn_items WHERE state='ham'").fetchone()[0]
            watched = db.conn.execute("SELECT COUNT(*) FROM learn_items WHERE state='open' AND folder!=''").fetchone()[0]
        body = "<div class='row row-cards mb-3'>"
        body += f"<div class='col-sm-6 col-lg-3'>{stat_card('brain', 'green' if bayes_on else 'yellow', 'aktiv' if bayes_on else f'aktiv ab je {need}', 'Bayes-Filter')}</div>"
        body += f"<div class='col-sm-6 col-lg-3'>{stat_card('ban', 'red', str(nspam), 'Spam gelernt')}</div>"
        body += f"<div class='col-sm-6 col-lg-3'>{stat_card('user-check', 'green', str(nham), 'Ham gelernt')}</div>"
        body += f"<div class='col-sm-6 col-lg-3'>{stat_card('eye', 'azure', f'{corrections} Korrekturen', f'{watched} beobachtete Mails')}</div>"
        body += "</div>"
        body += alert("info", "Vortrainieren im Container: <code>mailguard learn bootstrap &lt;postfach&gt;</code>")

        rows = ""
        for sender, score, ham, spam, updated in learner.top_reputation(200):
            color = "green" if score < 0 else "red"
            rows += (f"<tr><td class='text-break'>{e(sender)}</td><td><span class='badge bg-{color}-lt'>{score:+.1f}"
                     f"</span></td><td>{ham}</td><td>{spam}</td><td class='text-secondary'>{e(updated[:10])}</td>"
                     "<td class='text-end'>" + post_button("/learning/reputation", self.csrf(sess), "zurücksetzen",
                                                          cls="btn btn-sm", hidden={"value": sender}) + "</td></tr>")
        if not rows:
            rows = "<tr><td colspan='6' class='text-center text-secondary py-4'>Noch keine Absender bewertet.</td></tr>"
        body += card("<div class='table-responsive'><table class='table table-vcenter card-table'><thead><tr>"
                     "<th>Absender</th><th>Score</th><th>erwünscht</th><th>Spam</th><th>zuletzt</th><th></th></tr>"
                     f"</thead><tbody>{rows}</tbody></table></div>", "Absender-Reputation",
                     actions="<span class='text-secondary small'>negativ = vertrauenswürdig, positiv = Spam-Absender</span>",
                     cls="mb-3", body_cls="")

        trigger, modal = confirm_modal(
            "reset-modal", "Gelerntes zurücksetzen?", "Das lässt sich nicht rückgängig machen.",
            f"<form method='post' action='/learning/reset' id='reset-form'>{self.csrf(sess)}", "Zurücksetzen")
        body += card("<p class='text-secondary'>Bayes-Filter und/oder Absender-Reputation löschen und neu lernen.</p>"
                     "<div class='row g-2'><div class='col-sm-4'><select name='what' form='reset-form' "
                     "class='form-select'><option value='bayes'>Bayes-Filter</option><option value='reputation'>"
                     "Reputation</option><option value='all'>alles</option></select></div>"
                     f"<div class='col-auto'>{trigger}</div></div>", "Zurücksetzen", cls="mb-3") + modal
        return Response(200, self.layout(sess, "Lernstand & Reputation", body))

    def page_lists(self, sess: dict) -> Response:
        db = self.db()
        cfg = self.config()
        body = "<div class='row row-cards'>"
        for kind, label, color in (("allow", "Allowlist", "green"), ("block", "Blocklist", "red")):
            fixed = (cfg.checks.allow_senders if kind == "allow" else cfg.checks.block_senders) if cfg else []
            rows = "".join(f"<tr><td class='text-break'>{e(v)}</td><td><span class='badge'>Config</span></td><td></td>"
                           "<td></td><td class='text-end'><a href='/settings/checks' class='small'>unter Einstellungen"
                           "</a></td></tr>" for v in fixed)
            for entry in db.list_entries(kind):
                rows += (f"<tr><td class='text-break'>{e(entry.value)}</td><td><span class='badge'>{e(entry.source)}</span>"
                         f"</td><td class='text-secondary'>{e(entry.created_at[:10])}</td><td>{e(entry.note)}</td>"
                         "<td class='text-end'>" + post_button("/learning/list", self.csrf(sess), "entfernen",
                                                              cls="btn btn-sm btn-ghost-danger",
                                                              hidden={"kind": kind, "op": "remove", "value": entry.value})
                         + "</td></tr>")
            if not rows:
                rows = "<tr><td colspan='5' class='text-center text-secondary py-4'>Keine Einträge.</td></tr>"
            table = ("<div class='table-responsive'><table class='table table-vcenter card-table'><thead><tr>"
                     "<th>Eintrag</th><th>Quelle</th><th>seit</th><th>Notiz</th><th></th></tr></thead>"
                     f"<tbody>{rows}</tbody></table></div>")
            add = (f"<form method='post' action='/learning/list' class='row g-2'>{self.csrf(sess)}"
                   f"<input type='hidden' name='kind' value='{kind}'><div class='col-sm'>"
                   "<input type='text' name='value' class='form-control' placeholder='Adresse oder Domain'></div>"
                   "<div class='col-sm'><input type='text' name='note' class='form-control' placeholder='Notiz (optional)'>"
                   f"</div><div class='col-auto'><button class='btn btn-{color}'>{icon('plus')}hinzufügen</button>"
                   "</div></form>")
            body += ("<div class='col-lg-6'>"
                     + card(table, f"<span class='badge bg-{color} me-2'></span>{label}", footer=add, body_cls="")
                     + "</div>")
        body += "</div>"
        return Response(200, self.layout(sess, "Allow- & Blocklist", body))

    # -- pages: mailboxes ---------------------------------------------------------------

    @staticmethod
    def _mailbox_names(ini: IniEditor) -> list[str]:
        return [s.split(":", 1)[1] for s in ini.sections() if s.startswith("mailbox:")]

    def page_mailboxes(self, sess: dict) -> Response:
        ini = self.ini()
        overview = self.db().mailbox_overview(7)
        add = f"<a href='/mailbox/new' class='btn btn-primary'>{icon('plus')}Postfach hinzufügen</a>"
        names = self._mailbox_names(ini)
        if not names:
            body = card(empty_state("inbox", "Noch kein Postfach", "mailguard prüft per IMAP neue Mails in deinen "
                                    "Postfächern und verschiebt Spam in eigene Ordner.", add))
            return Response(200, self.layout(sess, "Postfächer (IMAP)", body))
        body = "<div class='row row-cards'>"
        for name in names:
            sec = f"mailbox:{name}"
            dry = _bool(ini.get(sec, "dry_run", ""), _bool(ini.get("general", "dry_run", ""), True))
            enabled = _bool(ini.get(sec, "enabled", ""), True)
            stats = overview.get(name, {"verdicts": {}, "last": None})
            body += ("<div class='col-md-6 col-xl-4'>" + card(
                f"<div class='text-secondary mb-3'>{e(ini.get(sec, 'username', ''))} @ {e(ini.get(sec, 'host', ''))}</div>"
                f"<div class='subheader mb-2'>Letzte 7 Tage</div>{verdict_bar(stats['verdicts'])}"
                f"<div class='text-secondary small mt-2'>Letzte Bewertung: {e((stats['last'] or '–')[:16].replace('T', ' '))}</div>",
                f"<a href='/mailbox/{quote(name)}' class='text-reset'>{e(name)}</a>", state_badge(enabled, dry),
                footer=f"<a href='/mailbox/{quote(name)}' class='btn btn-sm'>{icon('settings')}Bearbeiten</a> "
                       f"<a href='/messages?mailbox={quote(name)}' class='btn btn-sm'>{icon('list-check')}Entscheidungen</a>")
                + "</div>")
        body += "</div>"
        return Response(200, self.layout(sess, "Postfächer (IMAP)", body, actions=add))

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
            return self.not_found(sess, "Postfach nicht gefunden.")
        action = parts[1] if len(parts) > 1 else ""

        if method == "POST" and action == "delete":
            if ini.get(sec, "password", "") == f"${{{env_name_for(name)}}}":
                env.delete(env_name_for(name))
            ini.remove_section(sec)
            # removing must not be blocked by unrelated problems elsewhere in the config
            self._save_unchecked(ini, env)
            self.flash(sess, "ok", f"Postfach {e(name)} entfernt (die Mails selbst bleiben unberührt)")
            return redirect("/mailboxes")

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
        fields = ""
        if is_new:
            fields += ("<div class='mb-3'><label class='form-label required'>Kurzname</label>"
                       f"<input type='text' name='name' class='form-control' value='{e((posted or {}).get('name', ''))}'>"
                       "<small class='form-hint'>z. B. privat, arbeit – Buchstaben, Ziffern, - und _</small></div>")
        fields += _render_fields(MAILBOX_FIELDS, values, secret_set={"password": has_pw}, groups=MAILBOX_GROUPS)
        body = (f"<form method='post'>{self.csrf(sess)}"
                + card(fields, footer=f"<button class='btn btn-primary'>{icon('device-floppy')}Speichern</button>")
                + "</form>")
        actions, modal = "", ""
        if not is_new:
            q = quote(name)
            trigger, modal = confirm_modal(
                "delete-modal", f"Postfach {e(name)} entfernen?",
                "Es wird aus der Konfiguration entfernt. Die Mails selbst bleiben unberührt.",
                f"<form method='post' action='/mailbox/{q}/delete'>{self.csrf(sess)}", "Entfernen")
            actions = (post_button(f"/mailbox/{q}/test", self.csrf(sess), "Verbindung testen", "plug-connected")
                       + f"<a href='/messages?mailbox={q}' class='btn'>{icon('list-check')}Entscheidungen</a>" + trigger)
        return self.layout(sess, "Neues Postfach" if is_new else f"Postfach {name}", body + modal, actions=actions)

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

    def _settings_tabs(self, active: str) -> str:
        tabs = [(f"/settings/{s}", t, s) for s, t, _f in SETTINGS] + [("/config", "config.ini (Experte)", "config")]
        return ("<ul class='nav nav-tabs card-header-tabs' data-bs-toggle='tabs'>" + "".join(
            f"<li class='nav-item'><a href='{href}' class='nav-link{' active' if key == active else ''}'>{e(t)}</a></li>"
            for href, t, key in tabs) + "</ul>")

    def _settings_values(self, ini: IniEditor, section: str, spec) -> tuple[dict, dict]:
        values, secret_set = {}, {}
        for key, _label, kind, _extra in spec:
            raw = ini.get(section, key, None)
            if kind == "secret":
                secret_set[key] = bool(raw)
                values[key] = ""
            elif kind == "bool":
                d = default_for(section, key)
                values[key] = _bool(raw or "", d is True or str(d).lower() == "true")
            else:
                values[key] = raw if raw is not None else default_for(section, key)
        if section == "scoring" and ini.get(section, "llm_scope", None) is None:
            values["llm_scope"] = _legacy_llm_scope(ini)
        return values, secret_set

    def page_settings(self, sess: dict, method: str, form: dict, parts: list[str]) -> Response:
        ini, env = self.ini(), self.env()
        if method == "POST":
            section = form.get("section", "")
            spec = next((f for s, _t, f in SETTINGS + RELAY_SETTINGS if s == section), None)
            if spec is None:
                return redirect("/settings")
            back = "/relay/settings" if section == "relay" else f"/settings/{section}"
            if form.get("test_llm"):
                return self._llm_test(sess)
            for key, _label, kind, extra in spec:
                current = ini.get(section, key, None)
                if kind == "secret":
                    if form.get(key):
                        ref = ini.get(section, key, "")
                        name = ref[2:-1] if ref.startswith("${") and ref.endswith("}") else ""
                        var = name if safe_secret_name(name) else extra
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
                if section == "scoring" and key == "llm_scope" and current is None:
                    current = _legacy_llm_scope(ini)
                if value != (current if current is not None else str(default_for(section, key))):
                    ini.set(section, key, value)
            if section == "scoring" and ini.get(section, "llm_scope", None) is not None:
                ini.delete(section, "llm_on_grayzone_only")  # replaced by llm_scope
            problems = self.save(ini, env)
            if problems:
                self.flash(sess, "err", "Nicht gespeichert:<br>" + "<br>".join(e(p) for p in problems))
            else:
                self.flash(sess, "ok", "Gespeichert – der Filterdienst übernimmt die Änderung automatisch")
            return redirect(back)

        section = parts[0] if parts else SETTINGS[0][0]
        entry = next(((s, t, f) for s, t, f in SETTINGS if s == section), None)
        if entry is None:
            return self.not_found(sess, "Diese Einstellungsseite gibt es nicht.")
        section, title, spec = entry
        values, secret_set = self._settings_values(ini, section, spec)
        extra_btn = (f"<button name='test_llm' value='1' class='btn'>{icon('robot')}KI testen (gespeicherter Stand)"
                     "</button>" if section == "llm" else "")
        body = (f"<form method='post' action='/settings'>{self.csrf(sess)}<input type='hidden' name='section' "
                f"value='{section}'><div class='card'><div class='card-header'>{self._settings_tabs(section)}</div>"
                f"<div class='card-body'><h3 class='card-title'>{e(title)}</h3>"
                + _render_fields(spec, values, secret_set, groups=SETTINGS_GROUPS.get(section))
                + f"</div><div class='card-footer'><div class='btn-list'><button class='btn btn-primary'>"
                f"{icon('device-floppy')}Speichern</button>{extra_btn}</div></div></div></form>")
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
                return redirect("/settings/llm")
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
        return redirect("/settings/llm")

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
        body = (f"<form method='post'>{self.csrf(sess)}<div class='card'><div class='card-header'>"
                f"{self._settings_tabs('config')}</div><div class='card-body'>"
                + alert("info", f"Direkte Bearbeitung von <code>{e(self.config_path)}</code>. Wird vor dem Speichern "
                        f"geprüft. Secrets stehen in <code>{e(self.env_path)}</code> (vorhanden: {names or '–'}) und "
                        "werden hier nicht angezeigt.")
                + f"<textarea name='text' rows='32' class='form-control font-monospace'>{e(text)}</textarea></div>"
                f"<div class='card-footer'><button class='btn btn-primary'>{icon('device-floppy')}Prüfen &amp; "
                "speichern</button></div></div></form>")
        return self.layout(sess, "Einstellungen", body)

    # -- pages: relay (MX) -------------------------------------------------------------

    @staticmethod
    def _learn_addresses_html(cfg) -> str:
        """Where to forward misjudged mails (spam@<hostname> …) – easy to mistype as spam@<domain>."""
        learn = cfg.relay.learn_addresses() if cfg else {}
        if not learn:
            return ""
        label = {"spam": "Spam", "ham": "Kein Spam"}
        items = " · ".join(f"{label[kind]}: <code>{e(addr)}</code>" for addr, kind in learn.items())
        return (f"<div class='small'>{icon('mail-forward', 'me-1')}Falsch bewertet? Weiterleiten (am besten als Anhang) "
                f"an {items} – nicht an die Adresse unter der eigenen Domain, die kennt dein Mailanbieter nicht.</div>")

    def _health_html(self, sess: dict, full: bool = False) -> str:
        """Result of the self-healing (mailguard heal): problems, and with ``full`` also what was repaired."""
        from mailguard import heal
        status = heal.load_status(self.db())
        if not status:
            return alert("info", "Die Selbstheilung ist noch nicht gelaufen. Kommt hier nach ein paar Minuten nichts: "
                         "im Container <code>mailguard heal</code> ausführen.") if full else ""

        def stamp(ts) -> str:
            return time.strftime("%d.%m. %H:%M", time.localtime(float(ts)))

        problems = list(status.get("problems", {}).values())
        body = ""
        if time.time() - float(status.get("ts", 0)) > 1800:
            body += alert("warn", f"Letzte Prüfung: {stamp(status['ts'])}. Im Container nachsehen: "
                          "<code>systemctl status mailguard-heal.timer</code>", "Die Selbstheilung läuft nicht")
        if problems:
            body += alert("err", "<ul class='mb-0'>" + "".join(
                f"<li>{e(p['text'])} <span class='text-secondary'>(seit {stamp(p['since'])})</span></li>"
                for p in problems) + "</ul>", "mailguard braucht deine Hilfe" if full else
                "<a href='/relay/setup' class='alert-link'>Es gibt ein Problem</a>")
        if not full:
            return body
        events = "".join(
            f"<div class='list-group-item'><div class='row'><div class='col-auto text-secondary'>{stamp(ev['ts'])}</div>"
            f"<div class='col'>{e(ev['text'])}</div></div></div>" for ev in status.get("events", [])[:8])
        ok_list = "".join(f"<li>{icon('check', 'text-green')} {e(t)}</li>" for t in status.get("ok", []))
        inner = f"<div class='card-body'><ul class='list-unstyled mb-0'>{ok_list}</ul></div>" if ok_list else ""
        if events:
            inner += ("<div class='card-body'><div class='subheader mb-2'>Zuletzt repariert</div>"
                      f"<div class='list-group list-group-flush'>{events}</div></div>")
        return body + card(inner, "Selbstheilung", post_button(
            "/relay/heal", self.csrf(sess), "Jetzt prüfen und reparieren", "refresh", "btn btn-sm"),
            footer=f"<span class='text-secondary small'>Letzte Prüfung {stamp(status['ts'])} – läuft alle 3 Minuten und "
                   "nach jeder Änderung</span>", cls="mb-3", body_cls="")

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
        body = card(
            "<p>Die Prüfung geht alles durch, was der Relay-Modus braucht – in der Reihenfolge, in der man es "
            "einrichtet. Bei jedem Problem steht dabei, was zu tun ist; DNS-Einträge zum Abtippen. Nach einer Änderung "
            "einfach erneut prüfen (DNS-Änderungen brauchen manchmal ein paar Minuten).</p>"
            f"<form method='post' action='/relay/setup'>{self.csrf(sess)}"
            "<label class='form-check form-switch mb-3'><input class='form-check-input' type='checkbox' name='delivery' "
            "checked><span class='form-check-label'>Zustellziele mit testen (Verbindung zum Mailserver bzw. "
            "IMAP-Login, dauert etwas länger)</span></label>"
            f"<button class='btn btn-primary'>{icon('stethoscope')}Einrichtung jetzt prüfen</button></form>", cls="mb-3")
        if result is None:
            return Response(200, self.layout(sess, "Einrichtung prüfen", body))
        when, steps = result
        finding_icon = {True: icon("check", "text-green"), False: icon("x", "text-red"),
                        None: icon("alert-triangle", "text-yellow")}
        badge = {"ok": ("green", "in Ordnung"), "warn": ("yellow", "Hinweis"), "fail": ("red", "muss behoben werden")}
        good = sum(st.status == "ok" for st in steps)
        failed = [st for st in steps if st.status == "fail"]
        summary = f"<b>{good} von {len(steps)} Schritten in Ordnung</b> (geprüft {e(when)})"
        if failed:
            summary += f" – weiter mit Schritt {steps.index(failed[0]) + 1}: <b>{e(failed[0].title)}</b>"
        else:
            summary += " – keine Fehler gefunden" + (", nur Hinweise" if good < len(steps) else "")
        body += alert("err" if failed else "ok", summary)
        for n, st in enumerate(steps, 1):
            color, label = badge[st.status]
            inner = "<ul class='list-unstyled mb-0'>" + "".join(
                f"<li class='mb-1'>{finding_icon[f.ok]} {e(f.text)}</li>" for f in st.findings) + "</ul>"
            fix = list(dict.fromkeys(st.fix))
            records = list(dict.fromkeys(st.records))
            if (fix or records) and st.status != "ok":
                text = "<br>".join(e(x) for x in fix)
                if records:
                    text += "<pre class='mt-2 mb-0'>" + "\n".join(e(r) for r in records) + "</pre>"
                inner += "<div class='mt-3'>" + alert("warn", text, "So geht's") + "</div>"
            footer = " · ".join(f"<a href='{e(href)}'>{e(lbl)}</a>" for lbl, href in dict.fromkeys(st.links))
            body += (f"<div class='card mb-3' id='{e(st.key)}'><div class='card-status-start bg-{color}'></div>"
                     f"<div class='card-header'><h3 class='card-title'>{n}. {e(st.title)}</h3><div class='card-actions'>"
                     f"<span class='badge bg-{color}-lt'>{label}</span></div></div><div class='card-body'>{inner}</div>"
                     + (f"<div class='card-footer'>{footer}</div>" if footer else "") + "</div>")
        return Response(200, self.layout(sess, "Einrichtung prüfen", body))

    @staticmethod
    def _domain_names(ini: IniEditor) -> list[str]:
        return [sec.split(":", 1)[1] for sec in ini.sections() if sec.startswith("domain:")]

    def page_relay(self, sess: dict, method: str, parts: list[str], form: dict) -> Response:
        if parts and parts[0] == "domain":
            return self.page_domain(sess, method, parts[1:], form)
        if parts and parts[0] == "setup":
            return self.page_relay_setup(sess, method, form)
        if parts and parts[0] == "settings":
            return self.page_relay_settings(sess)
        if method == "POST" and parts and parts[0] == "flush":
            from mailguard.relay.postfix import flush_queue
            out = flush_queue()
            self.flash(sess, "ok", "Warteschlange wird zugestellt" + (f": {e(out)}" if out else ""))
            return redirect("/relay")
        if method == "POST" and parts and parts[0] == "heal":
            from mailguard.heal import REQUEST_FILE
            try:
                Path(REQUEST_FILE).write_text(str(time.time()), encoding="ascii")
                self.flash(sess, "ok", "Prüfung angestoßen – das Ergebnis steht in etwa einer Minute hier")
            except OSError as exc:
                self.flash(sess, "err", f"Prüfung konnte nicht angestoßen werden: {e(exc)}")
            return redirect("/relay")
        if parts:
            return self.not_found(sess, "Seite nicht gefunden.")
        ini = self.ini()
        cfg = self.config()
        body = ""
        if cfg is None:
            body += alert("err", "Die Konfiguration ist fehlerhaft – siehe <a href='/'>Übersicht</a>.")
        if not _bool(ini.get("relay", "enabled", ""), False):
            body += alert("warn", "<ol class='mb-0'>"
                          "<li>Unter <a href='/relay/settings'>Relay-Einstellungen</a> den öffentlichen Namen (hostname) "
                          "eintragen und unten eine Domain anlegen – am besten mit Dry-Run</li>"
                          "<li>Relay aktivieren und speichern – Postfix, DNS-Resolver und Dienste richtet mailguard dann "
                          "selbst ein (beim ersten Mal ein paar Minuten)</li>"
                          "<li>Port 25 im Router auf den Container weiterleiten, MX-Record der Domain auf den hostname "
                          "setzen, dann <a href='/relay/setup'>Einrichtung prüfen</a></li></ol>",
                          "Der Relay-Modus ist aus. So geht's los:")

        else:
            body += self._health_html(sess, full=True)

        states = {u: _systemctl_active(u) for u in ("postfix", "mailguard-relay")}
        from mailguard.relay.postfix import queue_summary
        q = queue_summary()
        counts = self.db().quarantine_counts()
        queue_txt = (f"<span class='text-secondary small'>{e(q['error'][:150])}</span>" if q["error"]
                     else f"{q['total']} Mail(s), {len(q['deferred'])} verzögert")
        grid = "<div class='datagrid'>" + "".join(
            f"<div class='datagrid-item'><div class='datagrid-title'>{e(u)}</div><div class='datagrid-content'>"
            f"{status_dot(st)}</div></div>" for u, st in states.items())
        grid += (f"<div class='datagrid-item'><div class='datagrid-title'>Warteschlange</div>"
                 f"<div class='datagrid-content'>{queue_txt}</div></div>"
                 f"<div class='datagrid-item'><div class='datagrid-title'>Quarantäne</div><div class='datagrid-content'>"
                 f"<a href='/quarantine'>{counts.get('held', 0)} zurückgehalten</a></div></div></div>")
        if q["deferred"]:
            grid += ("<div class='table-responsive mt-3'><table class='table table-sm table-vcenter'><thead><tr><th>ID</th>"
                     "<th>An</th><th>Grund</th></tr></thead><tbody>" + "".join(
                         f"<tr><td>{e(it['id'])}</td><td>{e(it['to'])}</td><td class='small text-secondary'>"
                         f"{e(it['reason'][:200])}</td></tr>" for it in q["deferred"][:20]) + "</tbody></table></div>")
        body += card(grid, "Status", post_button("/relay/flush", self.csrf(sess), "Warteschlange jetzt zustellen",
                                                 "send", "btn btn-sm"), cls="mb-3")

        overview = self.db().mailbox_overview(7)
        add = f"<a href='/relay/domain/new' class='btn btn-primary'>{icon('plus')}Domain hinzufügen</a>"
        domains = self._domain_names(ini)
        body += "<h3 class='mt-4'>Domains</h3><div class='row row-cards mb-3'>"
        for name in domains:
            sec = f"domain:{name}"
            dry = _bool(ini.get(sec, "dry_run", ""), _bool(ini.get("general", "dry_run", ""), True))
            enabled = _bool(ini.get(sec, "enabled", ""), True)
            delivery = ini.get(sec, "delivery", "smtp") or "smtp"
            target = (ini.get(sec, "deliver_to", "") if delivery == "smtp"
                      else "IMAP: " + (ini.get(sec, "mailbox_map", "") or ini.get(sec, "catchall_mailbox", "")))
            stats = overview.get(f"relay:{name}", {"verdicts": {}, "last": None})
            body += ("<div class='col-md-6 col-xl-4'>" + card(
                f"<div class='text-secondary mb-3 text-truncate'>{icon('send', 'me-1')}{e(target[:80])}</div>"
                f"<div class='subheader mb-2'>Letzte 7 Tage</div>{verdict_bar(stats['verdicts'])}",
                f"<a href='/relay/domain/{quote(name)}' class='text-reset'>{e(name)}</a>", state_badge(enabled, dry),
                footer=f"<a href='/relay/domain/{quote(name)}' class='btn btn-sm'>{icon('settings')}Bearbeiten</a> "
                       f"<a href='/messages?mailbox={quote('relay:' + name)}' class='btn btn-sm'>{icon('list-check')}"
                       "Entscheidungen</a>") + "</div>")
        if not domains:
            body += "<div class='col-12'>" + card(empty_state(
                "world", "Noch keine Domain", "Für eine Domain im Relay-Modus nimmt mailguard als MX alle Mails an, "
                "prüft sie und reicht sie an deinen Mailanbieter weiter.", add)) + "</div>"
        body += "</div>"
        learn = cfg.relay.learn_addresses() if cfg else {}
        if learn:
            addrs = " · ".join(f"<code>{e(a)}</code> ({'Spam' if lbl == 'spam' else 'kein Spam'})"
                               for a, lbl in learn.items())
            body += card(f"<p>{addrs}</p><div class='text-secondary small'>Falsch bewertete Mails an diese Adressen "
                         "weiterleiten – am besten „als Anhang“, dann ist es exakt. Nur Absender der eigenen Domains "
                         "(DMARC/SPF/DKIM pass). Alternativ: Knöpfe „Spam“/„Kein Spam“ unter "
                         "<a href='/messages'>Entscheidungen</a>.</div>", f"{icon('mail-forward', 'me-2')}Lernen per "
                         "Weiterleitung", cls="mb-3")
        actions = (f"<a href='/relay/setup' class='btn'>{icon('stethoscope')}Einrichtung prüfen</a>"
                   f"<a href='/relay/settings' class='btn'>{icon('adjustments')}Einstellungen</a>{add}")
        return Response(200, self.layout(sess, "Status & Domains", body, actions=actions))

    def page_relay_settings(self, sess: dict) -> Response:
        ini = self.ini()
        body = ""
        for section, title, spec in RELAY_SETTINGS:
            values, secret_set = self._settings_values(ini, section, spec)
            body += (f"<form method='post' action='/settings' id='{section}'>{self.csrf(sess)}"
                     f"<input type='hidden' name='section' value='{section}'>"
                     + card(_render_fields(spec, values, secret_set, groups=SETTINGS_GROUPS.get(section)), e(title),
                            footer=f"<button class='btn btn-primary'>{icon('device-floppy')}Speichern</button>",
                            cls="mb-3") + "</form>")
        body += alert("info", "Änderungen werden automatisch an Postfix übergeben (Dienst mailguard-heal). "
                      "Zertifikat von Let's Encrypt: <code>mailguard relay cert</code> (Port 80 muss dafür von außen "
                      "erreichbar sein).")
        return Response(200, self.layout(sess, "Relay-Einstellungen", body))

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
            return self.not_found(sess, "Domain nicht gefunden.")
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
            self.flash(sess, "ok", f"Domain {e(name)} gespeichert – mailguard richtet alles ein und prüft "
                                   "DNS und Zustellung. Das Ergebnis steht in etwa einer Minute unter "
                                   "<a href='/relay'>Relay</a>.")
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
        mailboxes = self._mailbox_names(ini)
        fields = ""
        if is_new:
            fields += ("<div class='mb-3'><label class='form-label required'>Domain</label>"
                       f"<input type='text' name='name' class='form-control' placeholder='meine-domain.de' "
                       f"value='{e((posted or {}).get('name', ''))}'></div>")
        fields += _render_fields(DOMAIN_FIELDS, values, secret_set={"deliver_password": has_pw}, groups=DOMAIN_GROUPS,
                                 notes={"Zustellung per IMAP": (
                                     f"Vorhandene Postfächer: {e(', '.join(mailboxes) or '– keine –')} "
                                     "(<a href='/mailbox/new'>Postfach anlegen</a>). Ein Postfach, das nur als Ziel "
                                     "dient, kann „Postfach aktiv“ ausgeschaltet haben.")})
        body = (f"<form method='post'>{self.csrf(sess)}"
                + card(fields, footer=f"<button class='btn btn-primary'>{icon('device-floppy')}Speichern</button>")
                + "</form>")
        actions, modal = "", ""
        if not is_new:
            q = quote(name)
            trigger, modal = confirm_modal(
                "delete-modal", f"Domain {e(name)} entfernen?", "Postfix nimmt danach keine Mails mehr für sie an.",
                f"<form method='post' action='/relay/domain/{q}/delete'>{self.csrf(sess)}", "Entfernen")
            actions = (post_button(f"/relay/domain/{q}/test", self.csrf(sess), "Zustellung testen", "send")
                       + post_button(f"/relay/domain/{q}/dns", self.csrf(sess), "DNS prüfen (MX, A, PTR)", "world")
                       + trigger)
        return self.layout(sess, "Neue Domain" if is_new else f"Domain {name}", body + modal, actions=actions)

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
        mark = {True: "✓", False: "✗", None: "!"}
        kind = "err" if any(f.ok is False for f in findings) else "ok"
        self.flash(sess, kind, "<br>".join(f"{mark[f.ok]} {e(f.text)}" for f in findings))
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

    def _quarantine_buttons(self, sess: dict, qid: int, small: bool = True) -> str:
        size = " btn-sm" if small else ""
        return (post_button("/quarantine", self.csrf(sess), "freigeben" if small else "freigeben &amp; zustellen",
                            "" if small else "lock-open", f"btn btn-outline-success{size}",
                            hidden={"ids": qid, "op": "release"}) + " "
                + post_button("/quarantine", self.csrf(sess), "löschen", "" if small else "trash",
                              f"btn btn-outline-danger{size}", hidden={"ids": qid, "op": "delete"}))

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
        filt = ("<div class='card-body border-bottom py-3'><form method='get' class='row g-2'>"
                f"<div class='col-md-3'><select name='state' class='form-select'>{sopts}</select></div>"
                f"<div class='col-md'><div class='input-icon'><span class='input-icon-addon'>{icon('search')}</span>"
                "<input type='text' name='q' class='form-control' placeholder='Absender, Empfänger, Betreff' "
                f"value='{e(search)}'></div></div><div class='col-auto'><button class='btn btn-primary'>"
                f"{icon('filter')}Filtern</button></div></form></div>")
        table = ("<div class='table-responsive'><table class='table table-vcenter card-table'><thead><tr>"
                 "<th>Zeit (UTC)</th><th>Ergebnis</th><th>Von</th><th>An</th><th>Betreff</th><th></th></tr></thead><tbody>")
        for r in rows:
            rcpts = ", ".join(json.loads(r["recipients"]))
            reasons = json.loads(r["reasons"] or "[]")
            if r["state"] == "held":
                actions = self._quarantine_buttons(sess, r["id"])
            else:
                actions = f"<span class='badge'>{e(QUARANTINE_STATES.get(r['state'], r['state']))}</span>"
            rid = f"q{int(r['id'])}"
            score = f" {r['score']:g}"
            table += (f"<tr><td class='text-nowrap text-secondary'>{e(r['created_at'][:16].replace('T', ' '))}</td>"
                      f"<td>{verdict_badge(r['verdict'], score)}</td>"
                      f"<td class='text-break'>{e(r['from_addr'] or r['envelope_from'])}<div class='small text-secondary'>"
                      f"{e(r['client_ip'])}</div></td><td class='text-break'>{e(rcpts)}</td>"
                      f"<td><a class='text-reset' data-bs-toggle='collapse' href='#{rid}' role='button'>"
                      f"{e(r['subject'] or '(ohne Betreff)')}</a><div class='collapse' id='{rid}'><div class='small "
                      "text-secondary mt-1'>" + "<br>".join(e(x) for x in reasons) + "</div></div>"
                      f"<div><a href='/quarantine/{r['id']}' class='small'>Header ansehen</a></div></td>"
                      f"<td class='text-end text-nowrap'>{actions}</td></tr>")
        if not rows:
            table += "<tr><td colspan='6' class='text-center text-secondary py-4'>Keine Einträge.</td></tr>"
        table += "</tbody></table></div>"
        held = [str(r["id"]) for r in rows if r["state"] == "held"]
        footer, modal = "", ""
        if held:
            trigger, modal = confirm_modal(
                "delete-all", f"Alle {len(held)} angezeigten Mails löschen?", "Löschen bestätigt sie als Spam.",
                f"<form method='post' action='/quarantine'>{self.csrf(sess)}<input type='hidden' name='ids' "
                f"value='{','.join(held)}'><input type='hidden' name='op' value='delete'>", "Alle löschen")
            footer = (f"<div class='d-flex align-items-center'><div class='text-secondary small me-auto'>Freigeben lernt "
                      f"den Absender als erwünscht, Löschen bestätigt Spam.</div>{trigger}</div>")
        body = card(filt + table, f"{len(rows)} Einträge", footer=footer, body_cls="") + modal
        return Response(200, self.layout(sess, "Quarantäne", body))

    def _quarantine_detail(self, sess: dict, q, qid: int) -> Response:
        row = self.db().quarantine_get(qid)
        if row is None:
            return self.not_found(sess, "Eintrag nicht gefunden.")
        items = [("Ergebnis", verdict_badge(row["verdict"], f" {row['score']:g}")),
                 ("Status", e(QUARANTINE_STATES.get(row["state"], row["state"]))),
                 ("Von", e(row["from_addr"] or row["envelope_from"])),
                 ("Envelope-From", e(row["envelope_from"] or "<>")),
                 ("An", e(", ".join(json.loads(row["recipients"])))),
                 ("Client-IP", e(row["client_ip"])),
                 ("Betreff", e(row["subject"] or "(ohne Betreff)")),
                 ("Zeit (UTC)", e(row["created_at"][:16].replace("T", " ")))]
        grid = "<div class='datagrid'>" + "".join(
            f"<div class='datagrid-item'><div class='datagrid-title'>{t}</div><div class='datagrid-content'>{v}</div></div>"
            for t, v in items) + "</div>"
        body = card(grid, cls="mb-3")
        body += card("<ul class='mb-0'>" + "".join(f"<li>{e(x)}</li>" for x in json.loads(row["reasons"])) + "</ul>",
                     "Begründung", cls="mb-3")
        actions = ""
        if row["state"] == "held":
            try:
                head = q.raw(row).split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
            except OSError as exc:
                head = f"Datei nicht lesbar: {exc}"
            body += card(f"<pre class='mb-0' style='white-space:pre-wrap'>{e(head)}</pre>", "Header",
                         footer="<span class='text-secondary small'>Der Inhalt der Mail wird aus Sicherheitsgründen "
                                "nicht angezeigt.</span>")
            actions = self._quarantine_buttons(sess, row["id"], small=False)
        actions = f"<a href='/quarantine' class='btn'>{icon('arrow-left')}Zurück</a>" + actions
        return Response(200, self.layout(sess, f"Quarantäne #{qid}", body, actions=actions))

    def page_release_link(self, method: str, path: str, ip: str) -> Response:
        """Release link from the quarantine report: /q/<id>/<token>, no login, token is the key."""
        parts = [p for p in path.split("/") if p]
        bad = Response(404, self.layout(None, "Link ungültig",
                                        "<p class='text-center text-secondary'>Dieser Link ist ungültig oder abgelaufen.</p>"))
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
        score = f" {row['score']:g}"
        info = ("<dl class='row'>"
                f"<dt class='col-4'>Von</dt><dd class='col-8 text-break'>{e(row['from_addr'] or row['envelope_from'])}</dd>"
                f"<dt class='col-4'>An</dt><dd class='col-8 text-break'>{e(', '.join(json.loads(row['recipients'])))}</dd>"
                f"<dt class='col-4'>Betreff</dt><dd class='col-8 text-break'>{e(row['subject'])}</dd>"
                f"<dt class='col-4'>Bewertung</dt><dd class='col-8'>{verdict_badge(row['verdict'], score)}</dd></dl>")
        if row["state"] != "held":
            return Response(200, self.layout(None, "Quarantäne", info + alert(
                "info", f"Diese Mail wurde bereits bearbeitet ({e(QUARANTINE_STATES.get(row['state'], row['state']))}).")))
        if method == "POST":
            try:
                self._quarantine().release(row["id"])
                msg = alert("ok", "Freigegeben – die Mail wird jetzt zugestellt.")
            except Exception as exc:
                msg = alert("err", f"Freigabe fehlgeschlagen: {e(exc)}")
            return Response(200, self.layout(None, "Quarantäne", msg + info))
        return Response(200, self.layout(None, "Mail freigeben",
            f"{info}<form method='post'><button class='btn btn-success w-100'>{icon('lock-open')}Mail freigeben und "
            "zustellen</button></form><p class='text-secondary small mt-3 mb-0'>Nur freigeben, wenn du den Absender "
            "kennst und die Mail erwartest.</p>"))

    # -- pages: service --------------------------------------------------------------------

    def page_service(self, sess: dict) -> Response:
        grid = "<div class='datagrid'>"
        for unit in ("mailguard", "mailguard-web", "mailguard-relay", "postfix", "ollama"):
            state = _systemctl_active(unit)
            if state in ("", "unknown", "inactive") and unit in ("ollama", "mailguard-relay", "postfix"):
                continue
            grid += (f"<div class='datagrid-item'><div class='datagrid-title'>{e(unit)}</div>"
                     f"<div class='datagrid-content'>{status_dot(state)}</div></div>")
        grid += "</div>"
        body = card(grid, "Dienste", cls="mb-3")
        try:
            out = subprocess.run(["journalctl", "-u", "mailguard", "-u", "mailguard-relay", "-n", "150",
                                  "--no-pager", "-o", "short-iso"],
                                 capture_output=True, text=True, timeout=10)
            logtext = out.stdout or out.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            logtext = f"Log nicht lesbar: {exc}"
        if "No journal files" in logtext or "insufficient permissions" in logtext.lower() or not logtext.strip():
            logtext += "\n(Keine Berechtigung für das Journal – mailguard web-setup erneut ausführen)"
        body += card(f"<pre class='mb-0' style='white-space:pre-wrap'>{e(logtext)}</pre>", "Log (letzte 150 Zeilen)",
                     actions=f"<a href='/service' class='btn btn-sm'>{icon('refresh')}Neu laden</a>")
        return Response(200, self.layout(sess, "Dienst & Log", body))


# --- rendering helpers ------------------------------------------------------------------

def _legacy_llm_scope(ini: IniEditor) -> str:
    """llm_scope as the old option llm_on_grayzone_only implies it."""
    return "grayzone" if _bool(ini.get("scoring", "llm_on_grayzone_only", None) or "", True) else "all"


def _bool(value: str, default: bool) -> bool:
    v = (value or "").strip().lower()
    if v in ("1", "true", "yes", "on", "ja"):
        return True
    if v in ("0", "false", "no", "off", "nein"):
        return False
    return default


def _split_label(label: str) -> tuple[str, str]:
    """'Log-Level (DEBUG loggt Mailinhalte)' -> ('Log-Level', 'DEBUG loggt Mailinhalte') for a Tabler form-hint."""
    if label.endswith(")") and " (" in label:
        head, _, hint = label[:-1].rpartition(" (")
        if head and "(" not in hint:
            return head, hint
    return label, ""


def _render_field(key: str, label: str, kind: str, extra, value, secret_set: dict) -> str:
    text, hint = _split_label(label)
    hint_html = f"<small class='form-hint'>{e(hint)}</small>" if hint else ""
    if kind == "bool":
        return (f"<div class='mb-3'><label class='form-check form-switch mb-1'><input class='form-check-input' "
                f"type='checkbox' name='{key}' {'checked' if value else ''}><span class='form-check-label'>{e(text)}"
                f"</span></label>{hint_html}</div>")
    if kind == "choice":
        labels = PROVIDER_LABELS if key == "provider" else CHOICE_LABELS
        opts = "".join(f"<option value='{e(c)}' {'selected' if str(value) == c else ''}>"
                       f"{e(labels.get(c, c) or '(Standard)')}</option>" for c in extra)
        return (f"<div class='mb-3'><label class='form-label'>{e(text)}</label><select name='{key}' class='form-select'>"
                f"{opts}</select>{hint_html}</div>")
    if kind == "secret":
        is_set = secret_set.get(key)
        state = ("<span class='badge bg-green-lt ms-1'>gesetzt</span>" if is_set
                 else "<span class='badge bg-secondary-lt ms-1'>nicht gesetzt</span>")
        return (f"<div class='mb-3'><label class='form-label'>{e(text)}{state}</label>"
                f"<input type='password' name='{key}' class='form-control' autocomplete='new-password' "
                f"placeholder='{'leer lassen = unverändert' if is_set else ''}'>{hint_html}</div>")
    if kind == "text":
        return (f"<div class='mb-3'><label class='form-label'>{e(text)}</label><textarea name='{key}' rows='3' "
                f"class='form-control'>{e(value)}</textarea>{hint_html}</div>")
    itype = "number' step='any" if kind in ("int", "float") else "text"
    return (f"<div class='mb-3'><label class='form-label'>{e(text)}</label><input type='{itype}' name='{key}' "
            f"class='form-control' value='{e(value)}'>{hint_html}</div>")


def _render_fields(spec, values: dict, secret_set: dict | None = None, groups=None, notes: dict | None = None) -> str:
    """Fields in a two-column Tabler grid; `groups` = [(title, [keys])] adds hr-text separators."""
    by_key = {f[0]: f for f in spec}
    secret_set = secret_set or {}
    groups = list(groups or [])
    grouped = {k for _t, keys in groups for k in keys}
    rest = [f[0] for f in spec if f[0] not in grouped]
    if rest:
        groups.append(("Weitere" if groups else "", rest))
    out = ""
    for title, keys in groups:
        keys = [k for k in keys if k in by_key]
        if not keys:
            continue
        if title:
            out += f"<div class='hr-text hr-text-start'>{e(title)}</div>"
        if notes and title in notes:
            out += f"<p class='text-secondary small'>{notes[title]}</p>"
        out += "<div class='row'>"
        for key in keys:
            _k, label, kind, extra = by_key[key]
            col = "col-12" if kind == "text" else "col-md-6"
            out += f"<div class='{col}'>" + _render_field(key, label, kind, extra, values.get(key, ""), secret_set) + "</div>"
        out += "</div>"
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
            data = resp.raw if resp.raw is not None else resp.body.encode("utf-8")
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(data)))
            if "Cache-Control" not in resp.headers:
                self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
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
