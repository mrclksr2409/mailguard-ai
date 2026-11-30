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
    CHECK_NAMES, ChecksConfig, ConfigError, GeneralConfig, LearningConfig, LLMConfig, MailboxConfig,
    NotifyConfig, ScoringConfig, load_config,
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
_DEFAULTS = {"general": GeneralConfig(), "scoring": ScoringConfig(), "llm": LLMConfig(),
             "checks": ChecksConfig(), "learning": LearningConfig(), "notify": NotifyConfig()}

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
button{padding:.35rem .8rem;cursor:pointer}button.danger{background:#c0392b;color:#fff;border:0}
small{color:#666}details summary{cursor:pointer}code{background:#eee;padding:0 .2rem}
.badge{display:inline-block;padding:0 .4rem;border-radius:3px;font-size:.8rem;background:#e3e7ee}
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
                   "<a href='/service'>Dienst &amp; Log</a><a href='/logout' style='margin-left:auto'>Abmelden</a>")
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
        body += "<h3>Letzte Entscheidungen</h3>" + self._messages_table(rows)
        return Response(200, self.layout(sess, "Übersicht", body))

    def _messages_table(self, rows) -> str:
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
                    "</small></td></tr>")
        return out + "</table></div>"

    # -- pages: messages ------------------------------------------------------------

    def page_messages(self, sess: dict, query: dict) -> Response:
        mailbox = query.get("mailbox", "")
        verdict = query.get("verdict", "")
        search = query.get("q", "")
        limit = min(int(query.get("limit", "200") or 200), 2000)
        names = [s.split(":", 1)[1] for s in self.ini().sections() if s.startswith("mailbox:")]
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
        body += self._messages_table(rows)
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
            spec = next((f for s, _t, f in SETTINGS if s == section), None)
            if spec is None:
                return redirect("/settings")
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
            return redirect(f"/settings#{section}")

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

    # -- pages: service --------------------------------------------------------------------

    def page_service(self, sess: dict) -> Response:
        body = "<div class='card'>"
        for unit in ("mailguard", "mailguard-web", "ollama"):
            state = _systemctl_active(unit)
            if state in ("", "unknown") and unit == "ollama":
                continue
            body += f"{e(unit)}: <b class='{'ham' if state == 'active' else 'spam'}'>{e(state)}</b><br>"
        body += "</div>"
        try:
            out = subprocess.run(["journalctl", "-u", "mailguard", "-n", "150", "--no-pager", "-o", "short-iso"],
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
            labels = PROVIDER_LABELS if key == "provider" else {}
            opts = "".join(f"<option value='{e(c)}' {'selected' if str(value) == c else ''}>{e(labels.get(c, c) or '(Standard)')}</option>"
                           for c in extra)
            out += f"<label>{e(label)}</label><select name='{key}'>{opts}</select>"
        elif kind == "secret":
            hint = "gesetzt – leer lassen = unverändert" if (secret_set or {}).get(key) else "nicht gesetzt"
            out += (f"<label>{e(label)} <small>({hint})</small></label>"
                    f"<input type='password' name='{key}' autocomplete='new-password'>")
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

