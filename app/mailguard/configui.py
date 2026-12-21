"""Interactive configuration menu (``mailguard-config``) based on whiptail.

Edits /etc/mailguard/config.ini and mailguard.env in place: comments and
layout are preserved, only changed lines are touched. Secrets (passwords,
API keys, tokens) are always written to the env file and referenced from
the INI via ${NAME}.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mailguard import __version__
from mailguard.config import (
    CHECK_NAMES, DEFAULT_CONFIG_PATH, DEFAULT_ENV_PATH, ChecksConfig, ConfigError, GeneralConfig,
    LLMConfig, MailboxConfig, NotifyConfig, ScoringConfig, load_config,
)
from mailguard.inifile import EnvEditor, IniEditor, atomic_write

SERVICE_USER = "mailguard"
TITLE = f"mailguard-ai {__version__} – Konfiguration"
_ENV_REF_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

PROVIDER_HOSTS = {
    "gmail.com": "imap.gmail.com", "googlemail.com": "imap.gmail.com",
    "gmx.de": "imap.gmx.net", "gmx.net": "imap.gmx.net", "web.de": "imap.web.de",
    "outlook.com": "outlook.office365.com", "hotmail.com": "outlook.office365.com",
    "outlook.de": "outlook.office365.com", "t-online.de": "secureimap.t-online.de",
    "icloud.com": "imap.mail.me.com", "posteo.de": "posteo.de", "mailbox.org": "imap.mailbox.org",
}
CHECK_LABELS = {
    "authres": "Authentication-Results des Providers", "spf": "SPF", "dkim": "DKIM",
    "dmarc": "DMARC", "arc": "ARC (Weiterleitungen)", "headers": "Header-Anomalien",
    "lookalike": "Lookalike-Domains", "dnsbl": "DNS-Blocklisten", "urls": "Link-Analyse",
    "attachments": "Anhänge", "reputation": "Absender-Reputation (gelernt)",
    "bayes": "Bayes-Filter (gelernt)", "lists": "Allow-/Blocklisten",
}
PROVIDER_LABELS = {
    "none": "Keine KI (nur technische Prüfungen)",
    "ionos": "IONOS AI Model Hub",
    "openai": "OpenAI",
    "anthropic": "Anthropic (Claude)",
    "ollama": "Lokales Modell über Ollama (ohne Cloud)",
    "openai_compatible": "OpenAI-kompatibel (vLLM, LM Studio, …)",
}

LLM_SCOPE_LABELS = {
    "grayzone": "nur Grauzone (spart Anfragen)",
    "not_spam": "alle außer eindeutigem Spam (Ham + Grauzone)",
    "all": "alle Mails, auch eindeutiger Spam",
}


class Cancelled(Exception):
    pass


# --- dialog backend -----------------------------------------------------------

class Whiptail:
    _OK = ["--ok-button", "OK", "--cancel-button", "Abbrechen"]

    def __init__(self, title: str = TITLE):
        self.title = title

    @staticmethod
    def _size(lines: int = 0) -> tuple[int, int, int]:
        cols, rows = shutil.get_terminal_size((100, 30))
        width = max(60, min(cols - 4, 90))
        height = max(12, min(rows - 2, max(14, lines + 8)))
        return height, width, max(4, height - 8)

    def _run(self, args: list[str]) -> tuple[int, str]:
        proc = subprocess.run(["whiptail", "--title", self.title, *args], stderr=subprocess.PIPE, text=True)
        return proc.returncode, proc.stderr

    def menu(self, text: str, items: list[tuple[str, str]], default: str | None = None,
             show_tags: bool = False) -> str | None:
        h, w, lh = self._size(len(items))
        args = [] if show_tags else ["--notags"]
        if default:
            args += ["--default-item", default]
        flat = [x for item in items for x in item]
        rc, out = self._run([*args, "--ok-button", "Auswählen", "--cancel-button", "Zurück",
                             "--menu", text, str(h), str(w), str(lh), *flat])
        return out.strip() if rc == 0 else None

    def input(self, text: str, default: str = "") -> str | None:
        h, w, _ = self._size(text.count("\n"))
        rc, out = self._run([*self._OK, "--inputbox", text, str(min(h, 14)), str(w), default])
        return out if rc == 0 else None

    def password(self, text: str) -> str | None:
        h, w, _ = self._size(text.count("\n"))
        rc, out = self._run([*self._OK, "--passwordbox", text, str(min(h, 12)), str(w)])
        return out if rc == 0 else None

    def yesno(self, text: str, default_no: bool = False) -> bool:
        h, w, _ = self._size(text.count("\n"))
        args = ["--defaultno"] if default_no else []
        rc, _ = self._run([*args, "--yes-button", "Ja", "--no-button", "Nein", "--yesno", text, str(h), str(w)])
        return rc == 0

    def msg(self, text: str) -> None:
        h, w, _ = self._size(text.count("\n"))
        self._run(["--scrolltext", "--msgbox", text, str(h), str(w)])

    def checklist(self, text: str, items: list[tuple[str, str, bool]]) -> list[str] | None:
        h, w, lh = self._size(len(items))
        flat = [x for tag, label, on in items for x in (tag, label, "ON" if on else "OFF")]
        rc, out = self._run([*self._OK, "--notags", "--separate-output", "--checklist", text, str(h), str(w), str(lh), *flat])
        return [line for line in out.splitlines() if line] if rc == 0 else None

    def radiolist(self, text: str, items: list[tuple[str, str, bool]]) -> str | None:
        h, w, lh = self._size(len(items))
        flat = [x for tag, label, on in items for x in (tag, label, "ON" if on else "OFF")]
        rc, out = self._run([*self._OK, "--notags", "--radiolist", text, str(h), str(w), str(lh), *flat])
        return out.strip() if rc == 0 else None


# --- helpers ------------------------------------------------------------------

def env_name_for(mailbox: str) -> str:
    return "MAILGUARD_PW_" + re.sub(r"[^A-Z0-9]", "_", mailbox.upper())


def _parse_bool(value: str, default: bool) -> bool:
    v = value.strip().lower()
    if v in ("1", "true", "yes", "on", "ja"):
        return True
    if v in ("0", "false", "no", "off", "nein"):
        return False
    return default


def num(x: float) -> str:
    return f"{x:g}"


def _yn(b: bool) -> str:
    return "ja" if b else "nein"


def suggest_imap_host(username: str) -> str:
    domain = username.rsplit("@", 1)[-1].lower() if "@" in username else ""
    return PROVIDER_HOSTS.get(domain, f"imap.{domain}" if domain else "")


def validate_state(ini: IniEditor, env: EnvEditor, check_secrets: bool = True):
    """Load the given INI/ENV state as if it were saved. Raises ConfigError."""
    fd, tmp = tempfile.mkstemp(prefix="mailguard-check-", suffix=".ini")
    saved_env = {}
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(ini.text())
        for key, value in env.items().items():
            saved_env[key] = os.environ.get(key)
            os.environ[key] = value
        return load_config(tmp, check_secrets=check_secrets)
    finally:
        os.unlink(tmp)
        for key, old in saved_env.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old


class ConfigUI:
    def __init__(self, ui, config_path: str = DEFAULT_CONFIG_PATH, env_path: str = DEFAULT_ENV_PATH,
                 example_path: str | None = None):
        self.ui = ui
        self.config_path = config_path
        self.env_path = env_path
        if Path(config_path).exists():
            self.ini = IniEditor.load(config_path)
        elif example_path and Path(example_path).exists():
            self.ini = IniEditor.load(example_path)
        else:
            self.ini = IniEditor("")
        self.env = EnvEditor.load(env_path)
        self.dirty = False

    # -- value access --------------------------------------------------------

    def get(self, section: str, key: str, default) -> str:
        return self.ini.get(section, key, str(default) if not isinstance(default, list) else ", ".join(default))

    def get_bool(self, section: str, key: str, default: bool) -> bool:
        return _parse_bool(self.ini.get(section, key, ""), default)

    def set(self, section: str, key: str, value: str) -> None:
        if self.ini.get(section, key, None) != value:  # type: ignore[arg-type]
            self.ini.set(section, key, value)
            self.dirty = True

    def resolve(self, value: str) -> str:
        m = _ENV_REF_RE.match(value.strip())
        if not m:
            return value
        return self.env.get(m.group(1)) or os.environ.get(m.group(1), "")

    def set_secret(self, section: str, key: str, env_var: str, secret: str) -> None:
        current = self.ini.get(section, key, "")
        m = _ENV_REF_RE.match(current)
        var = m.group(1) if m else env_var
        self.env.set(var, secret)
        self.ini.set(section, key, f"${{{var}}}")
        self.dirty = True

    def mailboxes(self) -> list[str]:
        return [s.split(":", 1)[1] for s in self.ini.sections() if s.startswith("mailbox:")]

    # -- generic editors -----------------------------------------------------

    def edit_text(self, section: str, key: str, prompt: str, default="", allow_empty: bool = True) -> None:
        while True:
            value = self.ui.input(prompt, self.get(section, key, default))
            if value is None:
                return
            value = value.strip()
            if value or allow_empty:
                self.set(section, key, value)
                return
            self.ui.msg("Dieser Wert darf nicht leer sein.")

    def edit_number(self, section: str, key: str, prompt: str, default, kind=int, minimum=None,
                    maximum=None) -> None:
        while True:
            value = self.ui.input(prompt, self.get(section, key, default))
            if value is None:
                return
            try:
                n = kind(value.strip().replace(",", ".") if kind is float else value.strip())
            except ValueError:
                self.ui.msg(f"'{value}' ist keine gültige Zahl.")
                continue
            if (minimum is not None and n < minimum) or (maximum is not None and n > maximum):
                self.ui.msg(f"Bitte einen Wert zwischen {minimum} und {maximum} eingeben.")
                continue
            self.set(section, key, f"{n:g}" if kind is float else str(n))
            return

    def toggle(self, section: str, key: str, default: bool) -> None:
        self.set(section, key, "false" if self.get_bool(section, key, default) else "true")

    def choose(self, section: str, key: str, prompt: str, options: dict[str, str], default: str) -> str | None:
        current = self.get(section, key, default)
        choice = self.ui.radiolist(prompt, [(k, v, k == current) for k, v in options.items()])
        if choice:
            self.set(section, key, choice)
        return choice

    # -- main menu -----------------------------------------------------------

    def run(self) -> int:
        choice = "1"
        while True:
            mbs = self.mailboxes()
            dry = self.get_bool("general", "dry_run", True)
            provider = self.get("llm", "provider", "none")
            items = [
                ("1", f"Postfächer ({len(mbs)})"),
                ("2", f"KI-Anbieter ({PROVIDER_LABELS.get(provider, provider)})"),
                ("3", "Prüfungen und Schutz eigener Domains"),
                ("4", "Schwellenwerte (Scoring)"),
                ("5", "Benachrichtigungen"),
                ("6", f"Allgemein (Dry-Run global: {_yn(dry)})"),
                ("7", "Konfiguration prüfen"),
                ("8", "Speichern" + (" *" if self.dirty else "")),
                ("9", "Beenden"),
            ]
            text = "Pfeiltasten/Enter zum Navigieren, ESC = zurück."
            if self.dirty:
                text += "\nEs gibt ungespeicherte Änderungen (*)."
            choice = self.ui.menu(text, items, default=choice, show_tags=True) or "9"
            if choice == "1":
                self.menu_mailboxes()
            elif choice == "2":
                self.menu_llm()
            elif choice == "3":
                self.menu_checks()
            elif choice == "4":
                self.menu_scoring()
            elif choice == "5":
                self.menu_notify()
            elif choice == "6":
                self.menu_general()
            elif choice == "7":
                self.validate_interactive()
            elif choice == "8":
                self.save_interactive()
            elif choice == "9":
                if self.dirty and self.ui.yesno("Es gibt ungespeicherte Änderungen.\n\nJetzt speichern?"):
                    if not self.save_interactive():
                        continue
                return 0

    # -- mailboxes -----------------------------------------------------------

    def menu_mailboxes(self) -> None:
        while True:
            items = []
            for name in self.mailboxes():
                sec = f"mailbox:{name}"
                state = "deaktiviert" if not self.get_bool(sec, "enabled", True) else (
                    "Dry-Run" if self.get_bool(sec, "dry_run", self.get_bool("general", "dry_run", True))
                    else "aktiv")
                items.append((name, f"{self.get(sec, 'username', '?')} @ {self.get(sec, 'host', '?')} [{state}]"))
            items.append(("+", "Neues Postfach hinzufügen"))
            choice = self.ui.menu("Postfächer – Enter zum Bearbeiten", items, show_tags=True)
            if choice is None:
                return
            if choice == "+":
                self.add_mailbox()
            else:
                self.edit_mailbox(choice)

    def add_mailbox(self) -> None:
        existing = set(self.mailboxes())
        while True:
            name = self.ui.input("Kurzname für das Postfach (Buchstaben, Ziffern, - und _), z. B. privat oder arbeit:",
                                 "privat" if "privat" not in existing else "")
            if name is None:
                return
            name = name.strip()
            if not _NAME_RE.match(name):
                self.ui.msg("Ungültiger Name. Erlaubt: Buchstaben, Ziffern, - und _ (max. 32 Zeichen).")
            elif name in existing:
                self.ui.msg(f"Ein Postfach '{name}' gibt es schon.")
            else:
                break
        username = self.ui.input("E-Mail-Adresse bzw. IMAP-Benutzername:")
        if not username:
            return
        host = self.ui.input("IMAP-Server (IONOS: imap.ionos.de)", suggest_imap_host(username.strip()))
        if not host:
            return
        password = self.ui.password(f"Passwort für {username.strip()}:\n(wird in {self.env_path} gespeichert)")
        if password is None:
            return

        sec = f"mailbox:{name}"
        self.ini.add_section(sec)
        for key, value in (("host", host.strip()), ("port", "993"), ("ssl", "true"),
                           ("username", username.strip()), ("watch_folders", "INBOX"),
                           ("spam_folder", "Spam"), ("phishing_folder", "Phishing"),
                           ("suspect_folder", "Verdacht"), ("dry_run", "true")):
            self.ini.set(sec, key, value)
        self.set_secret(sec, "password", env_name_for(name), password)
        self.dirty = True

        if self.ui.yesno("Postfach angelegt (im Dry-Run).\n\nJetzt die Verbindung testen und die Ordner "
                         "direkt vom Server auswählen?"):
            self.pick_folders(name)
        self.edit_mailbox(name)

    def _mailbox_config(self, name: str) -> MailboxConfig:
        sec = f"mailbox:{name}"
        d = MailboxConfig(name=name)
        ssl = self.get_bool(sec, "ssl", True)
        return MailboxConfig(
            name=name, host=self.get(sec, "host", ""),
            port=int(self.get(sec, "port", 993 if ssl else 143) or 993), ssl=ssl,
            starttls=self.get_bool(sec, "starttls", False), username=self.get(sec, "username", ""),
            password=self.resolve(self.get(sec, "password", "")), watch_folders=d.watch_folders,
        )

    def _list_server_folders(self, name: str) -> list[str] | None:
        from mailguard.collector import connect
        mb = self._mailbox_config(name)
        try:
            client = connect(mb, timeout=20)
            folders = sorted(f[2] for f in client.list_folders())
            client.logout()
            return folders
        except Exception as exc:
            self.ui.msg(f"Verbindung zu {mb.host}:{mb.port} als {mb.username} fehlgeschlagen:\n\n{exc}")
            return None

    def test_mailbox(self, name: str) -> None:
        folders = self._list_server_folders(name)
        if folders is not None:
            self.ui.msg(f"Login erfolgreich.\n\nOrdner auf dem Server:\n  " + "\n  ".join(folders))

    def pick_folders(self, name: str) -> None:
        folders = self._list_server_folders(name)
        if folders is None:
            return
        sec = f"mailbox:{name}"
        watched = set(self.get(sec, "watch_folders", "INBOX").replace(" ", "").split(","))
        chosen = self.ui.checklist("Login erfolgreich. Welche Ordner sollen überwacht werden?",
                                   [(f, f, f in watched) for f in folders])
        if chosen:
            self.set(sec, "watch_folders", ", ".join(chosen))

        def pick_target(key: str, label: str, default: str, patterns: tuple[str, ...]) -> None:
            current = self.get(sec, key, default)
            guess = next((f for f in folders if f.lower().split("/")[-1].split(".")[-1] in patterns), None)
            preferred = current if current in folders else (guess or current)
            items = [(f, f, f == preferred) for f in folders if f not in (chosen or [])]
            if preferred not in folders:
                items.insert(0, (preferred, "(wird automatisch angelegt)", True))
            choice = self.ui.radiolist(f"Zielordner für {label}:", items)
            if choice:
                self.set(sec, key, choice)

        pick_target("spam_folder", "Spam", "Spam", ("spam", "junk", "junk-e-mail", "junk e-mail"))
        pick_target("phishing_folder", "Phishing", "Phishing", ("phishing",))
        pick_target("suspect_folder", "Verdacht", "Verdacht", ("verdacht",))

    def edit_mailbox(self, name: str) -> None:
        sec = f"mailbox:{name}"
        choice = None
        while True:
            if not self.ini.has_section(sec):
                return
            ssl = self.get_bool(sec, "ssl", True)
            dry = self.get_bool(sec, "dry_run", self.get_bool("general", "dry_run", True))
            has_pw = bool(self.resolve(self.get(sec, "password", "")))
            items = [
                ("host", f"Server:          {self.get(sec, 'host', '')}"),
                ("port", f"Port:            {self.get(sec, 'port', 993 if ssl else 143)}"),
                ("tls", f"Verschlüsselung: {'SSL/TLS' if ssl else 'STARTTLS'}"),
                ("username", f"Benutzer:        {self.get(sec, 'username', '')}"),
                ("password", f"Passwort:        {'gesetzt' if has_pw else 'FEHLT'}"),
                ("test", "→ Verbindung testen"),
                ("folders", "→ Ordner vom Server auswählen"),
                ("watch_folders", f"Überwachte Ordner: {self.get(sec, 'watch_folders', 'INBOX')}"),
                ("spam_folder", f"Spam-Ordner:     {self.get(sec, 'spam_folder', 'Spam')}"),
                ("phishing_folder", f"Phishing-Ordner: {self.get(sec, 'phishing_folder', 'Phishing')}"),
                ("suspect_folder", f"Verdacht-Ordner: {self.get(sec, 'suspect_folder', 'Verdacht')}"),
                ("learn", f"Aus meinen Verschiebungen lernen: {_yn(self.get_bool(sec, 'learn', True))}"),
                ("move_suspect", f"Verdacht verschieben: {_yn(self.get_bool(sec, 'move_suspect', True))}"),
                ("set_flags", f"IMAP-Keywords setzen: {_yn(self.get_bool(sec, 'set_flags', True))}"),
                ("initial_scan_days", f"Beim Erststart Tage nachbewerten: {self.get(sec, 'initial_scan_days', 0)}"),
                ("dry_run", f"Dry-Run (nur bewerten): {_yn(dry)}"),
                ("enabled", f"Postfach aktiv:  {_yn(self.get_bool(sec, 'enabled', True))}"),
                ("delete", "Postfach löschen"),
            ]
            choice = self.ui.menu(f"Postfach '{name}'", items, default=choice)
            if choice is None:
                return
            if choice == "host":
                self.edit_text(sec, "host", "IMAP-Server:", allow_empty=False)
            elif choice == "port":
                self.edit_number(sec, "port", "Port (993 = SSL/TLS, 143 = STARTTLS):", 993, minimum=1, maximum=65535)
            elif choice == "tls":
                mode = self.ui.radiolist("Verschlüsselung", [("ssl", "SSL/TLS (meist Port 993)", ssl),
                                                            ("starttls", "STARTTLS (meist Port 143)", not ssl)])
                if mode:
                    self.set(sec, "ssl", "true" if mode == "ssl" else "false")
                    self.set(sec, "starttls", "false" if mode == "ssl" else "true")
                    port = self.get(sec, "port", "")
                    if port in ("", "993", "143"):
                        self.set(sec, "port", "993" if mode == "ssl" else "143")
            elif choice == "username":
                self.edit_text(sec, "username", "Benutzername:", allow_empty=False)
            elif choice == "password":
                pw = self.ui.password(f"Neues Passwort (wird in {self.env_path} gespeichert):")
                if pw:
                    self.set_secret(sec, "password", env_name_for(name), pw)
            elif choice == "test":
                self.test_mailbox(name)
            elif choice == "folders":
                self.pick_folders(name)
            elif choice == "watch_folders":
                self.edit_text(sec, "watch_folders", "Überwachte Ordner (kommagetrennt):", "INBOX", allow_empty=False)
            elif choice in ("spam_folder", "phishing_folder", "suspect_folder"):
                self.edit_text(sec, choice, "Ordnername (wird bei Bedarf angelegt):",
                               getattr(MailboxConfig(name=name), choice), allow_empty=False)
            elif choice == "initial_scan_days":
                self.edit_number(sec, "initial_scan_days", "Beim allerersten Start Mails der letzten N Tage "
                                 "bewerten (0 = nur neue):", 0, minimum=0, maximum=365)
            elif choice in ("move_suspect", "set_flags", "enabled", "learn"):
                self.toggle(sec, choice, True)
            elif choice == "dry_run":
                if dry and not self.ui.yesno("Dry-Run ausschalten?\n\nDann werden Mails in diesem Postfach "
                                             "wirklich verschoben.", default_no=True):
                    continue
                self.set(sec, "dry_run", "false" if dry else "true")
            elif choice == "delete":
                if self.ui.yesno(f"Postfach '{name}' wirklich aus der Konfiguration entfernen?\n\n"
                                 "Die Mails selbst bleiben unberührt.", default_no=True):
                    pw_ref = _ENV_REF_RE.match(self.get(sec, "password", ""))
                    self.ini.remove_section(sec)
                    if pw_ref and pw_ref.group(1) == env_name_for(name):
                        self.env.delete(pw_ref.group(1))
                    self.dirty = True
                    return

    # -- llm -------------------------------------------------------------------

    def menu_llm(self) -> None:
        sec = "llm"
        d = LLMConfig()
        choice = None
        while True:
            provider = self.get(sec, "provider", "none")
            items = [("provider", f"Anbieter:  {PROVIDER_LABELS.get(provider, provider)}")]
            if provider != "none":
                key_set = bool(self.resolve(self.get(sec, "api_key", "")))
                items += [
                    ("model", f"Modell:    {self.get(sec, 'model', '') or 'FEHLT'}"),
                ]
                if provider != "ollama":
                    items.append(("api_key", f"API-Key:   {'gesetzt' if key_set else ('nicht nötig' if provider == 'openai_compatible' else 'FEHLT')}"))
                if provider in ("ionos", "openai_compatible", "openai", "anthropic", "ollama"):
                    items.append(("base_url", f"Base-URL:  {self.get(sec, 'base_url', '') or '(Standard)'}"))
                if provider == "anthropic":
                    items.append(("effort", f"Denktiefe: {self.get(sec, 'effort', d.effort) or 'Modell-Default'}"))
                items += [
                    ("daily_request_limit", f"Max. KI-Anfragen pro Tag: {self.get(sec, 'daily_request_limit', d.daily_request_limit)}"),
                    ("max_body_chars", f"Max. Textlänge an die KI: {self.get(sec, 'max_body_chars', d.max_body_chars)} Zeichen"),
                    ("pseudonymize", f"Adressen/Telefon/IBAN pseudonymisieren: {_yn(self.get_bool(sec, 'pseudonymize', True))}"),
                    ("test", "→ KI testen (Testanfrage senden)"),
                ]
            choice = self.ui.menu("KI-Analyse (nur für Mails in der Grauzone)", items, default=choice)
            if choice is None:
                return
            if choice == "provider":
                new = self.ui.radiolist("KI-Anbieter wählen", [(k, v, k == provider) for k, v in PROVIDER_LABELS.items()])
                if new and new != provider:
                    self.set(sec, "provider", new)
                    self._llm_wizard(new)
            elif choice == "model":
                picked = self._pick_ollama_model() if provider == "ollama" else None
                if picked:
                    self.set(sec, "model", picked)
                else:
                    self.edit_text(sec, "model", self._model_hint(provider), allow_empty=False)
            elif choice == "api_key":
                key = self.ui.password(f"API-Key (wird in {self.env_path} gespeichert):")
                if key:
                    self.set_secret(sec, "api_key", "MAILGUARD_LLM_KEY", key)
            elif choice == "base_url":
                self.edit_text(sec, "base_url", self._base_url_hint(provider), self._base_url_default(provider))
            elif choice == "effort":
                cur = self.get(sec, "effort", d.effort)
                new = self.ui.radiolist("Denktiefe (höher = gründlicher, aber teurer und langsamer)",
                                        [("low", "niedrig (empfohlen)", cur == "low"),
                                         ("medium", "mittel", cur == "medium"),
                                         ("high", "hoch", cur == "high")])
                if new:
                    self.set(sec, "effort", new)
            elif choice == "daily_request_limit":
                self.edit_number(sec, "daily_request_limit", "Maximale KI-Anfragen pro Tag (0 = unbegrenzt):",
                                 d.daily_request_limit, minimum=0)
            elif choice == "max_body_chars":
                self.edit_number(sec, "max_body_chars", "Maximale Länge des Mailtextes, der an die KI geht:",
                                 d.max_body_chars, minimum=200, maximum=50000)
            elif choice == "pseudonymize":
                self.toggle(sec, "pseudonymize", True)
            elif choice == "test":
                self.test_llm()

    @staticmethod
    def _model_hint(provider: str) -> str:
        return {
            "ionos": "Modellname aus dem IONOS AI Model Hub (siehe IONOS-Doku):",
            "openai": "OpenAI-Modell, z. B. gpt-4o-mini:",
            "anthropic": "Claude-Modell, z. B. claude-opus-5-5 (oder ein günstigeres wie claude-haiku-5-5):",
            "openai_compatible": "Modellname, z. B. llama3.1:8b:",
            "ollama": "Ollama-Modell, z. B. qwen3.5:4b (vorher: ollama pull qwen3.5:4b):",
        }.get(provider, "Modellname:")

    @staticmethod
    def _base_url_hint(provider: str) -> str:
        return {
            "ionos": "OpenAI-kompatible Base-URL laut IONOS-Doku:",
            "openai_compatible": "Base-URL des Endpunkts, z. B. http://192.168.1.20:8000/v1:",
            "ollama": "Ollama-Adresse (im selben Container: http://127.0.0.1:11434):",
        }.get(provider, "Base-URL (leer = offizieller Endpunkt):")

    @staticmethod
    def _base_url_default(provider: str) -> str:
        return {"ionos": "https://openai.inference.de-txl.ionos.com/v1",
                "openai_compatible": "http://localhost:8000/v1",
                "ollama": "http://127.0.0.1:11434"}.get(provider, "")

    def _llm_wizard(self, provider: str) -> None:
        sec = "llm"
        if provider == "none":
            return
        if provider in ("ionos", "openai_compatible", "ollama"):
            url = self.ui.input(self._base_url_hint(provider),
                                self.get(sec, "base_url", "") or self._base_url_default(provider))
            if url is not None:
                self.set(sec, "base_url", url.strip())
        else:
            self.set(sec, "base_url", "")
        model = self._pick_ollama_model() if provider == "ollama" else None
        if model is None:
            model = self.ui.input(self._model_hint(provider), self.get(sec, "model", ""))
        if model is not None:
            self.set(sec, "model", model.strip())
        if provider == "ollama":
            self.set(sec, "api_key", "")
            if self.get(sec, "timeout_seconds", "30") in ("", "30"):
                self.set(sec, "timeout_seconds", "300")
            if self.get(sec, "max_body_chars", "4000") in ("", "4000"):
                self.set(sec, "max_body_chars", "2000")
        elif provider != "openai_compatible" or self.ui.yesno("Braucht der Endpunkt einen API-Key?", default_no=True):
            key = self.ui.password(f"API-Key (wird in {self.env_path} gespeichert):")
            if key:
                self.set_secret(sec, "api_key", "MAILGUARD_LLM_KEY", key)
        if self.ui.yesno("Jetzt eine Testanfrage an die KI senden?"):
            self.test_llm()

    def _pick_ollama_model(self) -> str | None:
        """Offer the models installed in Ollama; None = ask by text input."""
        from mailguard.llm.ollama_provider import OllamaProvider
        try:
            provider = OllamaProvider(base_url=self.get("llm", "base_url", ""), model="", timeout=5,
                                      max_retries=0, max_output_tokens=10, temperature=0)
            models = provider.list_models()
            provider.close()
        except Exception:
            return None
        if not models:
            self.ui.msg("Ollama läuft, aber es ist noch kein Modell installiert.\n\n"
                        "Im Container: ollama pull qwen3.5:4b")
            return None
        current = self.get("llm", "model", "")
        return self.ui.radiolist("Installierte Ollama-Modelle:",
                                 [(m, m, m == current or (not current and i == 0)) for i, m in enumerate(models)])

    def test_llm(self) -> None:
        try:
            cfg = self.build_config(check_secrets=True)
        except ConfigError as exc:
            llm_problems = [p for p in exc.problems if p.startswith("[llm]")]
            if llm_problems:
                self.ui.msg("Die KI-Einstellungen sind noch unvollständig:\n\n" + "\n".join(llm_problems))
                return
            cfg = self.build_config(check_secrets=False)
        if cfg.llm.provider == "none":
            self.ui.msg("Es ist kein KI-Anbieter gewählt.")
            return
        from mailguard.llm import LLMGate, create_provider
        from mailguard.message import parse_message
        gate = LLMGate(cfg.llm, create_provider(cfg.llm))
        test = parse_message(b"From: Test <test@example.com>\r\nSubject: Termin morgen\r\n\r\n"
                             b"Hallo, passt dir morgen 10 Uhr fuer das Meeting? Gruss\r\n")
        result, note = gate.classify(test, [])
        gate.close()
        if result:
            self.ui.msg(f"KI antwortet korrekt.\n\nErgebnis: {result.classification} "
                        f"(Confidence {result.confidence:.2f})\nBegründung: {result.summary}\n"
                        f"Tokens: {result.input_tokens} + {result.output_tokens}")
        else:
            self.ui.msg(f"KI-Test fehlgeschlagen:\n\n{note}")

    # -- checks ----------------------------------------------------------------

    def menu_checks(self) -> None:
        sec = "checks"
        d = ChecksConfig()
        choice = None
        while True:
            enabled = [n for n in CHECK_NAMES if self.get_bool(sec, n, True)]
            items = [
                ("enabled", f"Aktive Prüfungen: {len(enabled)} von {len(CHECK_NAMES)}"),
                ("trusted_authserv_id", f"authserv-id des Providers: {self.get(sec, 'trusted_authserv_id', '') or '(nicht gesetzt)'}"),
                ("protected_domains", f"Eigene Domains:  {self.get(sec, 'protected_domains', '') or '-'}"),
                ("protected_names", f"Geschützte Namen: {self.get(sec, 'protected_names', '') or '-'}"),
                ("dnsbl_lists", f"IP-Blocklisten:  {self.get(sec, 'dnsbl_lists', d.dnsbl_lists)}"),
                ("uribl_lists", f"Link-Blocklisten: {self.get(sec, 'uribl_lists', d.uribl_lists)}"),
                ("allow_senders", f"Feste Allowlist: {self.get(sec, 'allow_senders', '') or '-'}"),
                ("block_senders", f"Feste Blocklist: {self.get(sec, 'block_senders', '') or '-'}"),
                ("rdap_young_domain_days", f"Junge Link-Domains prüfen (Tage, 0 = aus): {self.get(sec, 'rdap_young_domain_days', 0)}"),
                ("learning", "→ Lernen aus Korrekturen"),
            ]
            choice = self.ui.menu("Prüfungen (Stufe 1)", items, default=choice)
            if choice is None:
                return
            if choice == "enabled":
                chosen = self.ui.checklist("Welche Prüfungen sollen laufen?",
                                           [(n, CHECK_LABELS[n], n in enabled) for n in CHECK_NAMES])
                if chosen is not None:
                    for n in CHECK_NAMES:
                        self.set(sec, n, "true" if n in chosen else "false")
            elif choice == "trusted_authserv_id":
                if self.mailboxes() and self.ui.yesno("authserv-id automatisch aus empfangenen Mails ermitteln?\n\n"
                                                      "(liest die Header der letzten 30 Mails jedes Postfachs)"):
                    self.detect_authserv()
                    continue
                self.edit_text(sec, choice,
                               "authserv-id: erstes Wort im obersten Header 'Authentication-Results:' einer\n"
                               "empfangenen Mail (vor dem Semikolon). Mehrere kommagetrennt.\n"
                               "Leer = Provider-Ergebnisse ignorieren.")
            elif choice == "protected_domains":
                self.edit_text(sec, choice, "Eigene Domains, kommagetrennt (Schutz vor Lookalike-Domains):")
            elif choice == "protected_names":
                self.edit_text(sec, choice, "Namen, die Betrüger imitieren könnten (z. B. Geschäftsführung), "
                                            "kommagetrennt:")
            elif choice in ("dnsbl_lists", "uribl_lists"):
                self.edit_text(sec, choice, "Blocklisten, kommagetrennt (leer = keine):", getattr(d, choice))
            elif choice in ("allow_senders", "block_senders"):
                self.edit_text(sec, choice, "Adressen oder Domains, kommagetrennt.\n"
                                            "(Gelernte Einträge: mailguard list allow|block)")
            elif choice == "learning":
                self.menu_learning()
            elif choice == "rdap_young_domain_days":
                self.edit_number(sec, choice, "Link-Domains jünger als N Tage gelten als verdächtig (0 = aus):",
                                 0, minimum=0, maximum=3650)

    def detect_authserv(self) -> None:
        from mailguard.checks.authres import pick_authserv, scan_authserv
        lines, chosen = [], set()
        for name in self.mailboxes():
            if not self.get_bool(f"mailbox:{name}", "enabled", True):
                continue
            try:
                counts, total = scan_authserv(self._mailbox_config(name))
            except Exception as exc:
                lines.append(f"{name}: Verbindung fehlgeschlagen ({exc})")
                continue
            best = pick_authserv(counts, total)
            if best:
                chosen.add(best)
                lines.append(f"{name}: {best} ({counts[best]} von {total} Mails)")
            else:
                lines.append(f"{name}: kein eindeutiges Ergebnis ({dict(counts.most_common(3)) or 'keine Header'})")
        if not chosen:
            self.ui.msg("Keine eindeutige authserv-id gefunden:\n\n" + "\n".join(lines))
            return
        value = ", ".join(sorted(chosen))
        if self.ui.yesno("Ergebnis:\n\n" + "\n".join(lines) + f"\n\nAls authserv-id übernehmen?\n  {value}"):
            self.set("checks", "trusted_authserv_id", value)

    def menu_learning(self) -> None:
        sec = "learning"
        choice = None
        while True:
            allow = self.get(sec, "allow_after_corrections", 3)
            items = [
                ("autolearn", f"Eindeutige Fälle automatisch lernen: {_yn(self.get_bool(sec, 'autolearn', True))}"),
                ("allow_after_corrections",
                 f"Allowlist nach Korrekturen: {'nie' if allow == '0' else f'ab {allow}× zurückgeholt'}"),
                ("bayes_min_messages", f"Bayes aktiv ab je {self.get(sec, 'bayes_min_messages', 20)} Spam/Ham"),
                ("confirm_after_days", f"Unberührt im Spam-Ordner = bestätigt nach {self.get(sec, 'confirm_after_days', 14)} Tagen"),
            ]
            choice = self.ui.menu("Lernen aus deinen Verschiebungen:\n"
                                  "Zurückholen = erwünscht, Löschen/in Spam ziehen = Spam", items, default=choice)
            if choice is None:
                return
            if choice == "autolearn":
                self.toggle(sec, "autolearn", True)
            elif choice == "allow_after_corrections":
                self.edit_number(sec, choice, "Absender nach so vielen zurückgeholten Mails auf die Allowlist "
                                              "setzen (0 = nie, nur Reputation):", 3, minimum=0, maximum=100)
            elif choice == "bayes_min_messages":
                self.edit_number(sec, choice, "Bayes-Filter wird aktiv, sobald er je so viele Spam- und "
                                              "Ham-Mails gelernt hat:", 20, minimum=1, maximum=1000)
            elif choice == "confirm_after_days":
                self.edit_number(sec, choice, "Spam, der so viele Tage unberührt im Spam-Ordner liegt, gilt als "
                                              "bestätigt:", 14, minimum=1, maximum=365)

    # -- scoring ---------------------------------------------------------------

    def menu_scoring(self) -> None:
        sec = "scoring"
        d = ScoringConfig()
        choice = None
        while True:
            items = [
                ("ham_below", f"Ham unter Score:        {self.get(sec, 'ham_below', num(d.ham_below))}"),
                ("spam_from", f"Spam ab Score:          {self.get(sec, 'spam_from', num(d.spam_from))}"),
                ("llm_scope", f"KI bewertet:            {LLM_SCOPE_LABELS.get(self._llm_scope(), '?')}"),
                ("llm_required", f"Keine Mail ohne KI-Urteil: {_yn(self.get_bool(sec, 'llm_required', False))}"),
                ("llm_weight", f"Gewicht des KI-Ergebnisses: {self.get(sec, 'llm_weight', num(d.llm_weight))}"),
                ("phishing_confidence", f"Phishing-Ordner ab KI-Confidence: {self.get(sec, 'phishing_confidence', num(d.phishing_confidence))}"),
            ]
            choice = self.ui.menu("Schwellenwerte – zwischen 'Ham unter' und 'Spam ab' liegt die Grauzone",
                                  items, default=choice)
            if choice is None:
                return
            if choice in ("ham_below", "spam_from", "llm_weight"):
                self.edit_number(sec, choice, "Wert:", num(getattr(d, choice)), kind=float, minimum=-50, maximum=50)
            elif choice == "phishing_confidence":
                self.edit_number(sec, choice, "Confidence zwischen 0 und 1:", num(d.phishing_confidence),
                                 kind=float, minimum=0, maximum=1)
            elif choice == "llm_scope":
                if self.choose(sec, choice, "Welche Mails soll die KI bewerten?", LLM_SCOPE_LABELS, self._llm_scope()):
                    self.ini.delete(sec, "llm_on_grayzone_only")  # replaced by llm_scope
                    self.dirty = True
            elif choice == "llm_required":
                self.toggle(sec, choice, False)

    def _llm_scope(self) -> str:
        legacy = "grayzone" if self.get_bool("scoring", "llm_on_grayzone_only", True) else "all"
        return self.get("scoring", "llm_scope", legacy)

    # -- notify ----------------------------------------------------------------

    def menu_notify(self) -> None:
        sec = "notify"
        choice = None
        types = {"webhook": "Webhook (auch Home Assistant)", "ntfy": "ntfy", "gotify": "Gotify", "email": "E-Mail"}
        while True:
            enabled = self.get_bool(sec, "enabled", False)
            ntype = self.get(sec, "type", "webhook")
            items = [("enabled", f"Benachrichtigungen aktiv: {_yn(enabled)}")]
            if enabled:
                items += [("type", f"Art:          {types.get(ntype, ntype)}"),
                          ("notify_on", f"Bei:          {self.get(sec, 'notify_on', 'phishing')}")]
                if ntype == "email":
                    items += [("smtp_host", f"SMTP-Server:  {self.get(sec, 'smtp_host', '')}"),
                              ("smtp_port", f"SMTP-Port:    {self.get(sec, 'smtp_port', 587)}"),
                              ("smtp_username", f"SMTP-Benutzer: {self.get(sec, 'smtp_username', '')}"),
                              ("smtp_password", "SMTP-Passwort ändern"),
                              ("mail_from", f"Absender:     {self.get(sec, 'mail_from', '')}"),
                              ("mail_to", f"Empfänger:    {self.get(sec, 'mail_to', '')}")]
                else:
                    items += [("url", f"URL:          {self.get(sec, 'url', '') or 'FEHLT'}"),
                              ("token", "Token setzen (optional, bei Gotify Pflicht)")]
                items.append(("test", "→ Testbenachrichtigung senden"))
            choice = self.ui.menu("Benachrichtigungen (enthalten nie den Mailtext)", items, default=choice)
            if choice is None:
                return
            if choice == "enabled":
                self.toggle(sec, "enabled", False)
            elif choice == "type":
                self.choose(sec, "type", "Art der Benachrichtigung", types, "webhook")
            elif choice == "notify_on":
                cur = [x.strip() for x in self.get(sec, "notify_on", "phishing").split(",")]
                chosen = self.ui.checklist("Bei welchen Ergebnissen benachrichtigen?",
                                           [("phishing", "Phishing", "phishing" in cur),
                                            ("spam", "Spam", "spam" in cur),
                                            ("suspect", "Verdacht", "suspect" in cur)])
                if chosen:
                    self.set(sec, "notify_on", ", ".join(chosen))
            elif choice == "url":
                self.edit_text(sec, "url", {"webhook": "Webhook-URL (POST, JSON), Home Assistant: "
                                                       "http://<ha>:8123/api/webhook/<id>",
                                            "ntfy": "ntfy-URL inkl. Topic, z. B. https://ntfy.sh/mein-topic",
                                            "gotify": "Gotify-Server, z. B. https://gotify.example.com"}
                               .get(ntype, "URL:"))
            elif choice == "token":
                tok = self.ui.password(f"Token (wird in {self.env_path} gespeichert):")
                if tok:
                    self.set_secret(sec, "token", "MAILGUARD_NOTIFY_TOKEN", tok)
            elif choice == "smtp_password":
                pw = self.ui.password(f"SMTP-Passwort (wird in {self.env_path} gespeichert):")
                if pw:
                    self.set_secret(sec, "smtp_password", "MAILGUARD_SMTP_PW", pw)
            elif choice == "smtp_port":
                self.edit_number(sec, "smtp_port", "SMTP-Port (587 = STARTTLS, 465 = SSL):", 587, minimum=1, maximum=65535)
            elif choice in ("smtp_host", "smtp_username", "mail_from", "mail_to"):
                self.edit_text(sec, choice, "Wert:")
            elif choice == "test":
                self.test_notify()

    def test_notify(self) -> None:
        try:
            cfg = self.build_config(check_secrets=False)
        except ConfigError as exc:
            self.ui.msg("Konfiguration noch fehlerhaft:\n\n" + "\n".join(exc.problems))
            return
        from mailguard.notify import Notifier
        try:
            Notifier(cfg.notify).test()
            self.ui.msg("Testbenachrichtigung gesendet.")
        except Exception as exc:
            self.ui.msg(f"Senden fehlgeschlagen:\n\n{exc}")

    # -- general ---------------------------------------------------------------

    def menu_general(self) -> None:
        sec = "general"
        d = GeneralConfig()
        choice = None
        while True:
            items = [
                ("dry_run", f"Dry-Run global (Default für Postfächer): {_yn(self.get_bool(sec, 'dry_run', True))}"),
                ("log_level", f"Log-Level:      {self.get(sec, 'log_level', d.log_level)}"),
                ("dns_servers", f"DNS-Server:     {self.get(sec, 'dns_servers', '') or '(wie Container)'}"),
                ("retention_days", f"Aufbewahrung:   {self.get(sec, 'retention_days', d.retention_days)} Tage"),
            ]
            choice = self.ui.menu("Allgemein", items, default=choice)
            if choice is None:
                return
            if choice == "dry_run":
                self.toggle(sec, "dry_run", True)
            elif choice == "log_level":
                self.choose(sec, "log_level", "Log-Level (DEBUG loggt auch Mailinhalte!)",
                            {"INFO": "INFO (empfohlen)", "DEBUG": "DEBUG", "WARNING": "WARNING", "ERROR": "ERROR"},
                            "INFO")
            elif choice == "dns_servers":
                self.edit_text(sec, "dns_servers", "DNS-Server, kommagetrennt (leer = Resolver des Containers).\n"
                                                   "Hinweis: Spamhaus blockt große öffentliche Resolver.")
            elif choice == "retention_days":
                self.edit_number(sec, "retention_days", "Bewertungen so viele Tage aufbewahren:",
                                 d.retention_days, minimum=1, maximum=3650)

    # -- validation & saving ---------------------------------------------------

    def build_config(self, check_secrets: bool = True):
        """Validate the in-memory state as if it were saved."""
        return validate_state(self.ini, self.env, check_secrets)

    def validate_interactive(self) -> bool:
        try:
            cfg = self.build_config()
        except ConfigError as exc:
            self.ui.msg("Die Konfiguration hat noch Probleme:\n\n" + "\n".join(f"- {p}" for p in exc.problems))
            return False
        notes = []
        if not cfg.mailboxes:
            notes.append("- Noch kein Postfach angelegt.")
        if not cfg.checks.trusted_authserv_id:
            notes.append("- authserv-id des Providers nicht gesetzt (Prüfungen → authserv-id).")
        if cfg.llm.provider == "none":
            notes.append("- Keine KI gewählt: Mails in der Grauzone landen in 'Verdacht'.")
        dry = [m.name for m in cfg.mailboxes if m.dry_run]
        if dry:
            notes.append(f"- Im Dry-Run (nichts wird verschoben): {', '.join(dry)}")
        self.ui.msg("Konfiguration ist gültig." + ("\n\nHinweise:\n" + "\n".join(notes) if notes else ""))
        return True

    def save(self) -> None:
        atomic_write(self.env_path, self.env.text(), owner=SERVICE_USER)
        atomic_write(self.config_path, self.ini.text(), owner=SERVICE_USER)
        self.dirty = False

    def save_interactive(self) -> bool:
        try:
            self.build_config()
        except ConfigError as exc:
            if not self.ui.yesno("Die Konfiguration hat noch Probleme:\n\n"
                                 + "\n".join(f"- {p}" for p in exc.problems)
                                 + "\n\nTrotzdem speichern? (Der Dienst startet erst, wenn alles passt.)",
                                 default_no=True):
                return False
            valid = False
        else:
            valid = True
        try:
            self.save()
        except OSError as exc:
            self.ui.msg(f"Speichern fehlgeschlagen:\n\n{exc}")
            return False
        if valid and shutil.which("systemctl") and os.geteuid() == 0:
            if self.ui.yesno("Gespeichert.\n\nDienst 'mailguard' jetzt neu starten, damit die Änderungen "
                             "wirksam werden?"):
                proc = subprocess.run(["systemctl", "restart", "mailguard"], capture_output=True, text=True)
                if proc.returncode == 0:
                    self.ui.msg("Dienst neu gestartet.\n\nLog ansehen: journalctl -u mailguard -f")
                else:
                    self.ui.msg(f"Neustart fehlgeschlagen:\n\n{proc.stderr.strip()}\n\n"
                                "Details: journalctl -u mailguard -e")
        else:
            self.ui.msg(f"Gespeichert:\n  {self.config_path}\n  {self.env_path}")
        return True


def main(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="mailguard-config", description="Konfigurationsmenü für mailguard-ai")
    p.add_argument("--config", default=os.environ.get("MAILGUARD_CONFIG", DEFAULT_CONFIG_PATH))
    p.add_argument("--env-file", default=os.environ.get("MAILGUARD_ENV_FILE", DEFAULT_ENV_PATH))
    args = p.parse_args(argv)
    return run_ui(args.config, args.env_file)


def run_ui(config_path: str, env_path: str) -> int:
    if not shutil.which("whiptail"):
        print("whiptail fehlt: apt install whiptail", file=sys.stderr)
        return 1
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("mailguard-config braucht ein interaktives Terminal", file=sys.stderr)
        return 1
    target = Path(config_path)
    if (target.exists() and not os.access(target, os.W_OK)) or \
            (not target.exists() and not os.access(target.parent, os.W_OK)):
        print(f"Keine Schreibrechte für {config_path} – bitte als root ausführen", file=sys.stderr)
        return 1
    example = Path(os.environ.get("MAILGUARD_HOME", "/opt/mailguard")) / "config" / "config.example.ini"
    try:
        return ConfigUI(Whiptail(), config_path, env_path, str(example)).run()
    except KeyboardInterrupt:
        return 130
