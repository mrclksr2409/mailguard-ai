"""Configuration loading and validation.

The configuration is an INI file. Values may reference environment variables
with ``${NAME}`` syntax; they are resolved at load time. Secrets are typically
provided via ``/etc/mailguard/mailguard.env`` (loaded by systemd and by the CLI).
"""

from __future__ import annotations

import configparser
import contextlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG_PATH = "/etc/mailguard/config.ini"
DEFAULT_ENV_PATH = "/etc/mailguard/mailguard.env"

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

LLM_PROVIDERS = ("ionos", "openai", "anthropic", "openai_compatible", "ollama", "none")
NOTIFY_TYPES = ("webhook", "email", "ntfy", "gotify")
RELAY_DELIVERY = ("smtp", "imap")
RELAY_RECIPIENTS = ("verify", "list", "catchall")
RELAY_TLS = ("none", "may", "encrypt")
RELAY_ACTIONS = {
    "on_suspect": ("tag", "quarantine"),
    "on_spam": ("tag", "quarantine", "reject"),
    "on_phishing": ("tag", "quarantine", "reject"),
}
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
CHECK_NAMES = (
    "authres", "spf", "dkim", "dmarc", "arc", "headers", "lookalike",
    "dnsbl", "urls", "attachments", "reputation", "bayes", "lists",
)


class ConfigError(Exception):
    """Raised when the configuration is invalid. Carries a list of problems."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("\n".join(problems))


@dataclass
class GeneralConfig:
    log_level: str = "INFO"
    log_format: str = "text"  # text | json
    log_file: str = ""
    dry_run: bool = True
    database: str = "/var/lib/mailguard/mailguard.db"
    dns_servers: list[str] = field(default_factory=list)
    dns_timeout: float = 5.0
    retention_days: int = 90


LLM_SCOPES = ("grayzone", "not_spam", "all")


@dataclass
class ScoringConfig:
    ham_below: float = 3.0
    spam_from: float = 8.0
    llm_on_grayzone_only: bool = True  # deprecated, only read when llm_scope is not set
    # which stage-1 results go to the LLM: grayzone | not_spam | all
    llm_scope: str = "grayzone"
    # no delivery without an LLM verdict: on LLM failure the mail is retried later
    llm_required: bool = False
    llm_weight: float = 6.0
    phishing_confidence: float = 0.8
    weights: dict[str, float] = field(default_factory=dict)


@dataclass
class LLMConfig:
    provider: str = "none"
    model: str = ""
    api_key: str = ""
    base_url: str = ""
    max_body_chars: int = 4000
    pseudonymize: bool = True
    timeout_seconds: float = 30.0
    max_retries: int = 2
    daily_request_limit: int = 500
    daily_token_limit: int = 0  # 0 = unlimited
    temperature: float = 0.0
    max_output_tokens: int = 2000
    effort: str = "low"  # anthropic only: low | medium | high | "" (model default)
    # ollama only
    context_length: int = 8192
    keep_alive: str = "24h"
    think: bool = False
    cost_per_1k_input: float = 0.0
    cost_per_1k_output: float = 0.0


@dataclass
class ChecksConfig:
    enabled: dict[str, bool] = field(default_factory=lambda: {n: True for n in CHECK_NAMES})
    dnsbl_lists: list[str] = field(default_factory=lambda: ["zen.spamhaus.org", "bl.spamcop.net"])
    uribl_lists: list[str] = field(default_factory=lambda: ["dbl.spamhaus.org"])
    trusted_authserv_id: str = ""
    protected_domains: list[str] = field(default_factory=list)
    protected_names: list[str] = field(default_factory=list)
    trusted_networks: list[str] = field(default_factory=list)
    url_shorteners: list[str] = field(default_factory=list)
    known_brand_domains: list[str] = field(default_factory=list)
    trusted_arc_sealers: list[str] = field(default_factory=lambda: ["google.com", "microsoft.com"])
    rdap_young_domain_days: int = 0  # 0 = disabled
    allow_senders: list[str] = field(default_factory=list)
    block_senders: list[str] = field(default_factory=list)


@dataclass
class LearningConfig:
    # train the Bayes filter from very clear cases (stage-1 score without Bayes)
    autolearn: bool = True
    autolearn_ham_below: float = -2.0
    autolearn_spam_from: float = 12.0
    # put a sender on the allowlist after this many rescued mails (0 = never)
    allow_after_corrections: int = 3
    # Bayes only scores once it has seen this many spam AND ham mails
    bayes_min_messages: int = 20
    # mail left in a target folder this long counts as confirmed
    confirm_after_days: int = 14
    # how often (seconds) target folders are checked for moved/deleted mails
    check_interval: int = 600


@dataclass
class WebConfig:
    enabled: bool = True
    listen: str = "0.0.0.0"
    port: int = 8080
    password_hash: str = ""  # set with: mailguard web-password


@dataclass
class MailboxConfig:
    name: str
    host: str = ""
    port: int = 993
    ssl: bool = True
    starttls: bool = False
    username: str = ""
    password: str = ""
    watch_folders: list[str] = field(default_factory=lambda: ["INBOX"])
    spam_folder: str = "Spam"
    phishing_folder: str = "Phishing"
    suspect_folder: str = "Verdacht"
    learn_spam_folder: str = ""  # deprecated: drained and removed automatically
    learn: bool = True
    move_suspect: bool = True
    set_flags: bool = True
    subject_prefix: str = ""
    dry_run: bool = True
    initial_scan_days: int = 0
    poll_interval: int = 120
    use_idle: bool = True
    enabled: bool = True


@dataclass
class RelayConfig:
    enabled: bool = False
    hostname: str = ""            # public name of the MX, e.g. mx.example.com
    listen: str = "all"           # Postfix inet_interfaces
    port: int = 25
    milter_port: int = 10030      # 127.0.0.1, mailguard milter
    lmtp_port: int = 10024        # 127.0.0.1, mailguard IMAP delivery
    reinject_port: int = 10025    # 127.0.0.1, Postfix without filter (release, reports)
    max_message_size_mb: int = 50
    smtp_time_budget: int = 60    # seconds the LLM may take during the SMTP dialogue
    on_failure: str = "tempfail"  # mailguard not reachable: tempfail | accept
    postscreen: bool = True
    tls_cert_file: str = ""       # empty: Let's Encrypt for hostname if present, else snakeoil
    tls_key_file: str = ""
    quarantine_days: int = 30
    report_schedule: str = "daily 08:00"  # off | daily HH:MM | weekly <mon..sun> HH:MM
    report_to: list[str] = field(default_factory=lambda: ["recipients"])
    report_from: str = ""
    web_url: str = ""             # base URL of the dashboard for release links
    # learning by forwarding: <local part>@<hostname> (empty = off)
    learn_spam_address: str = "spam"
    learn_ham_address: str = "kein-spam"
    learn_senders: list[str] = field(default_factory=list)  # besides the relay domains: addresses/domains

    def learn_addresses(self) -> dict[str, str]:
        """Full learn addresses -> 'spam' | 'ham' (they live under the relay hostname, whose
        A record routes mail to us even when the mailbox provider hosts the real domain)."""
        if not self.hostname:
            return {}
        out = {}
        for local, label in ((self.learn_spam_address, "spam"), (self.learn_ham_address, "ham")):
            if local:
                out[f"{local}@{self.hostname}"] = label
        return out


@dataclass
class DomainConfig:
    name: str
    enabled: bool = True
    delivery: str = "smtp"        # smtp | imap
    deliver_to: str = ""          # host[:port] for smtp
    deliver_tls: str = "may"
    deliver_username: str = ""
    deliver_password: str = ""
    recipients: str = "verify"    # smtp: verify | list | catchall
    recipient_list: list[str] = field(default_factory=list)
    mailbox_map: dict[str, str] = field(default_factory=dict)  # imap: address -> mailbox
    catchall_mailbox: str = ""
    on_suspect: str = "tag"
    on_spam: str = "quarantine"
    on_phishing: str = "quarantine"
    dry_run: bool = True

    @property
    def deliver_host(self) -> str:
        return split_host_port(self.deliver_to, 25)[0]

    @property
    def deliver_port(self) -> int:
        return split_host_port(self.deliver_to, 25)[1]

    def mailbox_for(self, address: str) -> str | None:
        address = address.lower()
        return self.mailbox_map.get(address) or self.catchall_mailbox or None


def split_host_port(value: str, default_port: int) -> tuple[str, int]:
    value = (value or "").strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
    elif value.count(":") == 1:
        host, _, port = value.partition(":")
    else:
        host, port = value, ""
    try:
        return host.strip(), int(port) if port else default_port
    except ValueError:
        return host.strip(), -1


def parse_schedule(value: str) -> tuple[str, int | None, int, int] | None:
    """'daily 08:00' -> ('daily', None, 8, 0); 'weekly mon 07:30' -> ('weekly', 0, 7, 30);
    'off' -> ('off', None, 0, 0). None if invalid."""
    parts = (value or "off").lower().split()
    if parts == ["off"] or not parts:
        return ("off", None, 0, 0)
    day = None
    if parts[0] == "weekly" and len(parts) == 3 and parts[1] in WEEKDAYS:
        day, clock = WEEKDAYS.index(parts[1]), parts[2]
    elif parts[0] == "daily" and len(parts) == 2:
        clock = parts[1]
    else:
        return None
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", clock)
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        return None
    return (parts[0], day, int(m.group(1)), int(m.group(2)))


@dataclass
class NotifyConfig:
    enabled: bool = False
    type: str = "webhook"
    url: str = ""
    token: str = ""
    notify_on: list[str] = field(default_factory=lambda: ["phishing"])
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_starttls: bool = True
    smtp_username: str = ""
    smtp_password: str = ""
    mail_from: str = ""
    mail_to: str = ""


@dataclass
class Config:
    general: GeneralConfig
    scoring: ScoringConfig
    llm: LLMConfig
    checks: ChecksConfig
    mailboxes: list[MailboxConfig]
    notify: NotifyConfig
    learning: LearningConfig = field(default_factory=LearningConfig)
    web: WebConfig = field(default_factory=WebConfig)
    relay: RelayConfig = field(default_factory=RelayConfig)
    domains: list[DomainConfig] = field(default_factory=list)
    path: str = ""

    def domain(self, name: str) -> DomainConfig | None:
        name = name.lower().rstrip(".")
        for d in self.domains:
            if d.name == name:
                return d
        return None

    def mailbox(self, name: str) -> MailboxConfig:
        for mb in self.mailboxes:
            if mb.name == name:
                return mb
        raise KeyError(name)


# Values from mailguard.env. Deliberately not written to os.environ: the file belongs to the
# unprivileged service user, and root commands start child processes (apt, systemctl, postfix)
# that must never inherit names like LD_PRELOAD or PATH from it.
_file_env: dict[str, str] = {}


def load_env_file(path: str = DEFAULT_ENV_PATH, override: bool = False) -> None:
    """Load KEY=VALUE lines for ${NAME} references (override=False: the process environment wins)."""
    p = Path(path)
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, PermissionError):
        return
    _file_env.clear()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        from mailguard.inifile import EnvEditor
        if override or key not in os.environ:
            _file_env[key] = EnvEditor.unquote(value)


def env_value(name: str) -> str | None:
    """What ${NAME} in config.ini resolves to."""
    return _file_env.get(name, os.environ.get(name))


@contextlib.contextmanager
def temporary_env(values: dict[str, str]):
    """Resolve references as if ``values`` were the saved mailguard.env (to validate before saving)."""
    saved = dict(_file_env)
    _file_env.update(values)
    try:
        yield
    finally:
        _file_env.clear()
        _file_env.update(saved)


class _Reader:
    """Typed access to an INI section that collects problems instead of raising."""

    def __init__(self, cp: configparser.ConfigParser, section: str, problems: list[str],
                 unresolved: dict[str, str] | None = None):
        self.cp = cp
        self.section = section
        self.problems = problems
        self.unresolved = unresolved if unresolved is not None else {}

    def has(self, key: str) -> bool:
        return self.cp.has_section(self.section) and self.cp.has_option(self.section, key)

    def raw(self, key: str) -> str | None:
        if not self.has(key):
            return None
        value = self.cp.get(self.section, key)
        missing = []

        def repl(m: re.Match) -> str:
            name = m.group(1)
            found = env_value(name)
            if found is None:
                missing.append(name)
                return ""
            return found

        value = _ENV_RE.sub(repl, value)
        if missing:
            # only reported if the value is actually required (see _require)
            self.unresolved[f"{self.section}.{key}"] = missing[0]
        return value.strip()

    def str(self, key: str, default: str = "") -> str:
        v = self.raw(key)
        return default if v is None else v

    def bool(self, key: str, default: bool) -> bool:
        v = self.raw(key)
        if v is None or v == "":
            return default
        lv = v.lower()
        if lv in ("1", "true", "yes", "on", "ja"):
            return True
        if lv in ("0", "false", "no", "off", "nein"):
            return False
        self.problems.append(f"[{self.section}] {key}: '{v}' ist kein Wahrheitswert (true/false)")
        return default

    def int(self, key: str, default: int, minimum: int | None = None) -> int:
        v = self.raw(key)
        if v is None or v == "":
            return default
        try:
            n = int(v)
        except ValueError:
            self.problems.append(f"[{self.section}] {key}: '{v}' ist keine ganze Zahl")
            return default
        if minimum is not None and n < minimum:
            self.problems.append(f"[{self.section}] {key}: Wert muss >= {minimum} sein")
        return n

    def float(self, key: str, default: float) -> float:
        v = self.raw(key)
        if v is None or v == "":
            return default
        try:
            return float(v)
        except ValueError:
            self.problems.append(f"[{self.section}] {key}: '{v}' ist keine Zahl")
            return default

    def list(self, key: str, default: list[str] | None = None) -> list[str]:
        v = self.raw(key)
        if v is None:
            return list(default or [])
        return [item.strip() for item in re.split(r"[,\n]", v) if item.strip()]


_KNOWN_KEYS = {
    "general": set(GeneralConfig.__dataclass_fields__),
    "scoring": set(ScoringConfig.__dataclass_fields__) - {"weights"},
    "llm": set(LLMConfig.__dataclass_fields__),
    "checks": (set(ChecksConfig.__dataclass_fields__) - {"enabled"}) | set(CHECK_NAMES),
    "notify": set(NotifyConfig.__dataclass_fields__),
    "learning": set(LearningConfig.__dataclass_fields__),
    "web": set(WebConfig.__dataclass_fields__),
    "mailbox": set(MailboxConfig.__dataclass_fields__) - {"name"},
    "relay": set(RelayConfig.__dataclass_fields__),
    "domain": set(DomainConfig.__dataclass_fields__) - {"name"},
}


def load_config(path: str = DEFAULT_CONFIG_PATH, *, check_secrets: bool = True) -> Config:
    """Load and validate the configuration. Raises ConfigError with all problems."""
    problems: list[str] = []
    unresolved: dict[str, str] = {}

    def need(section: str, key: str, what: str) -> None:
        env = unresolved.get(f"{section}.{key}")
        if env:
            problems.append(f"[{section}] {key}: {what}, Umgebungsvariable ${{{env}}} ist nicht gesetzt "
                            f"(z. B. in {DEFAULT_ENV_PATH})")
        else:
            problems.append(f"[{section}] {key}: {what}")

    cp = configparser.ConfigParser(
        interpolation=None, inline_comment_prefixes=(";", "#"), strict=True
    )
    try:
        with open(path, encoding="utf-8") as fh:
            cp.read_file(fh)
    except FileNotFoundError:
        raise ConfigError([f"Konfigurationsdatei nicht gefunden: {path}"])
    except PermissionError:
        raise ConfigError([f"Keine Leserechte für Konfigurationsdatei: {path}"])
    except configparser.Error as exc:
        raise ConfigError([f"Konfigurationsdatei fehlerhaft: {exc}"])

    for section in cp.sections():
        kind = section.split(":", 1)[0] if section.startswith(("mailbox:", "domain:")) else section
        if kind == "weights":
            continue
        known = _KNOWN_KEYS.get(kind)
        if known is None:
            problems.append(f"[{section}]: unbekannter Abschnitt")
            continue
        for key in cp.options(section):
            if key not in known:
                problems.append(f"[{section}] {key}: unbekannter Schlüssel")

    g = _Reader(cp, "general", problems, unresolved)
    general = GeneralConfig(
        log_level=g.str("log_level", "INFO").upper(),
        log_format=g.str("log_format", "text").lower(),
        log_file=g.str("log_file", ""),
        dry_run=g.bool("dry_run", True),
        database=g.str("database", GeneralConfig.database),
        dns_servers=g.list("dns_servers", []),
        dns_timeout=g.float("dns_timeout", 5.0),
        retention_days=g.int("retention_days", 90, minimum=1),
    )
    if general.log_level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        problems.append("[general] log_level: erlaubt sind DEBUG, INFO, WARNING, ERROR")
    if general.log_format not in ("text", "json"):
        problems.append("[general] log_format: erlaubt sind text, json")

    s = _Reader(cp, "scoring", problems, unresolved)
    scoring = ScoringConfig(
        ham_below=s.float("ham_below", 3.0),
        spam_from=s.float("spam_from", 8.0),
        llm_on_grayzone_only=s.bool("llm_on_grayzone_only", True),
        llm_required=s.bool("llm_required", False),
        llm_weight=s.float("llm_weight", 6.0),
        phishing_confidence=s.float("phishing_confidence", 0.8),
    )
    scope_default = "grayzone" if scoring.llm_on_grayzone_only else "all"
    scoring.llm_scope = s.str("llm_scope", scope_default).strip().lower() or scope_default
    if scoring.llm_scope not in LLM_SCOPES:
        problems.append(f"[scoring] llm_scope: erlaubt sind {', '.join(LLM_SCOPES)}")
    if scoring.ham_below >= scoring.spam_from:
        problems.append("[scoring] ham_below muss kleiner als spam_from sein")
    if not 0 <= scoring.phishing_confidence <= 1:
        problems.append("[scoring] phishing_confidence muss zwischen 0 und 1 liegen")
    if cp.has_section("weights"):
        w = _Reader(cp, "weights", problems, unresolved)
        for key in cp.options("weights"):
            if key not in CHECK_NAMES and key != "llm":
                problems.append(f"[weights] {key}: unbekannte Prüfung")
                continue
            scoring.weights[key] = w.float(key, 1.0)

    lr = _Reader(cp, "llm", problems, unresolved)
    llm = LLMConfig(
        provider=lr.str("provider", "none").lower(),
        model=lr.str("model", ""),
        api_key=lr.str("api_key", ""),
        base_url=lr.str("base_url", ""),
        max_body_chars=lr.int("max_body_chars", 4000, minimum=200),
        pseudonymize=lr.bool("pseudonymize", True),
        timeout_seconds=lr.float("timeout_seconds", 30.0),
        max_retries=lr.int("max_retries", 2, minimum=0),
        daily_request_limit=lr.int("daily_request_limit", 500, minimum=0),
        daily_token_limit=lr.int("daily_token_limit", 0, minimum=0),
        temperature=lr.float("temperature", 0.0),
        max_output_tokens=lr.int("max_output_tokens", 2000, minimum=50),
        effort=lr.str("effort", "low").lower(),
        context_length=lr.int("context_length", 8192, minimum=1024),
        keep_alive=lr.str("keep_alive", "24h"),
        think=lr.bool("think", False),
        cost_per_1k_input=lr.float("cost_per_1k_input", 0.0),
        cost_per_1k_output=lr.float("cost_per_1k_output", 0.0),
    )
    if llm.effort not in ("", "low", "medium", "high", "xhigh", "max"):
        problems.append("[llm] effort: erlaubt sind low, medium, high, xhigh, max oder leer")
    if llm.provider not in LLM_PROVIDERS:
        problems.append(f"[llm] provider: '{llm.provider}' unbekannt, erlaubt: {', '.join(LLM_PROVIDERS)}")
    elif llm.provider != "none":
        if not llm.model or llm.model.startswith("<"):
            problems.append("[llm] model: Modellname fehlt")
        if llm.provider in ("ionos", "openai_compatible") and not llm.base_url:
            problems.append(f"[llm] base_url: für provider={llm.provider} erforderlich")
        if llm.provider in ("ionos", "openai", "anthropic") and not llm.api_key and check_secrets:
            need("llm", "api_key", f"für provider={llm.provider} erforderlich")

    c = _Reader(cp, "checks", problems, unresolved)
    checks = ChecksConfig(
        enabled={n: c.bool(n, True) for n in CHECK_NAMES},
        dnsbl_lists=c.list("dnsbl_lists", ChecksConfig().dnsbl_lists),
        uribl_lists=c.list("uribl_lists", ChecksConfig().uribl_lists),
        trusted_authserv_id=c.str("trusted_authserv_id", ""),
        protected_domains=[d.lower() for d in c.list("protected_domains", [])],
        protected_names=c.list("protected_names", []),
        trusted_networks=c.list("trusted_networks", []),
        url_shorteners=[d.lower() for d in c.list("url_shorteners", [])],
        known_brand_domains=[d.lower() for d in c.list("known_brand_domains", [])],
        trusted_arc_sealers=[d.lower() for d in c.list("trusted_arc_sealers", ["google.com", "microsoft.com"])],
        rdap_young_domain_days=c.int("rdap_young_domain_days", 0, minimum=0),
        allow_senders=[d.lower() for d in c.list("allow_senders", [])],
        block_senders=[d.lower() for d in c.list("block_senders", [])],
    )
    if checks.trusted_authserv_id.startswith("<"):
        checks.trusted_authserv_id = ""
    import ipaddress
    for net in checks.trusted_networks:
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError:
            problems.append(f"[checks] trusted_networks: '{net}' ist kein gültiges Netz")

    mailboxes: list[MailboxConfig] = []
    for section in cp.sections():
        if not section.startswith("mailbox:"):
            continue
        name = section.split(":", 1)[1].strip()
        if not name:
            problems.append(f"[{section}]: Postfachname fehlt")
            continue
        m = _Reader(cp, section, problems, unresolved)
        ssl = m.bool("ssl", True)
        mb = MailboxConfig(
            name=name,
            host=m.str("host", ""),
            port=m.int("port", 993 if ssl else 143, minimum=1),
            ssl=ssl,
            starttls=m.bool("starttls", False),
            username=m.str("username", ""),
            password=m.str("password", ""),
            watch_folders=m.list("watch_folders", ["INBOX"]),
            spam_folder=m.str("spam_folder", "Spam"),
            phishing_folder=m.str("phishing_folder", "Phishing"),
            suspect_folder=m.str("suspect_folder", "Verdacht"),
            learn_spam_folder=m.str("learn_spam_folder", ""),
            learn=m.bool("learn", True),
            move_suspect=m.bool("move_suspect", True),
            set_flags=m.bool("set_flags", True),
            subject_prefix=m.str("subject_prefix", ""),
            dry_run=m.bool("dry_run", general.dry_run),
            initial_scan_days=m.int("initial_scan_days", 0, minimum=0),
            poll_interval=m.int("poll_interval", 120, minimum=10),
            use_idle=m.bool("use_idle", True),
            enabled=m.bool("enabled", True),
        )
        if not mb.host:
            problems.append(f"[{section}] host: fehlt")
        if not mb.username:
            problems.append(f"[{section}] username: fehlt")
        if not mb.password and check_secrets:
            need(section, "password", "fehlt")
        if not mb.watch_folders:
            problems.append(f"[{section}] watch_folders: mindestens ein Ordner nötig")
        if mb.ssl and mb.starttls:
            problems.append(f"[{section}]: ssl und starttls schließen sich aus")
        if not mb.ssl and not mb.starttls:
            problems.append(f"[{section}]: unverschlüsselte Verbindung ist nicht erlaubt (ssl oder starttls aktivieren)")
        targets = {mb.spam_folder, mb.phishing_folder, mb.suspect_folder}
        for wf in mb.watch_folders:
            if wf in targets:
                problems.append(f"[{section}] watch_folders: '{wf}' ist zugleich Zielordner")
        mailboxes.append(mb)

    n = _Reader(cp, "notify", problems, unresolved)
    notify = NotifyConfig(
        enabled=n.bool("enabled", False),
        type=n.str("type", "webhook").lower(),
        url=n.str("url", ""),
        token=n.str("token", ""),
        notify_on=[x.lower() for x in n.list("notify_on", ["phishing"])],
        smtp_host=n.str("smtp_host", ""),
        smtp_port=n.int("smtp_port", 587, minimum=1),
        smtp_starttls=n.bool("smtp_starttls", True),
        smtp_username=n.str("smtp_username", ""),
        smtp_password=n.str("smtp_password", ""),
        mail_from=n.str("mail_from", ""),
        mail_to=n.str("mail_to", ""),
    )
    if notify.enabled:
        if notify.type not in NOTIFY_TYPES:
            problems.append(f"[notify] type: '{notify.type}' unbekannt, erlaubt: {', '.join(NOTIFY_TYPES)}")
        elif notify.type in ("webhook", "ntfy", "gotify") and not notify.url:
            problems.append(f"[notify] url: für type={notify.type} erforderlich")
        elif notify.type == "email" and not (notify.smtp_host and notify.mail_to and notify.mail_from):
            problems.append("[notify] smtp_host, mail_from und mail_to sind für type=email erforderlich")
        elif notify.type == "email" and notify.smtp_username and not notify.smtp_password and check_secrets:
            need("notify", "smtp_password", "fehlt")
        for cat in notify.notify_on:
            if cat not in ("phishing", "spam", "suspect"):
                problems.append(f"[notify] notify_on: '{cat}' unbekannt (phishing, spam, suspect)")

    le = _Reader(cp, "learning", problems, unresolved)
    learning = LearningConfig(
        autolearn=le.bool("autolearn", True),
        autolearn_ham_below=le.float("autolearn_ham_below", -2.0),
        autolearn_spam_from=le.float("autolearn_spam_from", 12.0),
        allow_after_corrections=le.int("allow_after_corrections", 3, minimum=0),
        bayes_min_messages=le.int("bayes_min_messages", 20, minimum=1),
        confirm_after_days=le.int("confirm_after_days", 14, minimum=1),
        check_interval=le.int("check_interval", 600, minimum=60),
    )
    if learning.autolearn_ham_below >= learning.autolearn_spam_from:
        problems.append("[learning] autolearn_ham_below muss kleiner als autolearn_spam_from sein")

    w = _Reader(cp, "web", problems, unresolved)
    web = WebConfig(
        enabled=w.bool("enabled", True),
        listen=w.str("listen", "0.0.0.0"),
        port=w.int("port", 8080, minimum=1),
        password_hash=w.str("password_hash", ""),
    )

    relay, domains = _load_relay(cp, problems, unresolved, general, mailboxes, check_secrets, need)

    if problems:
        raise ConfigError(problems)
    return Config(general, scoring, llm, checks, mailboxes, notify, learning, web, relay=relay,
                  domains=domains, path=path)


_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
_ADDR_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+$")


def _load_relay(cp, problems, unresolved, general, mailboxes, check_secrets, need):
    r = _Reader(cp, "relay", problems, unresolved)
    relay = RelayConfig(
        enabled=r.bool("enabled", False),
        hostname=r.str("hostname", "").lower().rstrip("."),
        listen=r.str("listen", "all"),
        port=r.int("port", 25, minimum=1),
        milter_port=r.int("milter_port", 10030, minimum=1),
        lmtp_port=r.int("lmtp_port", 10024, minimum=1),
        reinject_port=r.int("reinject_port", 10025, minimum=1),
        max_message_size_mb=r.int("max_message_size_mb", 50, minimum=1),
        smtp_time_budget=r.int("smtp_time_budget", 60, minimum=5),
        on_failure=r.str("on_failure", "tempfail").lower(),
        postscreen=r.bool("postscreen", True),
        tls_cert_file=r.str("tls_cert_file", ""),
        tls_key_file=r.str("tls_key_file", ""),
        quarantine_days=r.int("quarantine_days", 30, minimum=1),
        report_schedule=r.str("report_schedule", "daily 08:00"),
        report_to=[x.lower() for x in r.list("report_to", ["recipients"])],
        report_from=r.str("report_from", "").lower(),
        web_url=r.str("web_url", "").rstrip("/"),
        learn_spam_address=r.str("learn_spam_address", "spam").lower(),
        learn_ham_address=r.str("learn_ham_address", "kein-spam").lower(),
        learn_senders=[x.lower() for x in r.list("learn_senders", [])],
    )
    for key in ("learn_spam_address", "learn_ham_address"):
        value = getattr(relay, key)
        if value and not re.fullmatch(r"[a-z0-9][a-z0-9._+-]*", value):
            problems.append(f"[relay] {key}: nur der Teil vor dem @ (Buchstaben, Ziffern, . _ + -)")
    if relay.learn_spam_address and relay.learn_spam_address == relay.learn_ham_address:
        problems.append("[relay] learn_spam_address und learn_ham_address müssen sich unterscheiden")
    if relay.on_failure not in ("tempfail", "accept"):
        problems.append("[relay] on_failure: erlaubt sind tempfail, accept")
    if parse_schedule(relay.report_schedule) is None:
        problems.append("[relay] report_schedule: erwartet off, 'daily HH:MM' oder 'weekly mon HH:MM'")
    for addr in relay.report_to:
        if addr != "recipients" and not _ADDR_RE.match(addr):
            problems.append(f"[relay] report_to: '{addr}' ist keine E-Mail-Adresse (oder 'recipients')")
    if relay.report_from and not _ADDR_RE.match(relay.report_from):
        problems.append("[relay] report_from: keine gültige E-Mail-Adresse")
    if relay.web_url and not relay.web_url.startswith(("http://", "https://")):
        problems.append("[relay] web_url: muss mit http:// oder https:// beginnen")
    if bool(relay.tls_cert_file) != bool(relay.tls_key_file):
        problems.append("[relay] tls_cert_file und tls_key_file nur gemeinsam angeben")
    ports = [relay.milter_port, relay.lmtp_port, relay.reinject_port]
    if len(set(ports)) != 3 or relay.port in ports:
        problems.append("[relay] port, milter_port, lmtp_port und reinject_port müssen verschieden sein")
    if relay.enabled and not _HOST_RE.match(relay.hostname):
        problems.append("[relay] hostname: öffentlicher Name des Mailservers fehlt oder ist ungültig "
                        "(z. B. mx.meine-domain.de)")

    mailbox_names = {mb.name for mb in mailboxes}
    domains: list[DomainConfig] = []
    for section in cp.sections():
        if not section.startswith("domain:"):
            continue
        name = section.split(":", 1)[1].strip().lower().rstrip(".")
        if not _HOST_RE.match(name):
            problems.append(f"[{section}]: '{name}' ist kein gültiger Domainname")
            continue
        if any(d.name == name for d in domains):
            problems.append(f"[{section}]: Domain doppelt konfiguriert")
            continue
        d = _Reader(cp, section, problems, unresolved)
        mailbox_map: dict[str, str] = {}
        for entry in d.list("mailbox_map", []):
            addr, sep, mbname = entry.partition("->")
            addr, mbname = addr.strip().lower(), mbname.strip()
            if not sep or not _ADDR_RE.match(addr) or not mbname:
                problems.append(f"[{section}] mailbox_map: '{entry}' – erwartet 'adresse -> postfach'")
                continue
            mailbox_map[addr] = mbname
        dom = DomainConfig(
            name=name,
            enabled=d.bool("enabled", True),
            delivery=d.str("delivery", "smtp").lower(),
            deliver_to=d.str("deliver_to", ""),
            deliver_tls=d.str("deliver_tls", "may").lower(),
            deliver_username=d.str("deliver_username", ""),
            deliver_password=d.str("deliver_password", ""),
            recipients=d.str("recipients", "verify").lower(),
            recipient_list=[a.lower() for a in d.list("recipient_list", [])],
            mailbox_map=mailbox_map,
            catchall_mailbox=d.str("catchall_mailbox", ""),
            on_suspect=d.str("on_suspect", "tag").lower(),
            on_spam=d.str("on_spam", "quarantine").lower(),
            on_phishing=d.str("on_phishing", "quarantine").lower(),
            dry_run=d.bool("dry_run", general.dry_run),
        )
        if dom.delivery not in RELAY_DELIVERY:
            problems.append(f"[{section}] delivery: erlaubt sind {', '.join(RELAY_DELIVERY)}")
        for key, allowed in RELAY_ACTIONS.items():
            if getattr(dom, key) not in allowed:
                problems.append(f"[{section}] {key}: erlaubt sind {', '.join(allowed)}")
        if dom.delivery == "smtp":
            host, port = dom.deliver_host, dom.deliver_port
            if not host:
                problems.append(f"[{section}] deliver_to: Zielserver fehlt (z. B. mx00.ionos.de oder 192.168.1.20:25)")
            elif port < 1 or port > 65535:
                problems.append(f"[{section}] deliver_to: ungültiger Port")
            elif relay.hostname and host.lower() == relay.hostname:
                problems.append(f"[{section}] deliver_to: zeigt auf diesen Server selbst (Mailschleife)")
            if dom.deliver_tls not in RELAY_TLS:
                problems.append(f"[{section}] deliver_tls: erlaubt sind {', '.join(RELAY_TLS)}")
            if dom.recipients not in RELAY_RECIPIENTS:
                problems.append(f"[{section}] recipients: erlaubt sind {', '.join(RELAY_RECIPIENTS)}")
            if dom.recipients == "list" and not dom.recipient_list:
                problems.append(f"[{section}] recipient_list: bei recipients = list erforderlich")
            for a in dom.recipient_list:
                if not _ADDR_RE.match(a) or not a.endswith("@" + name):
                    problems.append(f"[{section}] recipient_list: '{a}' gehört nicht zu {name}")
            if dom.deliver_username and not dom.deliver_password and check_secrets:
                need(section, "deliver_password", "fehlt")
        else:
            if not dom.mailbox_map and not dom.catchall_mailbox:
                problems.append(f"[{section}]: bei delivery = imap mailbox_map oder catchall_mailbox angeben")
            for addr, mbname in dom.mailbox_map.items():
                if not addr.endswith("@" + name):
                    problems.append(f"[{section}] mailbox_map: '{addr}' gehört nicht zu {name}")
                if mbname not in mailbox_names:
                    problems.append(f"[{section}] mailbox_map: Postfach '{mbname}' gibt es nicht ([mailbox:{mbname}])")
            if dom.catchall_mailbox and dom.catchall_mailbox not in mailbox_names:
                problems.append(f"[{section}] catchall_mailbox: Postfach '{dom.catchall_mailbox}' gibt es nicht")
        domains.append(dom)
    if relay.enabled and not any(d.enabled for d in domains):
        problems.append("[relay] enabled = true, aber keine aktive [domain:...] konfiguriert")
    return relay, domains


def missing_example_keys(config_path: str, example_path: str) -> list[str]:
    """Return 'section.key' entries present in the example but absent from the config.

    Mailbox sections are compared against the first mailbox section of the example.
    """
    def read(p: str) -> configparser.ConfigParser:
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";", "#"))
        cp.read(p, encoding="utf-8")
        return cp

    try:
        cfg, ex = read(config_path), read(example_path)
    except configparser.Error:
        return []
    missing = []
    for section in ex.sections():
        if section.startswith(("mailbox:", "domain:")):
            continue
        if not cfg.has_section(section):
            missing.append(f"[{section}]")
            continue
        for key in ex.options(section):
            if not cfg.has_option(section, key):
                missing.append(f"[{section}] {key}")
    return missing
