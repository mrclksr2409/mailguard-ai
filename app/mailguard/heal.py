"""Self-healing (root: ``mailguard heal``, every few minutes and after every configuration change).

Compares what *should* run according to config.ini with what really runs and repairs the
difference: installs the relay when it was switched on, applies the Postfix configuration,
starts dead services, notices a Postfix that only listens on 127.0.0.1, and keeps DNS working.

Two halves with different rights:

* ``Healer`` runs as root and only touches services and system files. It never opens the
  database, sends nothing and hands no secrets on.
* ``record`` runs as the service user (``mailguard health-record``): it takes the result,
  adds the slow checks (DNS records, blocklists, delivery, AI), stores everything for the
  dashboard and sends a notification when something breaks or works again.

All outside effects go through ``System`` so tests can replace them.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import logging
import os
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

STATE_DIR = "/run/mailguard-heal"
LOCK_FILE = "/run/lock/mailguard-root.lock"
REQUEST_FILE = "/var/lib/mailguard/heal.request"   # touched by the dashboard ("Jetzt prüfen")

HEAL_UNITS = ["mailguard-heal.service", "mailguard-heal.timer", "mailguard-heal.path"]
RELAY_UNITS = ["mailguard-relay.service"]
GUARD_UNITS = ["mailguard-resolv-guard.service", "mailguard-resolv-guard.path"]

# A service that does not come up is not restarted for ever at full speed
MAX_TRIES = 3                 # attempts …
TRY_WINDOW = 1800             # … within this many seconds
INSTALL_RETRY = 1800          # apt/unbound installation at most every 30 minutes


@dataclass
class Item:
    key: str
    ok: bool
    text: str


@dataclass
class Report:
    items: list[Item] = field(default_factory=list)
    repairs: list[str] = field(default_factory=list)

    def good(self, key: str, text: str) -> None:
        self.items.append(Item(key, True, text))

    def bad(self, key: str, text: str) -> None:
        self.items.append(Item(key, False, text))

    @property
    def problems(self) -> list[Item]:
        return [i for i in self.items if not i.ok]

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


@contextlib.contextmanager
def root_lock(path: str = LOCK_FILE, timeout: float = 900.0):
    """Only one root command changes the system at a time (heal, relay setup, apply, setup-dns)."""
    fd = None
    try:
        with contextlib.suppress(OSError):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        deadline = time.monotonic() + timeout
        while fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    log.warning("Ein anderer mailguard-Befehl läuft ungewöhnlich lange – mache trotzdem weiter")
                    break
                time.sleep(0.5)
        yield
    finally:
        if fd is not None:
            os.close(fd)


def request_time(path: str = REQUEST_FILE) -> float:
    """When the dashboard last asked for a check (only the time counts, the file is never read)."""
    try:
        return os.lstat(path).st_mtime
    except OSError:
        return 0.0


def _hex_ip(value: str) -> str:
    """Address from /proc/net/tcp{,6} (32-bit words in host byte order)."""
    import ipaddress
    raw = b"".join(bytes.fromhex(value[i:i + 8])[::-1] for i in range(0, len(value), 8))
    ip = ipaddress.ip_address(raw)
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def listening(port: int, proc: str = "/proc/net") -> set[str]:
    """Local addresses with a listening TCP socket on this port. Reading the kernel table instead of
    connecting keeps the Postfix log clean and does not trip postscreen."""
    found = set()
    for name in ("tcp", "tcp6"):
        try:
            with open(f"{proc}/{name}", encoding="ascii") as fh:
                lines = fh.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if len(cols) > 3 and cols[3] == "0A":
                addr, _, hexport = cols[1].partition(":")
                if int(hexport, 16) == port:
                    found.add(_hex_ip(addr))
    return found


class System:
    """Everything that touches the machine."""

    def __init__(self, home: str = "/opt/mailguard", unit_dir: str = "/etc/systemd/system",
                 state_dir: str = STATE_DIR):
        self.home, self.unit_dir, self.state_dir = home, unit_dir, state_dir

    now = staticmethod(time.time)
    sleep = staticmethod(time.sleep)

    def run(self, args: list[str], timeout: float = 120.0) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args, 1, "", str(exc))

    def which(self, name: str) -> bool:
        return shutil.which(name) is not None

    def state(self, unit: str) -> str:
        return self.run(["systemctl", "is-active", unit], timeout=20).stdout.strip() or "unknown"

    def enabled(self, unit: str) -> bool:
        return self.run(["systemctl", "is-enabled", unit], timeout=20).stdout.strip() in ("enabled", "static")

    def masked_or_missing(self, unit: str) -> bool:
        out = self.run(["systemctl", "is-enabled", unit], timeout=20)
        return out.stdout.strip() in ("", "masked", "not-found", "masked-runtime")

    def listening(self, port: int) -> set[str]:
        return listening(port)

    def lan_ip(self) -> str | None:
        from mailguard.relay.diagnose import _lan_ip
        return _lan_ip()

    def ollama_models(self, base_url: str) -> list[str] | None:
        """Installed models, None = no answer."""
        import httpx
        try:
            r = httpx.get(base_url.rstrip("/") + "/api/tags", timeout=10.0, trust_env=False)
            r.raise_for_status()
            return [str(m.get("name", "")) for m in r.json().get("models", [])]
        except (httpx.HTTPError, ValueError, AttributeError):
            return None

    def install_units(self, names: list[str]) -> list[str]:
        """Copy units that are missing or outdated; returns the changed ones."""
        changed = []
        for name in names:
            src, dst = Path(self.home, "systemd", name), Path(self.unit_dir, name)
            try:
                wanted = src.read_bytes()
            except OSError:
                continue
            if dst.is_symlink():             # masked or linked on purpose – never write through it
                continue
            if not dst.exists() or dst.read_bytes() != wanted:
                dst.write_bytes(wanted)
                dst.chmod(0o644)
                changed.append(name)
        if changed:
            self.run(["systemctl", "daemon-reload"])
        return changed

    # DNS, Postfix and package installation
    def apply_postfix(self, cfg) -> list[str]:
        from mailguard.relay import postfix
        return postfix.apply(cfg)

    def restart_postfix(self) -> None:
        from mailguard.relay import postfix
        postfix.restart_postfix(full=True)

    def flush_queue(self) -> None:
        self.run(["postqueue", "-f"], timeout=30)

    def install_postfix(self) -> bool:
        return install_postfix()

    def setup_resolver(self, install: bool):
        from mailguard.relay.resolver import setup_local_resolver
        return setup_local_resolver(install=install)

    def heal_resolver(self):
        from mailguard.relay.resolver import heal_resolver
        return heal_resolver()

    # small memory for back-off, lost on reboot on purpose
    def load_state(self) -> dict:
        try:
            data = json.loads(Path(self.state_dir, "state.json").read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_state(self, data: dict) -> None:
        try:
            Path(self.state_dir).mkdir(mode=0o755, parents=True, exist_ok=True)
            tmp = Path(self.state_dir, "state.json.tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, Path(self.state_dir, "state.json"))
        except OSError as exc:
            log.debug("Zustand nicht gespeichert: %s", exc)


def install_postfix() -> bool:
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    subprocess.run(["debconf-set-selections"], check=False, env=env, text=True,
                   input="postfix postfix/main_mailer_type select No configuration\n",
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cmd = ["apt-get", "install", "-y", "-q", "--no-install-recommends", "postfix", "libsasl2-modules", "ssl-cert",
           "ca-certificates"]
    if subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL).returncode == 0:
        return True
    # stale package lists (404) or an interrupted dpkg run are the usual reasons
    subprocess.run(["dpkg", "--configure", "-a"], env=env, check=False, stdin=subprocess.DEVNULL)
    subprocess.run(["apt-get", "update", "-q"], env=env, check=False, stdin=subprocess.DEVNULL)
    return subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL).returncode == 0


class Healer:
    def __init__(self, cfg, system: System | None = None):
        self.cfg = cfg                       # None = config.ini is broken
        self.sys = system or System()
        self.report = Report()
        self.memory = self.sys.load_state()

    # -- back-off ---------------------------------------------------------------------

    def _may_try(self, key: str, limit: int = MAX_TRIES, window: float = TRY_WINDOW) -> bool:
        now = self.sys.now()
        tries = [t for t in self.memory.get(key, []) if 0 <= now - t < window]
        self.memory[key] = tries
        if len(tries) >= limit:
            return False
        tries.append(now)
        # survives a crash in the middle of the repair
        self.sys.save_state(self.memory)
        return True

    def _worked(self, key: str) -> None:
        self.memory.pop(key, None)

    def _repaired(self, text: str) -> None:
        log.info("Repariert: %s", text)
        self.report.repairs.append(text)

    def _wait(self, check, seconds: float) -> bool:
        deadline = self.sys.now() + seconds
        while not check():
            if self.sys.now() >= deadline:
                return False
            self.sys.sleep(1)
        return True

    # -- building blocks --------------------------------------------------------------

    def ensure_service(self, unit: str, label: str, alive=None, wait: float = 20.0) -> bool:
        """Unit active (and ``alive()``, if given)? Otherwise restart it. A disabled unit stays off."""
        alive = alive or (lambda: True)

        def fine() -> bool:
            return self.sys.state(unit) == "active" and alive()

        if fine() or (self.sys.state(unit) in ("activating", "reloading") and self._wait(fine, wait)):
            self._worked(unit)
            self.report.good(unit, f"{label} läuft")
            return True
        before = self.sys.state(unit)
        if not self._may_try(unit):
            self.report.bad(unit, f"{label} lässt sich nicht starten ({before}) – Details: journalctl -u {unit} -n 50")
            return False
        self.sys.run(["systemctl", "reset-failed", unit])
        self.sys.run(["systemctl", "restart", unit])
        if self._wait(fine, wait):
            self._worked(unit)
            what = {"active": "reagierte nicht und wurde neu gestartet", "inactive": "lief nicht und wurde gestartet"}
            self._repaired(f"{label} {what.get(before, 'war abgestürzt und wurde neu gestartet')}")
            self.report.good(unit, f"{label} läuft")
            return True
        self.report.bad(unit, f"{label} lässt sich nicht starten – Details: journalctl -u {unit} -n 50")
        return False

    def ensure_units(self, names: list[str], enable: list[str]) -> None:
        self.sys.install_units(names)
        for unit in enable:
            if Path(self.sys.home, "systemd", unit).exists() and (
                    not self.sys.enabled(unit) or (unit.endswith((".path", ".timer"))
                                                   and self.sys.state(unit) != "active")):
                # a path unit that hit its start limit stays "failed" until it is reset
                self.sys.run(["systemctl", "reset-failed", unit])
                self.sys.run(["systemctl", "enable", *(["--now"] if not unit.endswith(".service") else []), unit])

    # -- steps ------------------------------------------------------------------------

    def step_units(self) -> None:
        self.ensure_units(HEAL_UNITS, ["mailguard-heal.timer", "mailguard-heal.path"])
        # replaced by mailguard-heal.path: both would react to every change
        if self.sys.enabled("mailguard-relay-apply.path"):
            self.sys.run(["systemctl", "disable", "--now", "mailguard-relay-apply.path"])

    def step_web(self) -> None:
        if (self.cfg is None or self.cfg.web.enabled) and self.sys.enabled("mailguard-web"):
            port = self.cfg.web.port if self.cfg else None
            self.ensure_service("mailguard-web", "Web-Dashboard",
                                (lambda: bool(self.sys.listening(port))) if port else None)

    def step_filter(self) -> None:
        # before the first mailbox is configured the service is stopped on purpose
        if any(mb.enabled for mb in self.cfg.mailboxes) and self.sys.enabled("mailguard"):
            self.ensure_service("mailguard", "Postfach-Filter", wait=10.0)

    def step_ollama(self) -> None:
        llm = self.cfg.llm
        if llm.provider != "ollama":
            return
        host = urlsplit(llm.base_url).hostname or ""
        local = host in ("127.0.0.1", "localhost", "::1") and not self.sys.masked_or_missing("ollama")
        models = self.sys.ollama_models(llm.base_url)
        if models is None and local and self._may_try("ollama"):
            self.sys.run(["systemctl", "reset-failed", "ollama"])
            self.sys.run(["systemctl", "restart", "ollama"])
            if self._wait(lambda: self.sys.ollama_models(llm.base_url) is not None, 30.0):
                models = self.sys.ollama_models(llm.base_url)
                self._repaired("Lokale KI (Ollama) antwortete nicht und wurde neu gestartet")
        if models is None:
            self.report.bad("ollama", f"KI-Server Ollama antwortet nicht ({llm.base_url})"
                            + ("" if local else " – läuft er, und stimmt die Adresse?"))
            return
        self._worked("ollama")
        wanted = llm.model if ":" in llm.model else f"{llm.model}:latest"
        if wanted not in models:
            self.report.bad("ollama", f"KI-Modell {llm.model} ist nicht installiert – ollama pull {llm.model}")
        else:
            self.report.good("ollama", f"Lokale KI läuft ({llm.model})")

    def step_dns(self) -> bool:
        """Working DNS via our own resolver. True if resolv.conf changed."""
        res = self.sys.heal_resolver()
        findings, changed = res.findings, res.changed
        for text in res.repairs:
            self._repaired(text)
        if res.missing:                      # not set up yet (or removed)
            if not self._may_try("setup-dns", 1, INSTALL_RETRY):
                self.report.bad("dns", "Eigener DNS-Resolver (unbound) konnte nicht eingerichtet werden – Details: "
                                       "mailguard relay setup-dns")
                return False
            findings = self.sys.setup_resolver(install=True)
            if not any(f.ok is False for f in findings):
                changed = True
                self._worked("setup-dns")
                self._repaired("Eigener DNS-Resolver (unbound) eingerichtet")
        bad = [f.text for f in findings if f.ok is False]
        if bad:
            self.report.bad("dns", "; ".join(bad))
        else:
            self.report.good("dns", "DNS funktioniert")
        if not self.sys.masked_or_missing("unbound"):
            self.ensure_units(GUARD_UNITS, ["mailguard-resolv-guard.path"])
        return changed

    def _postfix_reachable(self) -> bool:
        relay = self.cfg.relay
        open_on = self.sys.listening(relay.port)
        if relay.listen.strip().lower() == "all":
            lan = self.sys.lan_ip()
            return bool(open_on & {"0.0.0.0", "::"}) or bool(lan and lan in open_on)
        # explicit addresses: any listener is what was asked for
        return bool(open_on)

    def step_postfix(self, dns_changed: bool) -> None:
        """Postfix has the current configuration and really listens where mails arrive."""
        relay = self.cfg.relay
        try:
            changes = self.sys.apply_postfix(self.cfg)
        except Exception as exc:  # noqa: BLE001 - reported, the other services still need care
            self.report.bad("postfix", f"Postfix-Konfiguration fehlgeschlagen: {exc}")
            return
        if changes:
            self._repaired("Postfix-Konfiguration aktualisiert")
        if not relay.enabled:
            return
        # systemd calls postfix.service "active" even when the master process is dead, so only the
        # listening socket counts
        if dns_changed or not self._wait(self._postfix_reachable, 5.0 if changes else 0.0):
            was_down = not self._postfix_reachable()
            if was_down and not self._may_try("postfix"):
                self.report.bad("postfix", f"Postfix nimmt auf Port {relay.port} keine Mails aus dem Netz an – "
                                           "Details: journalctl -t postfix/master -n 50")
                return
            try:
                self.sys.restart_postfix()
            except RuntimeError as exc:
                self.report.bad("postfix", str(exc))
                return
            if not self._wait(self._postfix_reachable, 15.0):
                self.report.bad("postfix", f"Postfix nimmt auch nach einem Neustart auf Port {relay.port} keine Mails "
                                           "aus dem Netz an – Details: journalctl -t postfix/master -n 50")
                return
            if was_down:
                self._repaired(f"Postfix nahm auf Port {relay.port} keine Mails aus dem Netz an und wurde "
                               "neu gestartet")
        self._worked("postfix")
        self.report.good("postfix", f"Postfix nimmt auf Port {relay.port} Mails an")

    def step_relay(self) -> None:
        relay = self.cfg.relay
        if not relay.enabled:
            if self.sys.which("postconf"):
                self.step_postfix(False)     # no longer reachable from outside
            return
        if not self.sys.which("postconf"):
            if not self._may_try("install-postfix", 1, INSTALL_RETRY) or not self.sys.install_postfix():
                self.report.bad("postfix", "Postfix konnte nicht installiert werden (Internetverbindung?) – neuer "
                                           "Versuch in spätestens 30 Minuten, sofort mit: mailguard relay setup")
                return
            self._worked("install-postfix")
            self._repaired("Postfix installiert")
            # postqueue (queue display in the dashboard) needs the postdrop group
            self.sys.run(["usermod", "-a", "-G", "postdrop", "mailguard"])
            self.sys.run(["systemctl", "try-restart", "mailguard-web"])
        self.ensure_units(RELAY_UNITS, RELAY_UNITS)
        dns_changed = self.step_dns()
        if dns_changed:
            # both read resolv.conf only once, at start
            for unit in ("mailguard-relay", "mailguard"):
                self.sys.run(["systemctl", "try-restart", unit])
        # the filter first: without it Postfix answers every mail with 451
        self.ensure_service("mailguard-relay", "Relay-Filter", lambda: bool(self.sys.listening(relay.milter_port)))
        self.step_postfix(dns_changed)

    def run(self) -> Report:
        steps = [("units", self.step_units), ("web", self.step_web)]
        if self.cfg is not None:
            steps += [("ollama", self.step_ollama), ("mailguard", self.step_filter), ("relay", self.step_relay)]
        for key, step in steps:
            try:
                step()
            except Exception as exc:  # noqa: BLE001 - one broken step must not stop the others
                log.exception("Selbstheilung: Schritt %s fehlgeschlagen", key)
                self.report.bad(key, f"Selbstheilung ({key}) fehlgeschlagen: {exc}")
        if self.report.repairs and self.cfg is not None and self.cfg.relay.enabled and self.sys.which("postqueue"):
            self.sys.flush_queue()           # do not wait for the next retry of delayed mails
        self.sys.save_state(self.memory)
        return self.report


# --- second half: service user ------------------------------------------------------------

STATUS_KEY = "health"
DEEP_INTERVAL = 1800            # DNS records, blocklists, delivery target: every 30 minutes …
DEEP_INTERVAL_BROKEN = 600      # … or every 10 minutes while something is wrong
CONFIRM_RUNS = 2                # a problem must be seen this often before a notification goes out
LLM_ERROR_TTL = 6 * 3600
MAX_EVENTS = 20


def load_status(db) -> dict:
    try:
        data = json.loads(db.kv_get(STATUS_KEY, "{}"))
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def _config_mark(cfg) -> str:
    parts = [repr(cfg.relay), *(repr(d) for d in cfg.domains)]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def llm_problem(db, cfg, now: float) -> str | None:
    """The AI did not answer the last time it was asked (limit reached, wrong key, too slow …)."""
    if cfg.llm.provider == "none":
        return None
    try:
        last = json.loads(db.kv_get("llm_last", "{}"))
    except ValueError:
        return None
    if not last.get("error") or now - float(last.get("ts", 0)) > LLM_ERROR_TTL:
        return None
    limit = cfg.llm.daily_request_limit
    if "Tageslimit" in last["error"] and "Anfragen" in last["error"] and (
            not limit or db.llm_usage_today()[0] < limit):
        return None                      # raised, or a new day has begun
    text = f"Die KI konnte zuletzt nicht bewerten: {last['error']}"
    if "Tageslimit" in last["error"]:
        text += " (Einstellungen → KI, 0 = unbegrenzt)"
    if cfg.scoring.llm_required:
        text += ". Mails werden solange nicht zugestellt, sondern vom Absender später erneut versucht"
    return text


def deep_checks(cfg) -> dict[str, str]:
    """The setup check of the dashboard, reduced to what must be fixed."""
    from mailguard.relay import setupcheck
    out: dict[str, str] = {}
    for step in setupcheck.run(cfg):
        bad = [f.text for f in step.findings if f.ok is False]
        # services and the AI are covered by the healer itself
        if bad and step.key not in ("base", "network", "llm"):
            out[f"check:{step.key}"] = f"{step.title}: " + "; ".join(bad)
    return out


def record(db, cfg, report: dict, notifier=None, now: float | None = None, deep=deep_checks) -> dict:
    """Merge a healer report into the stored status, notify about changes; returns the new status."""
    now = time.time() if now is None else now
    old = load_status(db)
    problems = {i["key"]: i["text"] for i in report.get("items", []) if not i.get("ok")}
    status: dict = {"ts": now, "deep_ts": 0, "deep": {}, "mark": "", "ok": [
        i["text"] for i in report.get("items", []) if i.get("ok")]}

    if cfg is not None:
        text = llm_problem(db, cfg, now)
        if text:
            problems.setdefault("llm", text)
        if cfg.relay.enabled:
            status.update(deep=old.get("deep", {}), deep_ts=old.get("deep_ts", 0), mark=_config_mark(cfg))
            interval = DEEP_INTERVAL_BROKEN if status["deep"] else DEEP_INTERVAL
            if (status["mark"] != old.get("mark") or now - status["deep_ts"] >= interval or report.get("requested")
                    or report.get("repairs")):
                try:
                    status.update(deep=deep(cfg), deep_ts=now)
                except Exception:  # noqa: BLE001
                    log.exception("Einrichtungsprüfung fehlgeschlagen")
            problems.update(status["deep"])

    # known problems keep their counter; "told" = a notification went out
    before = old.get("problems", {})
    current = {}
    for key, text in problems.items():
        prev = before.get(key, {})
        # a remembered result of the slow checks is no second observation
        fresh = key not in status["deep"] or status["deep_ts"] == now
        current[key] = {"text": text, "since": prev.get("since", now), "seen": prev.get("seen", 0) + int(fresh),
                        "told": prev.get("told", False)}
    new = [p for p in current.values() if not p["told"] and p["seen"] >= CONFIRM_RUNS]
    fixed = [p for key, p in before.items() if key not in current and p.get("told")]
    events = [{"ts": now, "text": t} for t in report.get("repairs", [])]
    events += [{"ts": now, "text": f"Wieder in Ordnung: {p['text']}"} for p in fixed]
    status["events"] = (events + old.get("events", []))[:MAX_EVENTS]

    if notifier is not None:
        sent = True
        if new:
            sent = notifier.alert("mailguard: Problem erkannt", "\n".join(f"- {p['text']}" for p in new),
                                  {"event": "mailguard_health", "state": "problem", "problems": [p["text"] for p in new]})
        if fixed:
            notifier.alert("mailguard: Problem behoben", "\n".join(f"- {p['text']}" for p in fixed),
                           {"event": "mailguard_health", "state": "ok", "problems": [p["text"] for p in fixed]})
        if sent:
            for p in new:
                p["told"] = True
    else:
        for p in new:
            p["told"] = True             # still listed under "Wieder in Ordnung" later
    status["problems"] = current
    db.kv_set(STATUS_KEY, json.dumps(status, ensure_ascii=False))
    return status
