"""Self-healing: services, Postfix, DNS (root half) and status/notifications (service user half)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from mailguard import heal
from mailguard.config import load_config
from mailguard.relay import postfix, resolver
from mailguard.relay.diagnose import Finding
from test_relay import relay_config, rcfg  # noqa: F401 - fixture
from test_webui import app, login  # noqa: F401 - fixture

ROOT = Path(__file__).parent.parent


class World(heal.System):
    """A pretend container. ``broken`` units do not come up on restart."""

    def __init__(self, tmp_path, **kw):
        super().__init__(home=str(ROOT), unit_dir=str(tmp_path / "units"), state_dir=str(tmp_path / "state"))
        Path(self.unit_dir).mkdir()
        self.units = {"mailguard-web": "active", "mailguard": "active", "mailguard-relay": "active",
                      "mailguard-resolv-guard.path": "active", "mailguard-heal.timer": "active",
                      "mailguard-heal.path": "active", "ollama": "active", "unbound": "active"}
        self.on = set(self.units)
        self.ports = {8080: {"0.0.0.0"}, 10030: {"127.0.0.1"}, 25: {"0.0.0.0"}}
        self.binaries = {"postconf", "postqueue"}
        self.broken: set[str] = set()
        self.calls: list[list[str]] = []
        self.clock = 1_000_000.0
        self.changes: list[str] = []
        self.models = ["qwen3.5:4b"]
        self.resolver = resolver.Healed([Finding(True, "ok")])
        self.postfix_restarts = self.flushed = 0
        self.lan = "192.168.1.50"
        self.__dict__.update(kw)

    def now(self): return self.clock
    def sleep(self, s): self.clock += s
    def which(self, name): return name in self.binaries
    def state(self, unit): return self.units.get(unit, "inactive")
    def enabled(self, unit): return unit in self.on
    def masked_or_missing(self, unit): return unit not in self.on
    def listening(self, port): return self.ports.get(port, set())
    def lan_ip(self): return self.lan
    def ollama_models(self, base_url): return self.models if self.units["ollama"] == "active" else None
    def heal_resolver(self): return self.resolver
    def flush_queue(self): self.flushed += 1
    def apply_postfix(self, cfg): return self.changes

    def setup_resolver(self, install):
        self.on.add("unbound")
        return [Finding(True, "unbound läuft")]

    def install_postfix(self):
        self.binaries |= {"postconf", "postqueue"}
        return True

    def restart_postfix(self):
        self.postfix_restarts += 1
        if "postfix" not in self.broken:
            self.ports[25] = {"0.0.0.0"}

    def run(self, args, timeout=0):
        self.calls.append(args)
        if args[0] == "systemctl":
            verb, unit = args[1], args[-1]
            if verb == "enable":
                self.on.add(unit)
                if "--now" in args:
                    self.units[unit] = "active"
            if verb == "disable":
                self.on.discard(unit)
            if verb == "restart":
                self.units[unit] = "failed" if unit in self.broken else "active"
                if unit == "mailguard-relay" and unit not in self.broken:
                    self.ports[10030] = {"127.0.0.1"}
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def restarted(self, unit):
        return self.calls.count(["systemctl", "restart", unit])


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def texts(report):
    return {i.key: i.text for i in report.problems}


def test_healthy_system_is_left_alone(world, rcfg):  # noqa: F811
    report = heal.Healer(rcfg, world).run()
    assert not report.problems and not report.repairs
    assert not [c for c in world.calls if c[1] in ("restart", "stop", "try-restart")]
    assert world.postfix_restarts == 0


def test_switching_the_relay_on_sets_everything_up(world, rcfg):  # noqa: F811
    """No `mailguard relay setup` before: saving in the dashboard is enough."""
    world.binaries.clear()
    world.on -= {"mailguard-relay", "mailguard-resolv-guard.path", "unbound"}
    world.units.update({"mailguard-relay": "inactive", "mailguard-resolv-guard.path": "inactive"})
    world.ports = {8080: {"0.0.0.0"}}
    world.resolver = resolver.Healed(missing=True)
    world.changes = ["main.cf"]
    report = heal.Healer(rcfg, world).run()
    assert not report.problems, report.problems
    assert "Postfix installiert" in report.repairs
    assert {"mailguard-relay.service", "mailguard-resolv-guard.path"} <= world.on
    assert (Path(world.unit_dir) / "mailguard-relay.service").exists()
    assert (Path(world.unit_dir) / "mailguard-resolv-guard.path").exists()
    assert world.ports[25] == {"0.0.0.0"} and world.flushed == 1


def test_postfix_listening_only_on_loopback_is_restarted(world, rcfg):  # noqa: F811
    world.ports[25] = {"127.0.0.1"}
    report = heal.Healer(rcfg, world).run()
    assert world.postfix_restarts == 1 and not report.problems
    assert any("Postfix nahm auf Port 25" in r for r in report.repairs)


def test_dead_services_are_restarted(world, rcfg):  # noqa: F811
    world.units.update({"mailguard-relay": "failed", "mailguard": "inactive"})
    world.ports.pop(8080)                     # active, but the port is gone
    report = heal.Healer(rcfg, world).run()
    assert world.restarted("mailguard-relay") == world.restarted("mailguard") == world.restarted("mailguard-web") == 1
    assert "mailguard-web" in texts(report)   # still no port after the restart -> reported


def test_backoff_and_recovery(world, rcfg):  # noqa: F811
    world.broken = {"mailguard-relay", "postfix"}
    world.units["mailguard-relay"] = "failed"
    world.ports[25] = set()
    for _ in range(8):
        report = heal.Healer(rcfg, world).run()
        world.clock += 60
    assert world.restarted("mailguard-relay") == heal.MAX_TRIES and world.postfix_restarts == heal.MAX_TRIES
    assert {"mailguard-relay", "postfix"} <= set(texts(report))
    world.broken.clear()
    world.clock += heal.TRY_WINDOW
    assert not heal.Healer(rcfg, world).run().problems


def test_disabled_services_and_unconfigured_filter_stay_off(world, config_file):
    cfg = load_config(config_file())
    world.units.update({"mailguard": "inactive", "mailguard-web": "inactive"})
    world.on -= {"mailguard-web"}             # systemctl disable = the admin does not want it
    cfg.mailboxes[0].enabled = False
    report = heal.Healer(cfg, world).run()
    assert not report.problems and not world.restarted("mailguard") and not world.restarted("mailguard-web")


def test_broken_config_keeps_the_dashboard_alive(world):
    world.units["mailguard-web"] = "failed"
    assert not heal.Healer(None, world).run().problems
    assert world.restarted("mailguard-web") == 1


def test_ollama(world, rcfg):  # noqa: F811
    rcfg.llm.provider, rcfg.llm.base_url, rcfg.llm.model = "ollama", "http://127.0.0.1:11434", "qwen3.5:4b"
    world.units["ollama"] = "failed"
    report = heal.Healer(rcfg, world).run()
    assert world.restarted("ollama") == 1 and not report.problems
    rcfg.llm.model = "anderes:7b"
    assert "ollama pull anderes:7b" in texts(heal.Healer(rcfg, world).run())["ollama"]
    rcfg.llm.base_url = "http://192.168.1.9:11434"     # on another machine: report, never restart
    world.units["ollama"] = "failed"
    assert "ollama" in texts(heal.Healer(rcfg, world).run()) and world.restarted("ollama") == 1


def test_dns_change_restarts_the_users_of_resolv_conf(world, rcfg):  # noqa: F811
    world.resolver = resolver.Healed([Finding(True, "ok")], changed=True, repairs=["resolv.conf repariert"])
    report = heal.Healer(rcfg, world).run()
    assert ["systemctl", "try-restart", "mailguard-relay"] in world.calls
    assert world.postfix_restarts == 1 and report.repairs == ["resolv.conf repariert"]


def test_one_failing_step_does_not_stop_the_rest(world, rcfg):  # noqa: F811
    world.install_units = lambda names: 1 / 0 if names == heal.HEAL_UNITS else []
    world.units["mailguard-relay"] = "failed"
    report = heal.Healer(rcfg, world).run()
    assert "units" in texts(report) and world.restarted("mailguard-relay") == 1


def test_replaced_path_unit_is_switched_off(world, rcfg):  # noqa: F811
    world.on.add("mailguard-relay-apply.path")
    heal.Healer(rcfg, world).run()
    assert "mailguard-relay-apply.path" not in world.on


def test_listening_reads_the_kernel_table(tmp_path):
    head = "  sl  local_address rem_address   st\n"
    (tmp_path / "tcp").write_text(head + "   0: 0100007F:0019 00000000:0000 0A 0\n   1: 3201A8C0:0019 0A01A8C0:D431 01 0\n")
    (tmp_path / "tcp6").write_text(head + "   0: 00000000000000000000000000000000:0050 0:0000 0A 0\n")
    assert heal.listening(25, str(tmp_path)) == {"127.0.0.1"}
    assert heal.listening(80, str(tmp_path)) == {"::"}


# --- resolver ----------------------------------------------------------------------------

@pytest.fixture
def dnsbox(tmp_path, monkeypatch):
    monkeypatch.setattr(resolver.shutil, "which", lambda name: "/usr/sbin/unbound")
    conf = tmp_path / "resolv.conf"
    conf.write_text(f"{resolver.MARKER}\nnameserver 127.0.0.1\n")
    (tmp_path / "resolv.conf.mailguard-bak").write_text("nameserver 192.168.1.1\n")
    box = SimpleNamespace(conf=conf, unbound=True, startable=True, router=True, restarts=0)

    def run(args, **kw):
        if args[:2] == ["systemctl", "restart"]:
            box.restarts += 1
            box.unbound = box.startable
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    box.heal = lambda: resolver.heal_resolver(
        run, str(conf), str(tmp_path / "pve"), wait=0,
        status=lambda ns: (True, "ok") if box.unbound else (None, "timeout"),
        answers=lambda ns: box.unbound if ns == ["127.0.0.1"] else bool(ns) and box.router)
    return box


def test_dead_unbound_is_restarted(dnsbox):
    dnsbox.unbound = False
    res = dnsbox.heal()
    assert dnsbox.restarts == 1 and res.repairs and not res.changed
    assert all(f.ok for f in res.findings)


def test_unbound_that_stays_dead_falls_back_and_returns(dnsbox):
    dnsbox.unbound = dnsbox.startable = False
    res = dnsbox.heal()
    assert res.changed and resolver.system_nameservers(str(dnsbox.conf)) == ["192.168.1.1"]
    assert any(f.ok is False for f in res.findings)
    assert not dnsbox.heal().changed                       # stays there, still reported
    dnsbox.unbound = True
    res = dnsbox.heal()
    assert res.changed and resolver.system_nameservers(str(dnsbox.conf)) == ["127.0.0.1"]


def test_internet_outage_changes_nothing(dnsbox):
    dnsbox.unbound = dnsbox.startable = dnsbox.router = False
    res = dnsbox.heal()
    assert not res.changed and "Keine Namensauflösung" in res.findings[0].text
    assert resolver.system_nameservers(str(dnsbox.conf)) == ["127.0.0.1"]


# --- Postfix -------------------------------------------------------------------------------

def test_interrupted_apply_restarts_postfix_next_time(rcfg, tmp_path, monkeypatch):  # noqa: F811
    calls = []

    def run(args, **kw):
        calls.append(args)
        if args[0] == "postmap":
            Path(args[1].split(":", 1)[1] + ".db").write_text("db")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    restarts = []

    def restart(run, full=False):
        restarts.append(full)
        if len(restarts) == 1:
            raise RuntimeError("startet nicht")

    monkeypatch.setattr(postfix, "restart_postfix", restart)
    with pytest.raises(RuntimeError):
        postfix.apply(rcfg, str(tmp_path), run=run)
    assert (tmp_path / "mailguard" / ".pending").exists()
    postfix.apply(rcfg, str(tmp_path), run=run)
    assert restarts[1] is True and not (tmp_path / "mailguard" / ".pending").exists()


def test_line_breaks_cannot_inject_postfix_settings(rcfg):  # noqa: F811
    rcfg.domains[0].deliver_to = "mail.intern.lan\nevil.example\tpipe:sh"
    with pytest.raises(ValueError):
        postfix.render(rcfg, tls=("", ""))


@pytest.mark.parametrize("text,temporary", [
    ("554 5.7.1 Service unavailable; Client host [24.1.2.3] blocked using zen.spamhaus.org", True),
    ("550 5.7.1 Your IP is listed on our blacklist", True),
    ("504 5.5.2 <mx>: Helo command rejected: need fully-qualified hostname", True),
    ("550 5.1.1 User unknown", False),
    ("550 5.7.1 Message rejected as spam", False),
])
def test_refused_server_is_a_temporary_error(text, temporary):
    import re
    pattern = postfix.DELIVERY_STATUS_FILTER[1:].rsplit("/ 4$1", 1)[0]
    line = f"5.7.1 host mail.ziel.example[192.0.2.1] said: {text} (in reply to RCPT TO command)"
    assert bool(re.search(pattern, line, re.IGNORECASE)) is temporary


# --- status and notifications ------------------------------------------------------------------

class Box:
    def __init__(self):
        self.sent = []

    def alert(self, title, text, payload):
        self.sent.append((title, text))
        return True


def _report(*problems, **kw):
    return {"items": [{"key": k, "ok": False, "text": t} for k, t in problems], "repairs": [], **kw}


def test_record_notifies_once_and_when_solved(db, rcfg):  # noqa: F811
    box, deep = Box(), lambda cfg: {}
    bad = _report(("postfix", "Postfix tot"))
    heal.record(db, rcfg, bad, box, now=1000, deep=deep)
    assert not box.sent                                    # may be gone in three minutes
    for t in (1180, 1360, 1540):
        heal.record(db, rcfg, bad, box, now=t, deep=deep)
    assert [s[0] for s in box.sent] == ["mailguard: Problem erkannt"]
    status = heal.record(db, rcfg, _report(), box, now=1720, deep=deep)
    assert box.sent[-1][0] == "mailguard: Problem behoben" and not status["problems"]
    assert "Wieder in Ordnung" in status["events"][0]["text"]


def test_deep_checks_run_after_config_changes_and_on_schedule(db, rcfg):  # noqa: F811
    runs = []

    def deep(cfg):
        runs.append(1)
        return {}

    def rec(t, **kw):
        heal.record(db, rcfg, _report(**kw), None, now=t, deep=deep)

    rec(10_000), rec(10_180)
    assert len(runs) == 1
    rcfg.domains[0].deliver_to = "anderer.example:25"
    rec(10_360)
    assert len(runs) == 2                                  # new domain/MX settings: right away
    rec(10_540, requested=True)
    assert len(runs) == 3
    rec(10_540 + heal.DEEP_INTERVAL)
    assert len(runs) == 4


def test_llm_outage_is_reported(db, rcfg):  # noqa: F811
    rcfg.llm.provider, rcfg.scoring.llm_required = "openai", True
    db.kv_set("llm_last", json.dumps({"ts": 1000, "error": "KI-Fehler: 401"}))
    assert "KI-Fehler: 401" in heal.llm_problem(db, rcfg, 1100)
    assert "später erneut" in heal.llm_problem(db, rcfg, 1100)
    db.kv_set("llm_last", json.dumps({"ts": 1000, "error": "Tageslimit von 500 KI-Anfragen erreicht"}))
    assert heal.llm_problem(db, rcfg, 1100) is None        # counter is below the limit again
    db.kv_set("llm_last", json.dumps({"ts": 1000, "error": ""}))
    assert heal.llm_problem(db, rcfg, 1100) is None


def test_dashboard_shows_problems(app, tmp_path, monkeypatch):  # noqa: F811
    import time
    token, csrf = login(app)
    heal.record(app.db(), None, _report(("postfix", "Postfix <tot>"), ), None, now=time.time())
    assert "Postfix &lt;tot&gt;" in app.handle("GET", "/", {}, {}, token, "10.0.0.1").body
    monkeypatch.setattr(heal, "REQUEST_FILE", str(tmp_path / "heal.request"))
    r = app.handle("POST", "/relay/heal", {}, {"csrf": csrf}, token, "10.0.0.1")
    assert r.status == 303 and heal.request_time(heal.REQUEST_FILE) > 0


def test_root_units_do_not_load_the_env_file():
    """mailguard.env is writable by the service user: LD_PRELOAD in there would be a root shell."""
    for unit in (ROOT / "systemd").glob("*.service"):
        text = unit.read_text(encoding="utf-8")
        assert "User=mailguard" in text or "EnvironmentFile" not in text, unit.name


def test_a_single_failed_dns_lookup_is_not_reported(db, rcfg):  # noqa: F811
    box, results = Box(), [{"check:name": "kein A-Record"}, {}]
    for t in range(10_000, 11_000, 180):
        heal.record(db, rcfg, _report(), box, now=t, deep=lambda cfg: results.pop(0))
    assert not results and not box.sent


def test_masked_units_are_not_overwritten(world, tmp_path):
    target = tmp_path / "null"
    target.write_bytes(b"")
    (Path(world.unit_dir) / "mailguard-relay.service").symlink_to(target)
    assert world.install_units(["mailguard-relay.service"]) == [] and target.read_bytes() == b""
