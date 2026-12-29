"""Guided setup check for the relay mode (dashboard /relay/setup, `mailguard relay doctor`)."""

from __future__ import annotations

import pytest

from mailguard.config import load_config
from mailguard.relay import setupcheck
from mailguard.relay.diagnose import Finding
from test_relay import relay_config
from test_webui import app, login  # noqa: F401 - fixture

PUBLIC_IP = "203.0.113.25"

# the situation that cost us an afternoon: everything fine except SPF and a PBL listing
DNS = {
    ("mx.firma.de", "A"): [PUBLIC_IP],
    ("25.113.0.203.in-addr.arpa.", "PTR"): ["host-203-0-113-25.provider.example"],
    ("firma.de", "MX"): ["10 mx.firma.de"],
    ("firma.de", "TXT"): ["google-site-verification=abc"],
    ("_dmarc.firma.de", "TXT"): ["v=DMARC1; p=none"],
    ("privat.de", "MX"): ["10 mx.firma.de"],
    ("privat.de", "TXT"): ["v=spf1 include:spf.provider.example ~all"],
    ("_dmarc.privat.de", "TXT"): [],
    ("mail.intern.lan", "A"): ["192.168.1.20"],
}


@pytest.fixture
def world(monkeypatch):
    state = {"dns": dict(DNS), "units": {"postfix": "active", "mailguard-relay": "active",
                                        "mailguard-resolv-guard.path": "active", "mailguard-heal.timer": "active"},
             "open": {("192.168.1.50", 25), (PUBLIC_IP, 25)}, "zen": ["127.0.0.10"], "spf": "pass"}
    monkeypatch.setattr(setupcheck, "postfix_installed", lambda: True)
    monkeypatch.setattr(setupcheck, "systemctl_active", lambda u: state["units"].get(u, "inactive"))
    monkeypatch.setattr(setupcheck, "lan_ip", lambda: "192.168.1.50")
    monkeypatch.setattr(setupcheck, "public_ip", lambda: PUBLIC_IP)
    monkeypatch.setattr(setupcheck, "can_connect", lambda h, p: (h, p) in state["open"])
    monkeypatch.setattr(setupcheck, "lookup", lambda cfg, n, t: state["dns"].get((n, t), []))
    monkeypatch.setattr(setupcheck, "zen_listing", lambda ip: state["zen"])
    monkeypatch.setattr(setupcheck, "spf_result", lambda ip, d, h: state["spf"])
    monkeypatch.setattr(setupcheck, "check_resolvers",
                        lambda cfg: [Finding(True, "System-DNS 127.0.0.1: Spamhaus-Abfragen funktionieren")])
    monkeypatch.setattr(setupcheck, "tls_files", lambda relay: ("/etc/letsencrypt/live/mx.firma.de/fullchain.pem", "k"))
    monkeypatch.setattr(setupcheck, "test_delivery", lambda cfg, dom: [Finding(True, "Verbunden")])
    return state


@pytest.fixture
def cfg(config_file):
    return load_config(relay_config(config_file))


def by_key(steps):
    return {st.key: st for st in steps}


def test_finds_missing_spf_and_pbl_listing(world, cfg):
    steps = by_key(setupcheck.run(cfg))
    assert [s for s in steps] == ["base", "network", "name", "dnsbl", "tls", "domain:firma.de", "domain:privat.de"]
    assert steps["base"].status == "ok" and steps["network"].status == "ok" and steps["tls"].status == "ok"
    assert steps["name"].status == "warn"                       # generic reverse DNS: only a hint
    # PBL + delivery via port 25 without login (firma.de) -> must be fixed
    assert steps["dnsbl"].status == "fail" and "PBL" in steps["dnsbl"].findings[-1].text
    firma = steps["domain:firma.de"]
    assert firma.status == "fail"
    assert any("keinen SPF-Eintrag" in f.text and "Lernen per Weiterleitung" in f.text for f in firma.findings)
    assert 'firma.de.  TXT  "v=spf1 a:mail.intern.lan ~all"' in firma.records
    privat = steps["domain:privat.de"]
    assert privat.status == "warn"                              # no DMARC: recommended, not required
    assert '_dmarc.privat.de.  TXT  "v=DMARC1; p=none"' in privat.records


def test_everything_fine(world, cfg):
    world["zen"] = []
    world["dns"][("firma.de", "TXT")] = ["v=spf1 a:mail.intern.lan ~all"]
    world["dns"][("_dmarc.privat.de", "TXT")] = ["v=DMARC1; p=none"]
    world["dns"][("25.113.0.203.in-addr.arpa.", "PTR")] = ["mx.firma.de"]
    for dom in cfg.domains:
        dom.dry_run = False
    steps = setupcheck.run(cfg)
    assert [st.status for st in steps] == ["ok"] * len(steps), [(st.key, st.findings) for st in steps
                                                                if st.status != "ok"]


def test_spf_with_mx_mechanism_after_moving_the_mx(world, cfg):
    world["dns"][("firma.de", "TXT")] = ["v=spf1 mx ~all"]
    world["spf"] = "softfail"
    firma = by_key(setupcheck.run(cfg))["domain:firma.de"]
    hint = [f.text for f in firma.findings if "SPF erlaubt" in f.text]
    assert hint and "„mx“" in hint[0]


def test_wrong_a_record_mx_and_listener(world, cfg):
    world["dns"][("mx.firma.de", "A")] = ["198.51.100.1"]
    world["dns"][("firma.de", "MX")] = ["10 mail.provider.example"]
    world["open"] = {("127.0.0.1", 25)}
    steps = by_key(setupcheck.run(cfg))
    assert steps["name"].status == "fail" and f"mx.firma.de.  A  {PUBLIC_IP}" in steps["name"].records
    assert steps["network"].status == "fail" and "mailguard heal" in steps["network"].records
    assert steps["domain:firma.de"].status == "fail"
    assert "firma.de.  MX  10  mx.firma.de." in steps["domain:firma.de"].records


def test_fresh_install(world, config_file, monkeypatch):
    monkeypatch.setattr(setupcheck, "postfix_installed", lambda: False)
    cfg = load_config(config_file())                            # no relay section at all
    steps = by_key(setupcheck.run(cfg))
    base = steps["base"]
    assert base.status == "fail" and "mailguard relay setup" in base.records
    assert ("Domain hinzufügen", "/relay/domain/new") in base.links
    assert steps["network"].status == "warn"                    # skipped while the relay is off


def test_dashboard_page(world, app):
    token, csrf = login(app)
    body = app.handle("GET", "/relay/setup", {}, {}, token, "10.0.0.1").body
    assert "Einrichtung jetzt prüfen" in body
    r = app.handle("POST", "/relay/setup", {}, {"csrf": csrf, "delivery": "on"}, token, "10.0.0.1")
    assert r.status == 303
    body = app.handle("GET", "/relay/setup", {}, {}, token, "10.0.0.1").body
    assert "1. Grundinstallation" in body and "Schritten in Ordnung" in body
    assert "Einrichtung prüfen" in app.handle("GET", "/relay", {}, {}, token, "10.0.0.1").body


def test_root_only_certificate_folder_and_crashing_step(world, cfg, monkeypatch):
    def denied(relay):
        raise PermissionError(13, "Permission denied", "/etc/letsencrypt/live/mx.firma.de/fullchain.pem")
    monkeypatch.setattr(setupcheck, "tls_files", denied)
    monkeypatch.setattr(setupcheck, "zen_listing", lambda ip: 1 / 0)
    steps = by_key(setupcheck.run(cfg))
    assert steps["tls"].status == "warn" and "nur root" in steps["tls"].findings[0].text
    assert steps["dnsbl"].status == "warn" and "ZeroDivisionError" in steps["dnsbl"].findings[0].text
    assert "domain:privat.de" in steps                          # later steps still ran


def test_postfix_tls_files_reports_permission_problems(monkeypatch, tmp_path):
    from pathlib import Path
    from mailguard.config import RelayConfig
    from mailguard.relay import postfix
    def stat(self, *a, **k):
        raise PermissionError(13, "Permission denied", str(self))
    monkeypatch.setattr(Path, "stat", stat)
    with pytest.raises(PermissionError):
        postfix.tls_files(RelayConfig(hostname="mx.firma.de"))


class FakeSMTP:
    """Records the HELO name; answers RCPT like hosttec does."""
    helos: list[str] = []
    rcpt_reply = (550, b"5.1.1 <postmaster@firma.de>: Recipient address rejected: User unknown in virtual mailbox table")

    def __init__(self, host, port, timeout=None):
        pass

    def ehlo(self, name):
        FakeSMTP.helos.append(name)
        return 250, b"ok"

    def has_extn(self, name):
        return False

    def mail(self, sender):
        return 250, b"ok"

    def rcpt(self, addr):
        return FakeSMTP.rcpt_reply

    def rset(self):
        pass

    def quit(self):
        pass


def test_delivery_probe_uses_relay_hostname_and_tolerates_missing_postmaster(cfg, monkeypatch):
    from mailguard.relay import diagnose
    monkeypatch.setattr(diagnose.smtplib, "SMTP", FakeSMTP)
    dom = cfg.domain("firma.de")
    dom.recipient_list = []
    found = diagnose.test_delivery(cfg, dom)
    assert FakeSMTP.helos[-1] == "mx.firma.de"                  # not the container's name (mailguard.local)
    assert not any(f.ok is False for f in found)
    assert any(f.ok is None and "gibt es dort nicht" in f.text for f in found)
    # a real rejection stays an error
    FakeSMTP.rcpt_reply = (450, b"4.7.1 <mx.firma.de>: Helo command rejected: Host not found")
    assert any(f.ok is False for f in diagnose.test_delivery(cfg, dom))
