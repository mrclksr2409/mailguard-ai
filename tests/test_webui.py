import os
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from mailguard.config import load_config
from mailguard.inifile import EnvEditor, IniEditor
from mailguard.webui import WebApp, hash_password, verify_password


@pytest.fixture
def app(config_file, tmp_path):
    path = config_file("""
    [web]
    password_hash = {h}
    """.replace("{h}", hash_password("richtig-geheim")))
    env = tmp_path / "mailguard.env"
    env.write_text("# secrets\n", encoding="utf-8")
    web = WebApp(path, str(env))
    yield web
    web.close()


def login(app) -> tuple[str, str]:
    r = app.handle("POST", "/login", {}, {"password": "richtig-geheim"}, None, "10.0.0.1")
    assert r.status == 303
    token = r.headers["Set-Cookie"].split("mg_session=")[1].split(";")[0]
    return token, app.sessions[token]["csrf"]


def test_password_hash():
    h = hash_password("abc12345")
    assert verify_password("abc12345", h) and not verify_password("falsch", h)
    assert not verify_password("x", "kaputt")


def test_requires_login(app):
    assert app.handle("GET", "/", {}, {}, None, "1.2.3.4").headers["Location"] == "/login"
    assert app.handle("GET", "/settings", {}, {}, "erfunden", "1.2.3.4").status == 303


def test_no_password_shows_setup(config_file, tmp_path):
    app = WebApp(config_file(), str(tmp_path / "e.env"))
    r = app.handle("GET", "/login", {}, {}, None, "1.2.3.4")
    assert "mailguard web-password" in r.body
    assert app.handle("POST", "/login", {}, {"password": ""}, None, "1.2.3.4").status == 200
    app.close()


def test_login_lockout(app, monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)
    for _ in range(5):
        assert app.handle("POST", "/login", {}, {"password": "falsch"}, None, "9.9.9.9").status == 200
    r = app.handle("POST", "/login", {}, {"password": "richtig-geheim"}, None, "9.9.9.9")
    assert r.status == 200  # locked even with the right password
    assert login(app)  # other IPs are not affected


def test_overview_and_pages(app):
    token, _ = login(app)
    for path in ("/", "/messages", "/learning", "/settings", "/config", "/service", "/mailbox/test", "/mailbox/new"):
        r = app.handle("GET", path, {}, {}, token, "10.0.0.1")
        assert r.status == 200, path
    assert "imap.test.local" in app.handle("GET", "/", {}, {}, token, "10.0.0.1").body
    assert app.handle("GET", "/mailbox/gibtsnicht", {}, {}, token, "10.0.0.1").status == 404


def test_post_needs_csrf(app):
    token, _ = login(app)
    r = app.handle("POST", "/settings", {}, {"section": "scoring", "spam_from": "9"}, token, "10.0.0.1")
    assert r.status == 403


def test_settings_save_and_validation(app):
    token, csrf = login(app)
    before = Path(app.config_path).read_text(encoding="utf-8")
    form = {"csrf": csrf, "section": "scoring", "ham_below": "3", "spam_from": "9",
            "llm_on_grayzone_only": "on", "llm_weight": "6", "phishing_confidence": "0.8"}
    app.handle("POST", "/settings", {}, form, token, "10.0.0.1")
    text = Path(app.config_path).read_text(encoding="utf-8")
    assert load_config(app.config_path).scoring.spam_from == 9
    assert "llm_weight" not in text  # unchanged defaults are not written
    assert before.split("[scoring]")[0] == text.split("[scoring]")[0]

    bad = dict(form, ham_below="20")
    app.handle("POST", "/settings", {}, bad, token, "10.0.0.1")
    assert load_config(app.config_path).scoring.ham_below == 3  # invalid -> not saved
    assert "ham_below muss kleiner" in str(app.sessions[token]["flash"])


def test_secret_goes_to_env(app):
    token, csrf = login(app)
    form = {"csrf": csrf, "section": "llm", "provider": "openai", "model": "gpt-4o-mini", "api_key": "sk-123"}
    app.handle("POST", "/settings", {}, form, token, "10.0.0.1")
    ini = IniEditor.load(app.config_path)
    assert ini.get("llm", "api_key") == "${MAILGUARD_LLM_KEY}"
    assert EnvEditor.load(app.env_path).get("MAILGUARD_LLM_KEY") == "sk-123"
    assert "sk-123" not in app.handle("GET", "/settings", {}, {}, token, "10.0.0.1").body


def test_mailbox_create_edit_delete(app):
    token, csrf = login(app)
    form = {"csrf": csrf, "name": "arbeit", "host": "imap.ionos.de", "port": "993", "security": "ssl",
            "username": "info@firma.de", "password": "pw 'mit\" zeichen", "watch_folders": "INBOX",
            "spam_folder": "Spam", "phishing_folder": "Phishing", "suspect_folder": "Verdacht",
            "move_suspect": "on", "set_flags": "on", "learn": "on", "dry_run": "on", "enabled": "on",
            "poll_interval": "120"}
    r = app.handle("POST", "/mailbox/new", {}, form, token, "10.0.0.1")
    assert r.headers["Location"] == "/mailbox/arbeit"
    from mailguard.config import load_env_file
    load_env_file(app.env_path, override=True)
    mb = load_config(app.config_path).mailbox("arbeit")
    assert mb.password == "pw 'mit\" zeichen" and mb.dry_run is True
    assert "zeichen" not in Path(app.config_path).read_text(encoding="utf-8")

    edit = dict(form)
    edit.pop("name")
    edit.pop("dry_run")          # unchecked checkbox
    edit["password"] = ""        # unchanged
    app.handle("POST", "/mailbox/arbeit", {}, edit, token, "10.0.0.1")
    mb = load_config(app.config_path).mailbox("arbeit")
    assert mb.dry_run is False and mb.password == "pw 'mit\" zeichen"

    app.handle("POST", "/mailbox/arbeit/delete", {}, {"csrf": csrf}, token, "10.0.0.1")
    assert "[mailbox:arbeit]" not in Path(app.config_path).read_text(encoding="utf-8")
    assert EnvEditor.load(app.env_path).get("MAILGUARD_PW_ARBEIT") is None
    assert "[mailbox:test]" in Path(app.config_path).read_text(encoding="utf-8")


def test_lists_and_raw_config(app):
    token, csrf = login(app)
    app.handle("POST", "/learning/list", {}, {"csrf": csrf, "kind": "allow", "value": "Chef@Firma.de"},
               token, "10.0.0.1")
    assert app.db().list_lookup("chef@firma.de", "firma.de") == ("allow", "chef@firma.de")
    app.handle("POST", "/learning/list", {}, {"csrf": csrf, "kind": "allow", "op": "remove",
                                              "value": "chef@firma.de"}, token, "10.0.0.1")
    assert app.db().list_lookup("chef@firma.de", "firma.de") is None

    before = Path(app.config_path).read_text(encoding="utf-8")
    app.handle("POST", "/config", {}, {"csrf": csrf, "text": "[general]\nbogus = 1\n"}, token, "10.0.0.1")
    assert Path(app.config_path).read_text(encoding="utf-8") == before
    app.handle("POST", "/config", {}, {"csrf": csrf, "text": before.replace("spam_from = 8", "spam_from = 10")},
               token, "10.0.0.1")
    assert load_config(app.config_path).scoring.spam_from == 10


def test_html_is_escaped(app):
    token, _ = login(app)
    app.db().record_message(mailbox="test", folder="INBOX", uidvalidity=1, uid=1, message_id="<x@y>",
                            from_addr="a@b.c", from_domain="b.c", subject="<script>alert(1)</script>",
                            score=9, verdict="spam", llm_used=False, llm_class=None, llm_conf=None,
                            reasons=["<b>x</b>"], action="move:Spam", dry_run=False)
    body = app.handle("GET", "/messages", {}, {}, token, "10.0.0.1").body
    assert "<script>alert(1)" not in body and "&lt;script&gt;" in body


def test_real_http_server(app):
    from http.server import ThreadingHTTPServer

    from mailguard.webui import make_handler
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        port = httpd.server_address[1]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/login", timeout=5) as r:
            assert r.status == 200 and "Anmelden" in r.read().decode()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_collector_reloads_on_config_change(config, db, dns, tmp_path):
    from mailguard.collector import Collector, Services
    from mailguard.llm import LLMGate
    config.mailbox("test").enabled = False
    watched = tmp_path / "watched.ini"
    watched.write_text("x", encoding="utf-8")
    col = Collector(Services(config, db, dns, LLMGate(config.llm, None, db)))
    result = {}
    t = threading.Thread(target=lambda: result.setdefault("r", col.run_forever([str(watched)], lambda: True, poll=0.05)))
    t.start()
    time.sleep(0.2)
    os.utime(watched, (time.time() + 5, time.time() + 5))
    t.join(timeout=5)
    assert result.get("r") == "reload"


# --- relay (MX) ------------------------------------------------------------------------

def test_relay_pages_and_domain_editor(app):
    token, csrf = login(app)
    assert "Relay-Modus ist aus" in app.handle("GET", "/relay", {}, {}, token, "10.0.0.1").body
    form = {"csrf": csrf, "name": "Neu.Example", "enabled": "on", "delivery": "imap",
            "mailbox_map": "ich@neu.example -> test\ninfo@neu.example -> test", "catchall_mailbox": "",
            "deliver_to": "", "deliver_tls": "may", "recipients": "verify", "recipient_list": "",
            "on_suspect": "tag", "on_spam": "quarantine", "on_phishing": "reject", "dry_run": "on"}
    r = app.handle("POST", "/relay/domain/new", {}, form, token, "10.0.0.1")
    assert r.status == 303 and r.headers["Location"] == "/relay/domain/neu.example"
    cfg = load_config(app.config_path)
    dom = cfg.domain("neu.example")
    assert dom.mailbox_map == {"ich@neu.example": "test", "info@neu.example": "test"} and dom.dry_run
    # invalid: SMTP without target is refused, nothing written
    bad = dict(form, delivery="smtp", deliver_to="")
    r = app.handle("POST", "/relay/domain/neu.example", {}, bad, token, "10.0.0.1")
    assert r.status == 200 and "Zielserver fehlt" in r.body
    assert load_config(app.config_path).domain("neu.example").delivery == "imap"
    # SMTP password goes to the env file
    ok = dict(form, delivery="smtp", deliver_to="mail.intern.lan", deliver_username="u", deliver_password="pw1")
    app.handle("POST", "/relay/domain/neu.example", {}, ok, token, "10.0.0.1")
    assert EnvEditor.load(app.env_path).get("MAILGUARD_RELAY_PW_NEU_EXAMPLE") == "pw1"
    assert "pw1" not in open(app.config_path).read()
    # relay settings
    from mailguard.webui import RELAY_SETTINGS, default_for
    settings = {k: str(default_for("relay", k)) for k, _l, kind, _x in RELAY_SETTINGS[0][2] if kind != "bool"}
    settings.update({"csrf": csrf, "section": "relay", "enabled": "on", "postscreen": "on",
                     "hostname": "mx.firma.de", "report_schedule": "daily 07:15"})
    r = app.handle("POST", "/settings", {}, settings, token, "10.0.0.1")
    assert r.headers["Location"] == "/relay/settings"
    cfg = load_config(app.config_path, check_secrets=False)
    assert cfg.relay.enabled and cfg.relay.report_schedule == "daily 07:15"
    # the learn addresses live under the hostname and are shown where people look for them
    for page in ("/relay", "/"):
        body = app.handle("GET", page, {}, {}, token, "10.0.0.1").body
        assert "spam@mx.firma.de" in body and "kein-spam@mx.firma.de" in body
    r = app.handle("POST", "/relay/domain/neu.example/delete", {}, {"csrf": csrf}, token, "10.0.0.1")
    assert "[domain:neu.example]" not in open(app.config_path).read()


def test_quarantine_page_and_release_link(app):
    from mailguard.relay.quarantine import Quarantine
    token, csrf = login(app)
    db = app.db()
    cfg = load_config(app.config_path)
    q = Quarantine(db, cfg.general.database)
    qid = q.store(b"Subject: Gewinn\r\n\r\nx\r\n", domain="firma.de", envelope_from="s@bad.example",
                  recipients=["chef@firma.de"], from_addr="s@bad.example", subject="Gewinn <b>",
                  message_id="<q1@x>", client_ip="203.0.113.5", score=11, verdict="spam", reasons=["x (+11)"])
    body = app.handle("GET", "/quarantine", {}, {}, token, "10.0.0.1").body
    assert "Gewinn &lt;b&gt;" in body and "freigeben" in body
    assert "Gewinn" in app.handle("GET", f"/quarantine/{qid}", {}, {}, token, "10.0.0.1").body
    row = db.quarantine_get(qid)
    # public link: wrong token -> 404, right token -> confirmation page (no login needed)
    assert app.handle("GET", f"/q/{qid}/falsch", {}, {}, None, "9.9.9.9").status == 404
    r = app.handle("GET", f"/q/{qid}/{row['token']}", {}, {}, None, "9.9.9.9")
    assert r.status == 200 and "freigeben" in r.body
    # delete via dashboard
    r = app.handle("POST", "/quarantine", {}, {"csrf": csrf, "ids": str(qid), "op": "delete"}, token, "10.0.0.1")
    assert db.quarantine_get(qid)["state"] == "deleted"
    r = app.handle("GET", f"/q/{qid}/{row['token']}", {}, {}, None, "9.9.9.9")
    assert "bereits bearbeitet" in r.body


def test_tabler_assets_and_menu_pages(app):
    # Tabler is bundled with the package and served without login (the login page needs it too)
    r = app.handle("GET", "/static/tabler/tabler.min.css", {}, {}, None, "1.2.3.4")
    assert r.status == 200 and r.content_type.startswith("text/css") and b"Tabler" in r.raw[:200]
    assert app.handle("GET", "/static/tabler/tabler.min.js", {}, {}, None, "1.2.3.4").status == 200
    for bad in ("/static/../webui.py", "/static/tabler/../../webui.py", "/static/tabler/nix.css"):
        assert app.handle("GET", bad, {}, {}, None, "1.2.3.4").status == 404, bad
    token, _ = login(app)
    for path in ("/mailboxes", "/lists", "/settings/llm", "/settings/checks", "/relay/settings", "/relay/setup"):
        r = app.handle("GET", path, {}, {}, token, "10.0.0.1")
        assert r.status == 200 and "tabler.min.css" in r.body, path
    assert app.handle("GET", "/settings/gibtsnicht", {}, {}, token, "10.0.0.1").status == 404
    # the sidebar marks the current section
    assert "dropdown-item active' href='/lists'" in app.handle("GET", "/lists", {}, {}, token, "10.0.0.1").body
