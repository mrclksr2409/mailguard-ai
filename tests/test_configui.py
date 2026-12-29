import os
import stat
from pathlib import Path

import pytest

from mailguard.config import env_value, load_config
from mailguard.configui import ConfigUI, env_name_for, suggest_imap_host
from mailguard.inifile import EnvEditor, IniEditor

from conftest import ROOT

EXAMPLE = ROOT / "config" / "config.example.ini"


# --- IniEditor / EnvEditor ---------------------------------------------------------

def test_ini_editor_preserves_comments():
    ed = IniEditor("; header\n[general]\n; explains\nlog_level = INFO ; inline\n\n[llm]\nprovider = none\n")
    assert ed.get("general", "log_level") == "INFO"
    ed.set("general", "log_level", "DEBUG")
    ed.set("general", "dry_run", "false")
    ed.set("new", "x", "1")
    text = ed.text()
    assert "; header" in text and "; explains" in text
    assert "log_level = DEBUG" in text
    # new key inserted inside [general], before [llm]
    assert text.index("dry_run = false") < text.index("[llm]")
    assert text.rstrip().endswith("[new]\nx = 1")


def test_ini_editor_uncomments_existing_key():
    ed = IniEditor("[weights]\n; dnsbl = 1.5\n")
    ed.set("weights", "dnsbl", "2")
    assert ed.text() == "[weights]\ndnsbl = 2\n"


def test_ini_editor_remove_section():
    ed = IniEditor("[a]\nx = 1\n\n[mailbox:privat]\nhost = h\n\n[notify]\nenabled = false\n")
    ed.remove_section("mailbox:privat")
    assert ed.sections() == ["a", "notify"]
    assert "host" not in ed.text()


def test_example_roundtrip_is_unchanged():
    text = EXAMPLE.read_text(encoding="utf-8")
    ed = IniEditor(text)
    ed.set("general", "log_level", ed.get("general", "log_level"))
    assert ed.text() == text


@pytest.mark.parametrize("value", ["simple", "with space", "it's", 'mixed "quotes" \'and\' $x \\ y', ""])
def test_env_quote_roundtrip(value):
    ed = EnvEditor("")
    ed.set("K", value)
    assert EnvEditor(ed.text()).get("K") == value


def test_env_editor_replaces_commented_template():
    ed = EnvEditor("# Secrets\n#MAILGUARD_LLM_KEY=\n")
    ed.set("MAILGUARD_LLM_KEY", "abc")
    assert ed.text() == "# Secrets\nMAILGUARD_LLM_KEY=abc\n"


def test_load_env_file_understands_quotes(tmp_path, monkeypatch):
    from mailguard.config import load_env_file
    monkeypatch.delenv("MG_Q", raising=False)
    ed = EnvEditor("")
    ed.set("MG_Q", 'pa"ss\'w$rd')
    p = tmp_path / "e.env"
    p.write_text(ed.text(), encoding="utf-8")
    load_env_file(str(p))
    assert env_value("MG_Q") == 'pa"ss\'w$rd'


def test_helpers():
    assert env_name_for("arbeit-2") == "MAILGUARD_PW_ARBEIT_2"
    assert suggest_imap_host("a@gmx.de") == "imap.gmx.net"
    assert suggest_imap_host("a@firma.de") == "imap.firma.de"


# --- ConfigUI with scripted answers -------------------------------------------------

class ScriptedUI:
    """Replays answers in order; every call must match the expected dialog type."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.messages = []

    def _next(self, kind, text):
        assert self.answers, f"no answer left for {kind}: {text[:60]}"
        expected, value = self.answers.pop(0)
        assert expected == kind, f"expected {expected}, got {kind}: {text[:80]}"
        return value

    def menu(self, text, items, default=None, show_tags=False):
        value = self._next("menu", text)
        if value is not None:
            assert value in [t for t, _ in items], f"{value} not in menu {text[:40]}"
        return value

    def input(self, text, default=""):
        value = self._next("input", text)
        return default if value is ... else value

    def password(self, text):
        return self._next("password", text)

    def yesno(self, text, default_no=False):
        return self._next("yesno", text)

    def msg(self, text):
        self.messages.append(text)

    def checklist(self, text, items):
        return self._next("checklist", text)

    def radiolist(self, text, items):
        return self._next("radiolist", text)


@pytest.fixture(autouse=True)
def no_systemctl(monkeypatch):
    """Never offer to restart the real service from tests."""
    import mailguard.configui as cu
    monkeypatch.setattr(cu.shutil, "which", lambda name: None)


@pytest.fixture
def paths(tmp_path):
    cfg = tmp_path / "config.ini"
    env = tmp_path / "mailguard.env"
    text = EXAMPLE.read_text(encoding="utf-8").replace(
        "/var/lib/mailguard/mailguard.db", str(tmp_path / "mg.db"))
    # start like a fresh installation: example config without mailboxes
    ed = IniEditor(text)
    ed.remove_section("mailbox:privat")
    cfg.write_text(ed.text(), encoding="utf-8")
    env.write_text("#MAILGUARD_LLM_KEY=\n", encoding="utf-8")
    return cfg, env


def test_add_mailbox_and_llm_then_save(paths, monkeypatch):
    cfg, env = paths
    monkeypatch.delenv("MAILGUARD_PW_ARBEIT", raising=False)
    ui = ScriptedUI([
        ("menu", "1"),                       # main: Postfächer
        ("menu", "+"),                       # neues Postfach
        ("input", "arbeit"),                 # name
        ("input", "info@firma.de"),          # user
        ("input", "imap.ionos.de"),          # host
        ("password", "geh eim'\"pw"),        # password
        ("yesno", False),                    # no connection test now
        ("menu", None),                      # leave mailbox detail
        ("menu", None),                      # leave mailbox list
        ("menu", "2"),                       # KI
        ("menu", "provider"),
        ("radiolist", "ionos"),
        ("input", ...),                      # base url default
        ("input", "mein-modell"),            # model
        ("password", "sk-test"),             # api key
        ("yesno", False),                    # no llm test
        ("menu", None),
        ("menu", "3"),                       # checks
        ("menu", "protected_domains"),
        ("input", "firma.de"),
        ("menu", None),
        ("menu", "8"),                       # save (valid -> no restart prompt w/o root)
        ("menu", "9"),                       # quit
    ])
    app = ConfigUI(ui, str(cfg), str(env))
    assert app.run() == 0
    assert not ui.answers

    text = cfg.read_text(encoding="utf-8")
    assert "[mailbox:arbeit]" in text
    assert "password = ${MAILGUARD_PW_ARBEIT}" in text
    assert "geh eim" not in text                       # secret never in the INI
    assert "Beispielkonfiguration" in text             # comments preserved
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
    envd = EnvEditor(env.read_text(encoding="utf-8"))
    assert envd.get("MAILGUARD_PW_ARBEIT") == "geh eim'\"pw"
    assert envd.get("MAILGUARD_LLM_KEY") == "sk-test"

    from mailguard.config import load_env_file
    load_env_file(str(env))
    loaded = load_config(str(cfg))
    mb = loaded.mailbox("arbeit")
    assert mb.host == "imap.ionos.de" and mb.dry_run is True and mb.password == "geh eim'\"pw"
    assert loaded.llm.provider == "ionos" and loaded.llm.model == "mein-modell"
    assert loaded.llm.base_url.startswith("https://")
    assert loaded.checks.protected_domains == ["firma.de"]


def test_invalid_state_asks_before_saving(paths):
    cfg, env = paths
    before = cfg.read_text(encoding="utf-8")
    ui = ScriptedUI([
        ("menu", "4"), ("menu", "ham_below"), ("input", "20"), ("menu", None),  # ham_below > spam_from
        ("menu", "8"), ("yesno", False),       # refuse to save invalid config
        ("menu", "9"), ("yesno", False),       # quit without saving
    ])
    ConfigUI(ui, str(cfg), str(env)).run()
    assert cfg.read_text(encoding="utf-8") == before


def test_number_validation_reprompts(paths):
    cfg, env = paths
    ui = ScriptedUI([
        ("menu", "6"), ("menu", "retention_days"), ("input", "abc"), ("input", "30"), ("menu", None),
        ("menu", "9"), ("yesno", True),        # save on exit
    ])
    ConfigUI(ui, str(cfg), str(env)).run()
    assert "keine gültige Zahl" in ui.messages[0]
    assert IniEditor.load(str(cfg)).get("general", "retention_days") == "30"


def test_delete_mailbox_removes_its_secret(paths):
    cfg, env = paths
    ed = IniEditor.load(str(cfg))
    for k, v in (("host", "h"), ("username", "u"), ("password", "${MAILGUARD_PW_ALT}")):
        ed.set("mailbox:alt", k, v)
    cfg.write_text(ed.text(), encoding="utf-8")
    env.write_text("MAILGUARD_PW_ALT=x\nOTHER=y\n", encoding="utf-8")
    ui = ScriptedUI([
        ("menu", "1"), ("menu", "alt"), ("menu", "delete"), ("yesno", True), ("menu", None),
        ("menu", "8"), ("menu", "9"),
    ])
    ConfigUI(ui, str(cfg), str(env)).run()
    assert "[mailbox:alt]" not in cfg.read_text(encoding="utf-8")
    assert env.read_text(encoding="utf-8") == "OTHER=y\n"


def test_disable_dry_run_needs_confirmation(paths):
    cfg, env = paths
    ed = IniEditor.load(str(cfg))
    for k, v in (("host", "h"), ("username", "u"), ("password", "${P}"), ("dry_run", "true")):
        ed.set("mailbox:m", k, v)
    cfg.write_text(ed.text(), encoding="utf-8")
    ui = ScriptedUI([
        ("menu", "1"), ("menu", "m"),
        ("menu", "dry_run"), ("yesno", False),    # refuse
        ("menu", "dry_run"), ("yesno", True),     # confirm
        ("menu", None), ("menu", None), ("menu", "9"), ("yesno", False),
    ])
    app = ConfigUI(ui, str(cfg), str(env))
    app.run()
    assert app.ini.get("mailbox:m", "dry_run") == "false"


def test_learning_menu(paths):
    cfg, env = paths
    ui = ScriptedUI([
        ("menu", "3"), ("menu", "learning"),
        ("menu", "allow_after_corrections"), ("input", "0"),
        ("menu", "autolearn"),
        ("menu", None), ("menu", None),
        ("menu", "9"), ("yesno", True),
    ])
    ConfigUI(ui, str(cfg), str(env)).run()
    loaded = load_config(str(cfg), check_secrets=False)
    assert loaded.learning.allow_after_corrections == 0
    assert loaded.learning.autolearn is False
