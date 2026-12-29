from pathlib import Path
import pytest

from mailguard.config import ConfigError, load_config, env_value, load_env_file, missing_example_keys

from conftest import ROOT


def test_example_config_is_valid_without_secrets():
    cfg = load_config(str(ROOT / "config" / "config.example.ini"), check_secrets=False)
    assert cfg.general.dry_run is True
    assert cfg.mailboxes[0].name == "privat"
    assert cfg.mailboxes[0].watch_folders == ["INBOX"]
    assert cfg.llm.provider == "none"


def test_example_config_reports_missing_secret(monkeypatch):
    monkeypatch.delenv("MAILGUARD_PW_PRIVAT", raising=False)
    with pytest.raises(ConfigError) as exc:
        load_config(str(ROOT / "config" / "config.example.ini"))
    assert any("MAILGUARD_PW_PRIVAT" in p for p in exc.value.problems)
    # unused secrets (LLM key with provider=none, SMTP) must not be reported
    assert not any("MAILGUARD_LLM_KEY" in p for p in exc.value.problems)


def test_env_substitution(config_file, monkeypatch):
    monkeypatch.setenv("MG_TEST_PW", "s3cret")
    path = config_file()
    text = Path(path).read_text(encoding="utf-8").replace("password = geheim", "password = ${MG_TEST_PW}")
    Path(path).write_text(text, encoding="utf-8")
    cfg = load_config(path)
    assert cfg.mailbox("test").password == "s3cret"


def test_validation_messages(config_file):
    path = config_file("""
    [weights]
    unknown_check = 2
    """)
    text = Path(path).read_text(encoding="utf-8")
    text = text.replace("ham_below = 3", "ham_below = 9\nbogus = 1")
    text = text.replace("provider = none", "provider = openai")
    Path(path).write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config(path)
    problems = "\n".join(exc.value.problems)
    assert "[scoring] bogus: unbekannter Schlüssel" in problems
    assert "ham_below muss kleiner" in problems
    assert "[llm] model" in problems
    assert "[weights] unknown_check" in problems


def test_mailbox_dry_run_inherits_global(config_file):
    path = config_file()
    text = Path(path).read_text(encoding="utf-8").replace("dry_run = false", "")
    Path(path).write_text(text, encoding="utf-8")
    assert load_config(path).mailbox("test").dry_run is True


def test_env_file(tmp_path, monkeypatch):
    monkeypatch.delenv("MG_FROM_FILE", raising=False)
    env = tmp_path / "x.env"
    env.write_text("# comment\nexport MG_FROM_FILE='abc def'\n", encoding="utf-8")
    load_env_file(str(env))
    import os
    assert env_value("MG_FROM_FILE") == "abc def" and "MG_FROM_FILE" not in os.environ


def test_missing_example_keys(config_file):
    missing = missing_example_keys(config_file(), str(ROOT / "config" / "config.example.ini"))
    assert "[general] log_format" in missing
    assert not any(m.startswith("[mailbox") for m in missing)


def test_llm_scope_and_legacy_option(config_file):
    path = config_file()
    text = Path(path).read_text(encoding="utf-8")
    assert load_config(path).scoring.llm_scope == "grayzone"
    Path(path).write_text(text.replace("[scoring]\n", "[scoring]\nllm_on_grayzone_only = false\n", 1), encoding="utf-8")
    assert load_config(path).scoring.llm_scope == "all"
    Path(path).write_text(text.replace("[scoring]\n", "[scoring]\nllm_on_grayzone_only = false\n"
                                       "llm_scope = not_spam\nllm_required = true\n", 1), encoding="utf-8")
    cfg = load_config(path)
    assert cfg.scoring.llm_scope == "not_spam" and cfg.scoring.llm_required
    Path(path).write_text(text.replace("[scoring]\n", "[scoring]\nllm_scope = immer\n", 1), encoding="utf-8")
    with pytest.raises(ConfigError, match="llm_scope"):
        load_config(path)


def test_env_file_never_reaches_child_processes(tmp_path, monkeypatch):
    """mailguard.env belongs to the service user – root commands must not hand it to their children."""
    import os
    monkeypatch.delenv("LD_PRELOAD", raising=False)
    path = tmp_path / "evil.env"
    path.write_text("LD_PRELOAD=/var/lib/mailguard/evil.so\nPATH=/var/lib/mailguard\n", encoding="utf-8")
    before = dict(os.environ)
    load_env_file(str(path), override=True)
    assert dict(os.environ) == before
    load_env_file(str(tmp_path / "evil.env"))


def test_secret_names_are_restricted():
    from mailguard.inifile import safe_secret_name
    assert safe_secret_name("MAILGUARD_LLM_KEY")
    assert not any(safe_secret_name(n) for n in ("LD_PRELOAD", "PATH", "MAILGUARD_X\nLD_PRELOAD", ""))
