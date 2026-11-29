"""detect-authserv, check-config --fix and the in-place write fallback."""

from collections import Counter
from pathlib import Path

import pytest

import mailguard.cli as cli
from mailguard.checks import CheckContext
from mailguard.checks import authres
from mailguard.config import load_config
from mailguard.message import parse_message

from conftest import load_sample


@pytest.fixture(autouse=True)
def stay_root(monkeypatch):
    monkeypatch.setattr(cli, "_drop_privileges", lambda args: None)


def test_topmost_authserv():
    msg = parse_message(load_sample("ham_newsletter.eml"))
    assert authres.topmost_authserv(msg) == "mx.test.local"
    assert authres.topmost_authserv(parse_message(b"From: a@b.c\r\n\r\nx")) is None
    # a header without any spf/dkim/dmarc result does not count
    junk = parse_message(b"Authentication-Results: foo.example; none\r\nFrom: a@b.c\r\n\r\nx")
    assert authres.topmost_authserv(junk) is None


def test_pick_authserv_needs_clear_majority():
    assert authres.pick_authserv(Counter({"mx.ionos.de": 18, "other": 2}), 20) == "mx.ionos.de"
    assert authres.pick_authserv(Counter({"a": 5, "b": 5}), 10) is None
    assert authres.pick_authserv(Counter({"a": 2}), 2) is None   # too few mails
    assert authres.pick_authserv(Counter(), 0) is None


def test_several_trusted_ids(config, dns, db):
    config.checks.trusted_authserv_id = "mx.other.example, MX.TEST.LOCAL"
    ctx = CheckContext(config=config, dns=dns, db=db)
    authres.check(parse_message(load_sample("ham_newsletter.eml")), ctx)
    assert ctx.state["authres"]["spf"]["result"] == "pass"


def test_detect_authserv_writes_config(config_file, monkeypatch):
    path = config_file()
    text = Path(path).read_text(encoding="utf-8").replace("trusted_authserv_id = mx.test.local\n", "")
    Path(path).write_text(text, encoding="utf-8")
    monkeypatch.setattr(authres, "scan_authserv", lambda mb, limit=30: (Counter({"mx.ionos.de": 27, "x": 1}), 30))
    assert cli.main(["--config", path, "--env-file", "/none", "detect-authserv", "--yes"]) == 0
    assert load_config(path).checks.trusted_authserv_id == "mx.ionos.de"


def test_detect_authserv_ambiguous_changes_nothing(config_file, monkeypatch):
    path = config_file()
    before = Path(path).read_text(encoding="utf-8")
    monkeypatch.setattr(authres, "scan_authserv", lambda mb, limit=30: (Counter({"a": 4, "b": 4}), 8))
    assert cli.main(["--config", path, "--env-file", "/none", "detect-authserv", "--yes"]) == 1
    assert Path(path).read_text(encoding="utf-8") == before


class FakeClient:
    def __init__(self, folders):
        self.folders = folders

    def capabilities(self):
        return (b"IDLE", b"MOVE")

    def list_folders(self):
        return [((), b"/", f) for f in self.folders]

    def namespace(self):
        raise Exception("no namespace")

    def logout(self):
        pass


@pytest.mark.parametrize("server_folders, removed", [
    (["INBOX", "Spam"], True),                    # learning folder already drained and deleted
    (["INBOX", "Spam", "Spam-Lernen"], False),    # still there -> keep the option
])
def test_check_config_fix_removes_obsolete_option(config_file, monkeypatch, server_folders, removed):
    import mailguard.collector as collector
    path = config_file()
    monkeypatch.setattr(collector, "connect", lambda mb, timeout=60: FakeClient(server_folders))
    cli.main(["--config", path, "--env-file", "/none", "check-config", "--fix"])
    assert (load_config(path).mailbox("test").learn_spam_folder == "") is removed
    assert "[mailbox:test]" in Path(path).read_text(encoding="utf-8")


def test_atomic_write_falls_back_to_in_place(tmp_path, monkeypatch):
    import tempfile

    from mailguard.inifile import atomic_write
    target = tmp_path / "config.ini"
    target.write_text("old content that is longer\n", encoding="utf-8")

    def denied(*a, **kw):
        raise PermissionError("no write access to directory")
    monkeypatch.setattr(tempfile, "mkstemp", denied)
    atomic_write(str(target), "new\n")
    assert target.read_text(encoding="utf-8") == "new\n"
