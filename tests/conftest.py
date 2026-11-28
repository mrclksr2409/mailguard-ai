from __future__ import annotations

import textwrap
from pathlib import Path

import ipaddress

import pytest

from mailguard.checks import CheckContext
from mailguard.config import load_config
from mailguard.db import open_database

SAMPLES = Path(__file__).parent / "samples"
ROOT = Path(__file__).parent.parent


_TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@pytest.fixture(autouse=True)
def documentation_ips_are_public(monkeypatch):
    """Sample mails use RFC 5737 documentation addresses; treat them as external."""
    import mailguard.message as m
    original = m._is_public_ip

    def is_public(value):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(ip in n for n in _TEST_NETS) or original(value)
    monkeypatch.setattr(m, "_is_public_ip", is_public)


class FakeDNS:
    """Deterministic DNS for tests: dict name -> list of records."""

    def __init__(self, txt=None, a=None):
        self.txt_records = {k.lower(): v for k, v in (txt or {}).items()}
        self.a_records = {k.lower(): v for k, v in (a or {}).items()}
        self.queries: list[str] = []

    def txt(self, name):
        self.queries.append(name)
        return list(self.txt_records.get(name.lower(), []))

    def a(self, name):
        self.queries.append(name)
        return list(self.a_records.get(name.lower(), []))

    def dkim_dnsfunc(self, name, timeout=5):
        if isinstance(name, bytes):
            name = name.decode()
        recs = self.txt(name.rstrip("."))
        return recs[0].encode() if recs else b""


BASE_CONFIG = """
[general]
database = {db}
dry_run = true

[scoring]
ham_below = 3
spam_from = 8

[llm]
provider = none

[checks]
trusted_authserv_id = mx.test.local
protected_domains = firma.de
protected_names = Max Mustermann
dnsbl_lists = zen.spamhaus.org
uribl_lists = dbl.spamhaus.org

[mailbox:test]
host = imap.test.local
username = ich@firma.de
password = geheim
learn_spam_folder = Spam-Lernen
dry_run = false
"""


@pytest.fixture
def config_file(tmp_path):
    def make(extra: str = "", base: str = BASE_CONFIG) -> str:
        path = tmp_path / "config.ini"
        path.write_text(base.format(db=tmp_path / "mg.db") + textwrap.dedent(extra), encoding="utf-8")
        return str(path)
    return make


@pytest.fixture
def config(config_file):
    return load_config(config_file())


@pytest.fixture
def db(config):
    d = open_database(config.general.database)
    yield d
    d.close()


@pytest.fixture
def dns():
    return FakeDNS(txt={
        "_dmarc.example.org": ["v=DMARC1; p=none"],
        "_dmarc.bank.example": ["v=DMARC1; p=reject; rua=mailto:x@bank.example"],
    })


@pytest.fixture
def ctx(config, dns, db):
    return CheckContext(config=config, dns=dns, db=db)


def load_sample(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()
