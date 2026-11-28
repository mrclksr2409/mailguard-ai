"""Collector flow against an in-memory fake IMAP server."""

import threading

import pytest

from mailguard.collector import MailboxWorker, Services
from mailguard.llm import LLMGate

from conftest import load_sample


class FakeIMAP:
    def __init__(self, caps=(b"IDLE", b"MOVE", b"UIDPLUS")):
        self.caps = list(caps)
        self.folders = {"INBOX": {}, "Spam": {}}
        self.uidvalidity = {"INBOX": 1, "Spam": 1}
        self.next_uid = {"INBOX": 1, "Spam": 1}
        self.selected = None
        self.flags = {}
        self.log = []

    # helpers
    def deliver(self, folder, raw):
        self.folders.setdefault(folder, {})
        self.uidvalidity.setdefault(folder, 1)
        self.next_uid.setdefault(folder, 1)
        uid = self.next_uid[folder]
        self.next_uid[folder] += 1
        self.folders[folder][uid] = raw
        return uid

    # IMAPClient API subset
    def capabilities(self):
        return self.caps

    def list_folders(self):
        return [((), b"/", name) for name in self.folders]

    prefix = ""  # personal namespace, e.g. "INBOX."

    def namespace(self):
        if not self.prefix:
            raise Exception("NAMESPACE not supported")

        class NS:
            personal = [(self.prefix, ".")]
        return NS()

    def create_folder(self, name):
        if self.prefix and not name.startswith(self.prefix):
            raise Exception("[CANNOT] Mailbox must be below namespace")
        self.log.append(("create", name))
        self.deliver(name, b"")  # ensure structure
        self.folders[name].clear()

    def subscribe_folder(self, name):
        pass

    def select_folder(self, name, readonly=False):
        if name not in self.folders:
            raise Exception(f"no such folder {name}")
        self.selected = name
        return {b"UIDVALIDITY": self.uidvalidity[name], b"UIDNEXT": self.next_uid[name]}

    def search(self, criteria):
        uids = sorted(self.folders[self.selected])
        if criteria[0] == "UID":
            start = int(criteria[1].split(":")[0])
            hits = [u for u in uids if u >= start]
            return hits or (uids[-1:] if uids else [])  # IMAP n:* quirk
        return uids

    def fetch(self, uids, items):
        out = {}
        for uid in uids:
            raw = self.folders[self.selected].get(uid)
            if raw is None:
                continue
            entry = {}
            for item in items:
                if item == b"RFC822.SIZE":
                    entry[item] = len(raw)
                elif item == b"BODY.PEEK[]":
                    entry[b"BODY[]"] = raw
                elif item == b"BODY.PEEK[HEADER]":
                    entry[b"BODY[HEADER]"] = raw.split(b"\n\n")[0]
            out[uid] = entry
        return out

    def add_flags(self, uids, flags, silent=False):
        for u in uids:
            self.flags.setdefault((self.selected, u), set()).update(flags)

    def remove_flags(self, uids, flags, silent=False):
        for u in uids:
            self.flags.setdefault((self.selected, u), set()).difference_update(flags)

    def move(self, uids, target):
        for u in uids:
            raw = self.folders[self.selected].pop(u)
            self.deliver(target, raw)
            self.log.append(("move", self.selected, u, target))


@pytest.fixture
def worker(config, db, dns):
    def make(dry_run=False, llm=None):
        mb = config.mailbox("test")
        mb.dry_run = dry_run
        services = Services(config, db, dns, llm or LLMGate(config.llm, None, db))
        w = MailboxWorker(mb, services, threading.Event())
        w.client = FakeIMAP()
        w.caps = set(w.client.capabilities())
        return w
    return make


def test_first_start_only_new_mails(worker, db):
    w = worker()
    w.client.deliver("INBOX", load_sample("phishing_paypal.eml"))  # existing mail
    assert w.process_folder("INBOX") == 0
    assert db.get_state("test", "INBOX") == (1, 1)
    w.client.deliver("INBOX", load_sample("phishing_paypal.eml"))
    assert w.process_folder("INBOX") == 1
    assert ("create", "Phishing") in w.client.log
    assert any(e[0] == "move" and e[3] == "Phishing" for e in w.client.log)
    assert db.get_state("test", "INBOX") == (1, 2)
    # nothing new -> nothing happens (n:* quirk must not re-process uid 2)
    assert w.process_folder("INBOX") == 0


def test_ham_stays_and_dry_run(worker, db):
    w = worker(dry_run=True)
    w.process_folder("INBOX")
    w.client.deliver("INBOX", load_sample("ham_newsletter.eml"))
    w.client.deliver("INBOX", load_sample("dmarc_reject_spoof.eml"))
    assert w.process_folder("INBOX") == 2
    assert not any(e[0] == "move" for e in w.client.log)
    rows = db.recent(10)
    actions = {r["verdict"]: r["action"] for r in rows}
    assert actions["ham"] == "dry-run:none"
    assert actions["spam"].startswith("dry-run:") and "move:Spam" in actions["spam"]


def test_flags_set(worker):
    w = worker()
    w.process_folder("INBOX")
    uid = w.client.deliver("INBOX", load_sample("dmarc_reject_spoof.eml"))
    w.process_folder("INBOX")
    flags = w.client.flags[("INBOX", uid)]
    assert "$MailguardSpam" in flags
    assert any(f.startswith("$MailguardScore_") for f in flags)


def test_moved_back_learns_allow(worker, db):
    w = worker()
    w.process_folder("INBOX")
    w.client.deliver("INBOX", load_sample("dmarc_reject_spoof.eml"))
    w.process_folder("INBOX")
    # user moves the mail back from Spam to INBOX
    w.client.selected = "Spam"
    spam_uid = max(w.client.folders["Spam"])
    w.client.move([spam_uid], "INBOX")
    w.process_folder("INBOX")
    assert db.list_lookup("service@bank.example", "bank.example") == ("allow", "service@bank.example")
    assert db.recent(1)[0]["action"] == "learn:allow"


def test_learn_folder_blocks_sender(worker, db):
    w = worker()
    w.client.deliver("Spam-Lernen", load_sample("grayzone.eml"))
    w.process_learn_folder()
    assert db.list_lookup("angebote@shop-deals.example", "shop-deals.example")[0] == "block"
    assert w.client.folders["Spam-Lernen"] == {}
    assert len(w.client.folders["Spam"]) == 1


def test_broken_mail_does_not_block(worker, db, monkeypatch):
    w = worker()
    w.process_folder("INBOX")
    w.client.deliver("INBOX", b"\x00\x01 not a mail")
    w.client.deliver("INBOX", load_sample("ham_newsletter.eml"))
    import mailguard.collector as col
    original = col.evaluate
    calls = []

    def flaky(msg, *a, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return original(msg, *a, **kw)
    monkeypatch.setattr(col, "evaluate", flaky)
    w.process_folder("INBOX")
    assert db.get_state("test", "INBOX") == (1, 2)
    assert db.recent(1)[0]["verdict"] == "ham"


def test_folders_created_on_connect_also_in_dry_run(worker):
    """Regression: a second mailbox in dry-run never got its target folders."""
    first, second = worker(dry_run=False), worker(dry_run=True)
    for w in (first, second):
        w.prepare_folders()
        names = set(w.client.folders)
        assert {"Spam", "Phishing", "Verdacht", "Spam-Lernen"} <= names, names


def test_learning_works_in_dry_run(worker, db):
    w = worker(dry_run=True)
    w.prepare_folders()
    w.client.deliver("Spam-Lernen", load_sample("grayzone.eml"))
    w.process_learn_folder()
    assert db.list_lookup("angebote@shop-deals.example", "shop-deals.example")[0] == "block"
    assert len(w.client.folders["Spam-Lernen"]) == 1  # dry-run: nothing moved


def test_namespace_prefix(worker):
    w = worker()
    imap = w.client
    imap.prefix = "INBOX."
    imap.folders = {"INBOX": {}, "INBOX.Spam": {}}
    imap.uidvalidity = {"INBOX": 1, "INBOX.Spam": 1}
    imap.next_uid = {"INBOX": 1, "INBOX.Spam": 1}
    w.prepare_folders()
    assert {"INBOX.Phishing", "INBOX.Verdacht", "INBOX.Spam-Lernen"} <= set(imap.folders)
    assert "Spam" not in imap.folders
    w.process_folder("INBOX")
    imap.deliver("INBOX", load_sample("dmarc_reject_spoof.eml"))
    w.process_folder("INBOX")
    assert len(imap.folders["INBOX.Spam"]) == 1
