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

    trash = {"Papierkorb"}

    def list_folders(self):
        return [((b"\\Trash",) if name in self.trash else (), b"/", name) for name in self.folders]

    def delete_folder(self, name):
        if self.folders.get(name):
            raise Exception("folder not empty")
        self.folders.pop(name, None)
        self.log.append(("delete_folder", name))

    def user_move(self, src, uid, dst):
        self.deliver(dst, self.folders[src].pop(uid))

    def user_delete(self, folder, uid):
        self.folders[folder].pop(uid)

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
        if criteria[0] == "SINCE":
            self.log.append(("search_since", self.selected))
            return uids
        if criteria[0] == "HEADER":
            self.log.append(("search_header", self.selected))
            needle = f"{criteria[1]}: {criteria[2]}".lower().encode()
            return [u for u in uids if needle in self.folders[self.selected][u].lower()]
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
                elif item.startswith(b"BODY.PEEK[HEADER.FIELDS"):
                    lines = [ln for ln in raw.split(b"\n\n")[0].splitlines()
                             if ln.lower().startswith(b"message-id:")]
                    entry[b"BODY[HEADER.FIELDS (MESSAGE-ID)]"] = b"\r\n".join(lines) + b"\r\n\r\n"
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


def with_message_id(raw: bytes, mid: str) -> bytes:
    import re
    return re.sub(rb"Message-ID: <[^>]+>", f"Message-ID: <{mid}>".encode(), raw)


def file_spam(w, mid):
    """Deliver a spoofed mail that mailguard moves to Spam; returns its UID in Spam."""
    w.client.deliver("INBOX", with_message_id(load_sample("dmarc_reject_spoof.eml"), mid))
    w.process_folder("INBOX")
    return max(w.client.folders["Spam"])


def test_rescued_mail_is_learned_not_allowlisted_at_once(worker, db):
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    learner = w.s.learner
    for n in range(1, 4):
        uid = file_spam(w, f"m{n}@attacker.example")
        w.client.user_move("Spam", uid, "INBOX")        # user rescues it
        w.process_folder("INBOX")
        row = db.recent(1)[0]
        assert row["action"] == "learn:ham"
        allowed = db.list_lookup("service@bank.example", "bank.example")
        if n < 3:
            assert allowed is None                         # only reputation so far
        else:
            assert allowed == ("allow", "service@bank.example")
    score, ham, _spam = learner.reputation("service@bank.example")
    assert ham == 3 and score < 0
    assert learner.counts()[1] >= 3                        # trained as ham
    # the rescued mail stays in the inbox (never re-filtered)
    assert len(w.client.folders["INBOX"]) == 3


def test_moved_to_other_folder_is_a_correction(worker, db):
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    uid = file_spam(w, "a1@attacker.example")
    w.client.deliver("Archiv", b"")
    w.client.folders["Archiv"].clear()
    w.client.user_move("Spam", uid, "Archiv")
    w.check_moved_items(force=True)
    assert w.s.learner.item("test", "<a1@attacker.example>").state == "ham"
    assert w.s.learner.reputation("service@bank.example")[1] == 1


def test_deleted_from_spam_confirms(worker):
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    learner = w.s.learner
    uid1 = file_spam(w, "d1@attacker.example")
    uid2 = file_spam(w, "d2@attacker.example")
    spam_before = learner.counts()[0]
    w.client.user_delete("Spam", uid1)                     # expunged
    w.client.deliver("Papierkorb", b"")
    w.client.folders["Papierkorb"].clear()
    w.client.user_move("Spam", uid2, "Papierkorb")         # moved to trash
    w.check_moved_items(force=True)
    assert learner.item("test", "<d1@attacker.example>").state == "spam"
    assert learner.item("test", "<d2@attacker.example>").state == "spam"
    assert learner.counts()[0] == spam_before + 2


def test_user_filed_spam_is_learned_but_own_moves_are_not(worker):
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    learner = w.s.learner
    w.watch_spam_arrivals()                                # initialise state
    file_spam(w, "own@attacker.example")                   # mailguard's own move
    spam_count = learner.counts()[0]
    w.watch_spam_arrivals()
    assert learner.counts()[0] == spam_count
    assert learner.item("test", "<own@attacker.example>").state == "open"

    w.client.deliver("Spam", load_sample("grayzone.eml"))  # user drags a mail into Spam
    w.watch_spam_arrivals()
    assert learner.counts()[0] == spam_count + 1
    assert learner.reputation("angebote@shop-deals.example")[0] > 0


def test_autolearn_clear_ham(worker):
    w = worker()
    w.process_folder("INBOX")
    w.client.deliver("INBOX", load_sample("ham_newsletter.eml"))
    w.process_folder("INBOX")
    assert w.s.learner.counts() == (0, 1)


def test_legacy_learn_folder_is_drained_and_deleted(worker):
    w = worker()
    w.client.deliver("Spam-Lernen", load_sample("grayzone.eml"))
    w.prepare_folders()
    assert "Spam-Lernen" in w.client.folders               # not created anew, but still there
    w.drain_legacy_learn_folder()
    assert "Spam-Lernen" not in w.client.folders
    assert ("delete_folder", "Spam-Lernen") in w.client.log
    assert len(w.client.folders["Spam"]) == 1
    assert w.s.learner.counts()[0] == 1
    assert w.s.learner.reputation("angebote@shop-deals.example")[0] > 0


def test_legacy_learn_folder_in_dry_run_is_learned_but_kept(worker):
    w = worker(dry_run=True)
    w.client.deliver("Spam-Lernen", load_sample("grayzone.eml"))
    w.drain_legacy_learn_folder()
    assert len(w.client.folders["Spam-Lernen"]) == 1
    assert w.s.learner.counts()[0] == 1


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
        assert {"Spam", "Phishing", "Verdacht"} <= names, names
        assert "Spam-Lernen" not in names  # learning folder is no longer needed


def test_namespace_prefix(worker):
    w = worker()
    imap = w.client
    imap.prefix = "INBOX."
    imap.folders = {"INBOX": {}, "INBOX.Spam": {}}
    imap.uidvalidity = {"INBOX": 1, "INBOX.Spam": 1}
    imap.next_uid = {"INBOX": 1, "INBOX.Spam": 1}
    w.prepare_folders()
    assert {"INBOX.Phishing", "INBOX.Verdacht"} <= set(imap.folders)
    assert "Spam" not in imap.folders
    w.process_folder("INBOX")
    imap.deliver("INBOX", load_sample("dmarc_reject_spoof.eml"))
    w.process_folder("INBOX")
    assert len(imap.folders["INBOX.Spam"]) == 1


def test_check_uses_one_fetch_not_one_search_per_mail(worker):
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    for n in range(5):
        file_spam(w, f"bulk{n}@attacker.example")
    w.client.log.clear()
    w.check_moved_items(force=True)
    assert ("search_header", "Spam") not in w.client.log   # nothing missing -> no per-mail search
    assert ("search_since", "Spam") in w.client.log


class BrokenLLM:
    enabled = True

    def __init__(self):
        self.works = False

    def classify(self, msg, reasons):
        if not self.works:
            return None, "KI-Fehler: down"
        from mailguard.llm.base import LLMResult
        return LLMResult(classification="ham", confidence=0.9, summary="ok", indicators=[],
                         language_quality="gut"), ""


def test_llm_required_leaves_mail_for_next_cycle(worker, config, db):
    config.scoring.llm_scope = "not_spam"
    config.scoring.llm_required = True
    llm = BrokenLLM()
    w = worker(llm=llm)
    w.process_folder("INBOX")
    w.client.deliver("INBOX", load_sample("ham_newsletter.eml"))
    w.client.deliver("INBOX", load_sample("dmarc_reject_spoof.eml"))
    assert w.process_folder("INBOX") == 0
    assert db.get_state("test", "INBOX") == (1, 0) and db.recent(5) == []
    llm.works = True
    assert w.process_folder("INBOX") == 2
    rows = {r["verdict"]: r for r in db.recent(5)}
    assert rows["ham"]["llm_class"] == "ham"


def _new_copy(raw: bytes) -> bytes:
    """The same mail delivered again: the receiving server adds a new Received line."""
    return b"Received: from evil.example ([198.51.100.9]) by mx.test.local with ESMTP id NEW2;" \
           b" Tue, 1 Dec 2026 10:00:00 +0000\r\n" + raw


def test_reused_message_id_is_not_a_rescue(worker, db):
    """A spammer who sends the same Message-ID twice must not get the second mail through (nor learned)."""
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    file_spam(w, "twice@attacker.example")
    again = _new_copy(with_message_id(load_sample("dmarc_reject_spoof.eml"), "twice@attacker.example"))
    w.client.deliver("INBOX", again)
    w.process_folder("INBOX")
    row = db.recent(1)[0]
    assert row["verdict"] == "spam" and "move:Spam" in row["action"]
    assert w.s.learner.reputation("service@bank.example")[1] == 0


def test_rescue_of_mails_filtered_before_the_update(worker, db):
    """No fingerprint stored yet: same content still counts as the user moving it back."""
    w = worker()
    w.prepare_folders()
    w.process_folder("INBOX")
    uid = file_spam(w, "old@attacker.example")
    db.conn.execute("UPDATE messages SET fingerprint=NULL")
    db.conn.commit()
    w.client.user_move("Spam", uid, "INBOX")
    w.process_folder("INBOX")
    assert db.recent(1)[0]["action"] == "learn:ham"
