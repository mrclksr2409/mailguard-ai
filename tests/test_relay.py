"""Relay mode (MX): config, milter protocol, decisions, quarantine, LMTP/IMAP delivery, Postfix, reports."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

from mailguard.collector import Services
from mailguard.config import ConfigError, load_config, parse_schedule
from mailguard.db import open_database
from mailguard.llm import LLMGate, LLMResult
from mailguard.relay import milter, postfix, report, sign
from mailguard.relay.filter import RelayRuntime
from mailguard.relay.lmtp import ImapDelivery, LMTPServer, target_folder
from mailguard.relay.milter import Result
from mailguard.relay.quarantine import Quarantine
from smtp_sink import SMTPSink

RELAY = """
[checks]
dnsbl = false
spf = false
urls = false
block_senders = bad.example

[relay]
enabled = true
hostname = mx.firma.de
report_schedule = daily 08:00
web_url = http://192.168.1.50:8080

[domain:firma.de]
delivery = smtp
deliver_to = mail.intern.lan:25
recipients = list
recipient_list = chef@firma.de, info@firma.de
on_spam = quarantine
on_phishing = reject
dry_run = false

[domain:privat.de]
delivery = imap
mailbox_map = ich@privat.de -> test
catchall_mailbox = test
on_spam = tag
dry_run = false
"""


def relay_config(config_file, extra: str = "", base_extra: str = RELAY):
    text = base_extra + extra
    # [checks] exists in the base config already: merge our keys into it
    path = config_file()
    content = Path(path).read_text(encoding="utf-8")
    checks_extra = text.split("[relay]", 1)[0].replace("[checks]", "").strip()
    content = content.replace("[checks]\n", "[checks]\n" + checks_extra + "\n", 1)
    content += "\n[relay]" + text.split("[relay]", 1)[1]
    Path(path).write_text(content, encoding="utf-8")
    return path


@pytest.fixture
def rcfg(config_file):
    return load_config(relay_config(config_file))


@pytest.fixture
def rdb(rcfg):
    d = open_database(rcfg.general.database)
    yield d
    d.close()


@pytest.fixture
def runtime(rcfg, rdb, dns):
    def make(llm=None, cfg=None, reinject_port=None):
        cfg = cfg or rcfg
        if reinject_port:
            cfg.relay.reinject_port = reinject_port
        services = Services(cfg, rdb, dns, llm or LLMGate(cfg.llm, None, rdb))
        q = Quarantine(rdb, cfg.general.database, cfg.relay.reinject_port, services.learner)
        return RelayRuntime(config=cfg, services=services, key=sign.load_key(cfg.general.database), quarantine=q)
    return make


def run_session(rt, rcpts, headers, body=b"Hallo\r\n", mail_from="absender@example.org", ip="198.51.100.7"):
    s = rt.session()
    s.connect("mail.example.org", "4", 25, ip)
    s.helo("mail.example.org")
    s.macros({"i": "ABC123"})
    s.mail_from(mail_from, [])
    for r in rcpts:
        s.rcpt(r, [])
    for name, value in headers:
        s.header(name, value)
    s.end_of_headers()
    s.body(body)
    progress = []
    res = s.end_of_message(lambda: progress.append(1))
    return s, res, progress


HAM_HEADERS = [("From", "Anna <anna@example.org>"), ("To", "chef@firma.de"), ("Subject", "Termin morgen"),
               ("Message-ID", "<m1@example.org>"), ("Date", "Mon, 30 Nov 2026 10:00:00 +0100")]
SPAM_HEADERS = [("From", "Shop <spam@bad.example>"), ("To", "chef@firma.de"), ("Subject", "Billig"),
                ("Message-ID", "<s1@bad.example>"), ("Date", "Mon, 30 Nov 2026 10:00:00 +0100")]


# --- config ----------------------------------------------------------------------------

def test_relay_config_loaded(rcfg):
    assert rcfg.relay.enabled and rcfg.relay.hostname == "mx.firma.de"
    smtp, imap = rcfg.domain("firma.de"), rcfg.domain("PRIVAT.de.")
    assert smtp.deliver_host == "mail.intern.lan" and smtp.deliver_port == 25
    assert imap.mailbox_for("ich@privat.de") == "test" and imap.mailbox_for("x@privat.de") == "test"


@pytest.mark.parametrize("extra,expected", [
    ("[domain:x.de]\ndelivery = imap\nmailbox_map = a@x.de -> fehlt\n", "Postfach 'fehlt' gibt es nicht"),
    ("[domain:y.de]\ndeliver_to = mx.firma.de\n", "Mailschleife"),
    ("[domain:z.de]\ndelivery = smtp\nrecipients = list\n", "recipient_list"),
    ("[domain:w.de]\ndeliver_to = a.b\non_suspect = reject\n", "on_suspect"),
    ("[domain:v.de]\ndelivery = imap\nmailbox_map = a@andere.de -> test\n", "gehört nicht zu v.de"),
])
def test_relay_config_errors(config_file, extra, expected):
    with pytest.raises(ConfigError) as exc:
        load_config(relay_config(config_file, "\n" + extra))
    assert any(expected in p for p in exc.value.problems), exc.value.problems


def test_relay_needs_hostname_and_domain(config_file):
    path = config_file("[relay]\nenabled = true\n")
    with pytest.raises(ConfigError) as exc:
        load_config(path)
    text = " ".join(exc.value.problems)
    assert "hostname" in text and "keine aktive [domain" in text


def test_schedule_parsing():
    assert parse_schedule("daily 08:00") == ("daily", None, 8, 0)
    assert parse_schedule("weekly fri 17:30") == ("weekly", 4, 17, 30)
    assert parse_schedule("off") == ("off", None, 0, 0)
    assert parse_schedule("daily 25:00") is None and parse_schedule("monthly 1") is None


# --- signature -----------------------------------------------------------------------------

def test_verdict_signature(tmp_path):
    key = sign.load_key(str(tmp_path / "x.db"))
    assert sign.load_key(str(tmp_path / "x.db")) == key  # stable
    value = sign.verdict_header(key, "spam", 9.5, "<a@b>")
    assert sign.parse_verdict_header(key, value, "<a@b>") == ("spam", 9.5)
    assert sign.parse_verdict_header(key, value, "<other@b>") is None
    assert sign.parse_verdict_header(key, value.replace("spam", "ham", 1), "<a@b>") is None
    assert sign.parse_verdict_header(b"x" * 32, value, "<a@b>") is None


# --- milter protocol -------------------------------------------------------------------------

class RecordingSession:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def rec(*args):
            self.calls.append((name, args))
        return rec

    def end_of_message(self, progress):
        progress()
        return Result(reply="discard", add_headers=[("X-Test", "1")], delete_rcpts=["b@x.de"],
                      delete_headers=[("X-Mailguard-Verdict", 1)])


def _packet(cmd: bytes, data: bytes = b"") -> bytes:
    return struct.pack("!I", len(data) + 1) + cmd + data


def _read(sock) -> tuple[bytes, bytes]:
    head = b""
    while len(head) < 4:
        head += sock.recv(4 - len(head))
    (n,) = struct.unpack("!I", head)
    data = b""
    while len(data) < n:
        data += sock.recv(n - len(data))
    return data[:1], data[1:]


def test_milter_protocol_roundtrip():
    a, b = socket.socketpair()
    session = RecordingSession()
    conn = milter.Connection(a, lambda: session)
    t = threading.Thread(target=conn.serve, daemon=True)
    t.start()
    b.sendall(_packet(b"O", struct.pack("!III", 6, 0x1FF, 0x1FFFFF)))
    cmd, data = _read(b)
    assert cmd == b"O"
    version, actions, proto = struct.unpack("!III", data)
    assert version == 6 and actions & milter.SMFIF_DELRCPT and proto == milter.SMFIP_NOUNKNOWN | milter.SMFIP_NR_UNKN
    b.sendall(_packet(b"D", b"C" + b"j\0mx\0{daemon_name}\0smtpd\0"))
    b.sendall(_packet(b"C", b"client.example\x004" + struct.pack("!H", 4711) + b"203.0.113.9\0"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"H", b"client.example\0"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"M", b"<a@sender.example>\0SIZE=100\0"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"R", b"<b@x.de>\0"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"L", b"Subject\0Hallo\0"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"N"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"B", b"body\r\n"))
    assert _read(b)[0] == b"c"
    b.sendall(_packet(b"E"))
    replies = [_read(b) for _ in range(5)]
    assert [r[0] for r in replies] == [b"p", b"m", b"h", b"-", b"d"]
    assert replies[1][1] == struct.pack("!I", 1) + b"X-Mailguard-Verdict\0\0"
    assert replies[3][1] == b"<b@x.de>\0"
    b.sendall(_packet(b"Q"))
    t.join(2)
    names = [c[0] for c in session.calls]
    assert names[:6] == ["macros", "connect", "helo", "mail_from", "rcpt", "header"]
    assert ("connect", ("client.example", "4", 4711, "203.0.113.9")) in session.calls
    assert ("mail_from", ("a@sender.example", ["SIZE=100"])) in session.calls


def test_milter_error_means_tempfail():
    a, b = socket.socketpair()

    class Broken(RecordingSession):
        def end_of_message(self, progress):
            raise RuntimeError("kaputt")

    conn = milter.Connection(a, Broken)
    threading.Thread(target=conn.serve, daemon=True).start()
    b.sendall(_packet(b"E"))
    assert _read(b)[0] == b"t"
    b.close()


# --- decisions -----------------------------------------------------------------------------------

def test_ham_is_delivered_with_signed_headers(runtime, rdb):
    rt = runtime()
    s, res, _ = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    assert res.reply == "continue" and not res.delete_rcpts
    headers = dict(res.add_headers)
    assert sign.parse_verdict_header(rt.key, headers["X-Mailguard-Verdict"], "<m1@example.org>")[0] == "ham"
    assert res.insert_headers[0][1] == "Authentication-Results"
    assert res.insert_headers[0][2].startswith("mx.firma.de;")
    row = rdb.messages(limit=1)[0]
    assert row["mailbox"] == "relay:firma.de" and row["source"] == "relay" and row["action"] == "deliver"
    assert row["client_ip"] == "198.51.100.7" and row["queue_id"] == "ABC123"


def test_raw_message_has_client_hop(runtime):
    rt = runtime()
    s, _, _ = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    s.mail_from("x@example.org", [])  # new transaction resets
    assert s.env.rcpts == [] and s.headers == []


def test_spam_goes_to_quarantine(runtime, rdb):
    rt = runtime()
    _, res, _ = run_session(rt, ["chef@firma.de"], SPAM_HEADERS, mail_from="spam@bad.example")
    assert res.reply == "discard"
    held = rdb.quarantine_list()
    assert len(held) == 1 and json.loads(held[0]["recipients"]) == ["chef@firma.de"]
    raw = Path(held[0]["path"]).read_bytes()
    assert b"Subject: Billig" in raw and not raw.startswith(b"Return-Path")
    assert oct(Path(held[0]["path"]).stat().st_mode & 0o777) == "0o600"
    assert rdb.messages(limit=1)[0]["action"].startswith("quarantine#")


def test_reject_only_if_all_recipients_want_it(runtime, rcfg, rdb):
    rcfg.domain("firma.de").on_spam = "reject"
    rt = runtime()
    _, res, _ = run_session(rt, ["chef@firma.de", "info@firma.de"], SPAM_HEADERS)
    assert res.reply == "replycode" and res.code.startswith("550 5.7.1")
    assert rdb.quarantine_list() == []
    # mixed: privat.de tags -> firma.de recipient is held instead, privat.de gets the mail
    _, res, _ = run_session(rt, ["chef@firma.de", "ich@privat.de"], SPAM_HEADERS)
    assert res.reply == "continue" and res.delete_rcpts == ["chef@firma.de"]
    assert dict(res.add_headers)["X-Spam-Flag"] == "YES"
    assert len(rdb.quarantine_list()) == 1


def test_dry_run_only_tags(runtime, rcfg, rdb):
    rcfg.domain("firma.de").dry_run = True
    rt = runtime()
    _, res, _ = run_session(rt, ["chef@firma.de"], SPAM_HEADERS)
    assert res.reply == "continue" and not res.delete_rcpts
    assert rdb.quarantine_list() == []
    row = rdb.messages(limit=1)[0]
    assert row["action"] == "dry-run:quarantine" and row["dry_run"] == 1


def test_foreign_mailguard_headers_are_removed(runtime):
    rt = runtime()
    headers = HAM_HEADERS + [("X-Mailguard-Verdict", "ham; score=0; sig=fake"),
                             ("Authentication-Results", "mx.firma.de; spf=pass"),
                             ("Authentication-Results", "other.example; spf=fail"),
                             ("X-Mailguard-Verdict", "ham")]
    _, res, _ = run_session(rt, ["chef@firma.de"], headers)
    assert ("X-Mailguard-Verdict", 2) in res.delete_headers and ("X-Mailguard-Verdict", 1) in res.delete_headers
    assert ("Authentication-Results", 1) in res.delete_headers
    assert ("Authentication-Results", 2) not in res.delete_headers
    order = [i for n, i in res.delete_headers if n == "X-Mailguard-Verdict"]
    assert order == [2, 1]  # highest index first


def test_authres_from_provider_is_not_trusted(runtime):
    rt = runtime()
    # the base config trusts mx.test.local in IMAP mode - in relay mode anyone could forge it
    headers = SPAM_HEADERS + [("Authentication-Results", "mx.test.local; spf=pass smtp.mailfrom=bad.example; "
                                                          "dkim=pass header.d=bad.example; dmarc=pass")]
    s, _, _ = run_session(rt, ["chef@firma.de"], headers)
    assert s._ctx.state.get("authres") is None


class SlowLLM:
    enabled = True

    def __init__(self, delay):
        self.delay = delay

    def classify(self, msg, reasons):
        time.sleep(self.delay)
        return LLMResult(classification="phishing", confidence=0.95, summary="x", indicators=[],
                         language_quality="gut"), ""


def test_time_budget_falls_back_to_stage1(runtime, rcfg):
    rcfg.relay.smtp_time_budget = 1
    rcfg.scoring.llm_scope = "all"
    rt = runtime(llm=SlowLLM(3))
    start = time.monotonic()
    s, res, progress = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    assert time.monotonic() - start < 2.5
    assert res.reply == "continue"
    assert progress, "progress keeps Postfix waiting"


def test_llm_within_budget_is_used(runtime, rcfg):
    rcfg.scoring.llm_scope = "all"
    rt = runtime(llm=SlowLLM(0))
    _, res, _ = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    assert res.reply == "replycode"  # phishing -> reject for firma.de


# --- quarantine ----------------------------------------------------------------------------------

def test_release_reinjects_and_learns(runtime, rdb):
    sink = SMTPSink()
    try:
        rt = runtime(reinject_port=sink.port)
        run_session(rt, ["chef@firma.de"], SPAM_HEADERS, mail_from="spam@bad.example")
        qid = rdb.quarantine_list()[0]["id"]
        rt.quarantine.release(qid)
        mail_from, rcpts, data = sink.messages[0]
        assert mail_from == "spam@bad.example" and rcpts == ["chef@firma.de"]
        assert b"X-Mailguard-Released:" in data
        value = [ln for ln in data.decode().splitlines() if ln.startswith("X-Mailguard-Verdict:")][0]
        assert sign.parse_verdict_header(rt.key, value.split(":", 1)[1].strip(), "<s1@bad.example>")[0] == "ham"
        row = rdb.quarantine_get(qid)
        assert row["state"] == "released" and not Path(row["path"]).exists()
        item = rt.services.learner.item("relay:firma.de", "<s1@bad.example>")
        assert item.state == "ham"
        with pytest.raises(ValueError):
            rt.quarantine.release(qid)
    finally:
        sink.close()


def test_delete_and_expiry(runtime, rdb):
    rt = runtime()
    run_session(rt, ["chef@firma.de"], SPAM_HEADERS)
    qid = rdb.quarantine_list()[0]["id"]
    rt.quarantine.delete(qid)
    assert rdb.quarantine_get(qid)["state"] == "deleted"
    run_session(rt, ["chef@firma.de"], SPAM_HEADERS[:3] + [("Message-ID", "<s2@bad.example>")])
    with rdb._lock, rdb.conn:
        rdb.conn.execute("UPDATE quarantine SET created_at='2000-01-01T00:00:00Z' WHERE state='held'")
    assert rt.quarantine.cleanup(30) == 1
    assert rdb.quarantine_list() == []


# --- report --------------------------------------------------------------------------------------

def test_report_schedule():
    now = datetime(2026, 11, 30, 9, 0)  # Monday
    assert report.is_due("daily 08:00", "", now)
    assert not report.is_due("daily 08:00", "2026-11-30T08:00:05", now)
    assert report.is_due("daily 08:00", "2026-11-29T08:00:05", now)
    assert not report.is_due("daily 10:00", "2026-11-29T10:00:05", now)
    assert report.last_slot("weekly fri 07:00", now) == datetime(2026, 11, 27, 7, 0)
    assert not report.is_due("off", "", now)


def test_report_per_recipient_and_admin(runtime, rcfg, rdb):
    sink = SMTPSink()
    try:
        rcfg.relay.report_to = ["recipients", "admin@firma.de"]
        rt = runtime(reinject_port=sink.port)
        run_session(rt, ["chef@firma.de"], SPAM_HEADERS)
        run_session(rt, ["info@firma.de"], SPAM_HEADERS[:2] + [("Subject", "Gewinn http://evil.example")])
        assert report.run_reports(rdb, rcfg, now=datetime(2026, 11, 30, 9, 0)) == 3
        by_rcpt = {r[1][0]: r[2].decode() for r in sink.messages}
        assert set(by_rcpt) == {"chef@firma.de", "info@firma.de", "admin@firma.de"}
        assert "hxxp://evil.example" in by_rcpt["info@firma.de"].replace("=\r\n", "")
        assert "/q/" in by_rcpt["chef@firma.de"]
        # nothing new -> no second report
        assert report.run_reports(rdb, rcfg, now=datetime(2026, 12, 1, 9, 0)) == 0
    finally:
        sink.close()


# --- LMTP / IMAP delivery ------------------------------------------------------------------------

class AppendIMAP:
    def __init__(self, store, fail=False):
        self.store, self.fail = store, fail
        self.store.setdefault("INBOX", [])

    def list_folders(self):
        return [((), b"/", n) for n in self.store]

    def namespace(self):
        raise Exception("no namespace")

    def create_folder(self, name):
        self.store[name] = []

    def subscribe_folder(self, name):
        pass

    def append(self, folder, raw, flags=(), msg_time=None):
        if self.fail:
            raise Exception("quota exceeded")
        self.store[folder].append((raw, list(flags)))

    def logout(self):
        pass


def lmtp_dialog(port, mail_from, rcpts, data: bytes) -> list[str]:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    f = s.makefile("rb")

    def line():
        return f.readline().decode().rstrip()

    def cmd(text):
        s.sendall(text.encode() + b"\r\n")
        out = [line()]
        while out[-1][3:4] == "-":
            out.append(line())
        return out[-1]

    assert line().startswith("220")
    cmd("LHLO mx")
    cmd(f"MAIL FROM:<{mail_from}>")
    replies = [cmd(f"RCPT TO:<{r}>") for r in rcpts]
    accepted = [r for r, rep in zip(rcpts, replies) if rep.startswith("250")]
    if accepted:
        assert cmd("DATA").startswith("354")
        s.sendall(data.replace(b"\r\n.", b"\r\n..") + b"\r\n.\r\n")
        replies += [line() for _ in accepted]
    cmd("QUIT")
    s.close()
    return replies


def test_lmtp_imap_delivery(runtime):
    rt = runtime()
    store: dict = {}
    delivery = ImapDelivery(lambda: rt, connect=lambda mb, timeout=60: AppendIMAP(store))
    srv = LMTPServer(("127.0.0.1", 0), delivery)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        spam = (f"X-Mailguard-Verdict: {sign.verdict_header(rt.key, 'spam', 12, '<s9@bad.example>')}\r\n"
                "Message-ID: <s9@bad.example>\r\nFrom: spam@bad.example\r\nSubject: x\r\n\r\n.dot line\r\n").encode()
        replies = lmtp_dialog(port, "spam@bad.example", ["ich@privat.de", "irgendwer@privat.de", "chef@firma.de"],
                              spam)
        assert replies[2].startswith("550")           # firma.de is delivered by SMTP, not here
        assert replies[3].startswith("250") and replies[4].startswith("250")
        assert len(store["Spam"]) == 1                 # both recipients map to the same mailbox: once
        raw, flags = store["Spam"][0]
        assert b"\r\n.dot line" in raw and "$MailguardSpam" in flags
        assert rt.services.learner.item("test", "<s9@bad.example>").folder == "Spam"
        # unsigned header -> treated as ham, INBOX
        lmtp_dialog(port, "a@example.org", ["ich@privat.de"],
                    b"X-Mailguard-Verdict: spam; score=12; sig=falsch\r\nSubject: y\r\n\r\nhi\r\n")
        assert len(store["INBOX"]) == 1 and store["INBOX"][0][1] == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_lmtp_imap_failure_is_temporary(runtime):
    rt = runtime()
    delivery = ImapDelivery(lambda: rt, connect=lambda mb, timeout=60: AppendIMAP({}, fail=True))
    srv = LMTPServer(("127.0.0.1", 0), delivery)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        replies = lmtp_dialog(srv.server_address[1], "a@example.org", ["ich@privat.de"], b"Subject: z\r\n\r\nx\r\n")
        assert replies[-1].startswith("451")
    finally:
        srv.shutdown()
        srv.server_close()


def test_target_folder_rules(rcfg):
    mb, dom = rcfg.mailbox("test"), rcfg.domain("privat.de")
    assert target_folder(mb, dom, "spam") == "Spam"
    assert target_folder(mb, dom, "phishing") == ""  # quarantine: never reaches the mailbox normally
    dom.on_phishing = "tag"
    assert target_folder(mb, dom, "phishing") == "Phishing"
    assert target_folder(mb, dom, "ham") == ""
    dom.dry_run = True
    assert target_folder(mb, dom, "spam") == ""


# --- Postfix -------------------------------------------------------------------------------------

def test_postfix_render(rcfg):
    plan = postfix.render(rcfg, "/etc/postfix", tls=("/c.pem", "/k.pem"))
    assert "firma.de\tsmtp:[mail.intern.lan]:25" in plan.maps["transport"]
    assert "privat.de\tlmtp:inet:127.0.0.1:10024" in plan.maps["transport"]
    rec = plan.maps["relay_recipients"]
    assert "chef@firma.de\tOK" in rec and "@privat.de\tOK" in rec and "\n@firma.de" not in rec
    assert plan.main["smtpd_milters"] == "inet:127.0.0.1:10030"
    assert plan.main["myhostname"] == "mx.firma.de" and plan.main["milter_default_action"] == "tempfail"
    assert plan.master["smtp/inet"].endswith("postscreen")
    assert "-o smtpd_milters=" in plan.master["127.0.0.1:10025/inet"]
    rcfg.relay.enabled = False
    plan = postfix.render(rcfg, "/etc/postfix", tls=("", ""))
    assert plan.main["inet_interfaces"] == "loopback-only" and plan.main["smtpd_milters"] == ""


def test_postfix_verify_and_sasl(config_file):
    cfg = load_config(relay_config(config_file, base_extra="""
[checks]
[relay]
enabled = true
hostname = mx.firma.de
port = 2525
postscreen = false
[domain:firma.de]
deliver_to = [smtp.provider.example]:587
deliver_tls = encrypt
deliver_username = relay@firma.de
deliver_password = pw
"""))
    plan = postfix.render(cfg, "/etc/postfix", tls=("", ""))
    assert "firma.de\treject_unverified_recipient" in plan.maps["recipient_access"]
    assert "[smtp.provider.example]:587\tencrypt" in plan.maps["tls_policy"]
    assert "relay@firma.de:pw" in plan.maps["sasl_passwd"] and "sasl_passwd" in plan.secret_maps
    assert "2525/inet" in plan.master and "smtp/inet" in plan.master_remove


def test_postfix_apply_is_idempotent(rcfg, tmp_path):
    calls = []
    state: dict = {}

    class R:
        def __init__(self, out="", rc=0):
            self.stdout, self.stderr, self.returncode = out, "", rc

    def fake_run(args, **kw):
        calls.append(args)
        if args[0] == "postmap":
            Path(args[1].split(":", 1)[1] + ".db").write_text("db")
            return R()
        if args[0] == "postconf" and "-h" in args:
            keys = args[args.index("-h") + 1:]
            return R("\n".join(state.get(k, "") for k in keys) + "\n")
        if args[0] == "postconf" and "-e" in args:
            for kv in args[args.index("-e") + 1:]:
                k, v = kv.split("=", 1)
                state[k] = v
            return R()
        if args[0] == "postconf" and "-Me" in args:
            k, v = args[-1].split("=", 1)
            state["M:" + k] = v
            return R()
        if args[0] == "postconf" and "-M" in args:
            return R(state.get("M:" + args[-1], ""))
        if args[0] == "postconf" and "-F" in args:
            return R("smtp/inet/chroot = n\n")
        return R()

    changes = postfix.apply(rcfg, str(tmp_path), run=fake_run, reload=False)
    assert any("main.cf" in c for c in changes)
    assert (tmp_path / "mailguard" / "transport").exists()
    assert oct((tmp_path / "mailguard" / "sasl_passwd").stat().st_mode & 0o777) == "0o600"
    assert postfix.apply(rcfg, str(tmp_path), run=fake_run, reload=False) == []


def test_restart_postfix_full_restart_for_listener_changes(monkeypatch):
    class R:
        def __init__(self, out=""):
            self.stdout, self.stderr, self.returncode = out, "", 0

    calls = []

    def fake_run(args, **kw):
        calls.append(args)
        return R("active\n" if args[:2] == ["systemctl", "is-active"] else "")

    monkeypatch.setattr(postfix, "_has_systemd", lambda: True)
    postfix.restart_postfix(fake_run)
    assert ["systemctl", "reload", "postfix"] in calls
    calls.clear()
    # inet_interfaces only changes on restart – a reload would keep listening on 127.0.0.1
    postfix.restart_postfix(fake_run, full=True)
    assert ["systemctl", "restart", "postfix"] in calls and ["systemctl", "reload", "postfix"] not in calls


# --- IMAP worker: relayed mail is not evaluated twice ---------------------------------------------

def test_collector_skips_relayed_mail(rcfg, rdb, dns):
    import threading as th

    from mailguard.collector import MailboxWorker
    from test_collector import FakeIMAP
    key = sign.load_key(rcfg.general.database)
    services = Services(rcfg, rdb, dns, LLMGate(rcfg.llm, None, rdb))
    mb = rcfg.mailbox("test")
    w = MailboxWorker(mb, services, th.Event())
    w.client = FakeIMAP()
    w.caps = set(w.client.capabilities())
    raw = (f"X-Mailguard-Verdict: {sign.verdict_header(key, 'ham', 1, '<r1@x>')}\r\nMessage-ID: <r1@x>\r\n"
           "From: spam@bad.example\r\nSubject: hi\r\n\r\nx\r\n").encode()
    uid = w.client.deliver("INBOX", raw)
    w.client.select_folder("INBOX")
    w.handle_message("INBOX", 1, uid, raw)
    assert rdb.messages(limit=5) == []      # trusted: no second evaluation (would be blocklisted spam)
    forged = raw.replace(b"sig=", b"sig=0")
    uid = w.client.deliver("INBOX", forged)
    w.handle_message("INBOX", 1, uid, forged)
    assert rdb.messages(limit=5)[0]["verdict"] == "spam"


# --- diagnostics: listener, Spamhaus resolver, blocklist hints ------------------------------------

def _relay_cfg(enabled=True, port=25, dns_servers=()):
    from types import SimpleNamespace
    return SimpleNamespace(relay=SimpleNamespace(enabled=enabled, port=port),
                           general=SimpleNamespace(dns_servers=list(dns_servers)))


def test_check_listener_detects_loopback_only():
    from mailguard.relay.diagnose import check_listener
    only_local = check_listener(_relay_cfg(), lan_ip=lambda: "192.168.1.5",
                                can_connect=lambda h, p: h == "127.0.0.1")
    assert only_local[0].ok is False and "systemctl restart postfix" in only_local[0].text
    good = check_listener(_relay_cfg(), lan_ip=lambda: "192.168.1.5", can_connect=lambda h, p: True)
    assert good[0].ok is True
    down = check_listener(_relay_cfg(), lan_ip=lambda: "192.168.1.5", can_connect=lambda h, p: False)
    assert down[0].ok is False and "läuft Postfix" in down[0].text
    assert check_listener(_relay_cfg(enabled=False))[0].ok is None


def test_blocklist_hint_on_spamhaus_reject():
    from mailguard.relay.diagnose import _blocklist_hint
    hint = _blocklist_hint("5.7.1 Client host 24.134.221.253 blocked using ZEN - see https://www.spamhaus.org/query",
                           "isp-mail01.example")
    assert hint is not None and hint.ok is None and "check.spamhaus.org" in hint.text and "587" in hint.text
    assert _blocklist_hint("5.1.1 <x@y.de>: Recipient address rejected: User unknown", "mx") is None


def test_spamhaus_status_interprets_answers(monkeypatch):
    import dns.resolver as dr

    from mailguard.relay import resolver

    def fake(answers):
        class Res:
            def __init__(self, configure=True):
                self.nameservers, self.lifetime = [], 0

            def resolve(self, name, rtype):
                if isinstance(answers, Exception):
                    raise answers
                return answers
        monkeypatch.setattr(resolver.dns.resolver, "Resolver", Res)

    fake(["127.0.0.2", "127.0.0.10", "127.0.0.4"])
    assert resolver.spamhaus_status()[0] is True
    fake(["127.255.255.254"])
    assert resolver.spamhaus_status()[0] is False
    fake(dr.NoNameservers())
    assert resolver.spamhaus_status()[0] is None


def test_setup_local_resolver_switches_only_when_unbound_works(tmp_path, monkeypatch):
    from mailguard.relay import resolver
    monkeypatch.setattr(resolver.shutil, "which", lambda name: "/usr/sbin/unbound")
    conf = tmp_path / "resolv.conf"
    conf.write_text("search lan\nnameserver 192.168.1.1\n")
    pve = tmp_path / ".pve-ignore.resolv.conf"
    calls = []

    class R:
        returncode, stdout, stderr = 0, "", ""

    def run(args, **kw):
        calls.append(args)
        return R()

    # unbound does not work: nothing is changed
    res = resolver.setup_local_resolver(run, str(conf), str(pve), status=lambda ns=None: (False, "kaputt"), wait=0)
    assert res[0].ok is False and conf.read_text() == "search lan\nnameserver 192.168.1.1\n" and not pve.exists()

    # unbound works: resolv.conf points to it, search line kept, backup + Proxmox marker written
    res = resolver.setup_local_resolver(run, str(conf), str(pve), status=lambda ns=None: (True, "ok"), wait=0)
    assert all(f.ok for f in res)
    text = conf.read_text()
    assert "nameserver 127.0.0.1" in text and "search lan" in text and "192.168.1.1" not in text
    assert (tmp_path / "resolv.conf.mailguard-bak").read_text().endswith("nameserver 192.168.1.1\n")
    assert pve.exists() and ["systemctl", "try-restart", "postfix"] in calls

    # second run: already set up, nothing to do
    calls.clear()
    res = resolver.setup_local_resolver(run, str(conf), str(pve), status=lambda ns=None: (True, "ok"), wait=0)
    assert res[0].ok is True and calls == []


def test_resolv_conf_guard_repairs_dhcp_overwrite(tmp_path, monkeypatch):
    """A DHCP client put the router back into resolv.conf: the guard restores 127.0.0.1 and
    silences dhclient/dhcpcd – without installing or restarting anything."""
    from mailguard.relay import resolver
    monkeypatch.setattr(resolver.shutil, "which", lambda name: "/usr/sbin/unbound")
    (tmp_path / "dhcp").mkdir()
    (tmp_path / "dhcpcd.conf").write_text("hostname\noption rapid_commit\n")
    conf = tmp_path / "resolv.conf"
    conf.write_text("nameserver 192.168.1.1\n")
    calls = []

    class R:
        returncode, stdout, stderr = 0, "", ""

    def run(args, **kw):
        calls.append(args)
        return R()

    ok = lambda ns=None: (True, "ok")  # noqa: E731
    resolver.setup_local_resolver(run, str(conf), str(tmp_path / "pve"), status=ok, wait=0)
    hook = tmp_path / resolver.DHCLIENT_HOOK
    assert "make_resolv_conf() { :; }" in hook.read_text()
    assert (tmp_path / "dhcpcd.conf").read_text().count("nohook resolv.conf") == 1
    # later the router sneaks back in (e.g. a DHCP renewal) – the guard runs
    conf.write_text("domain lan\nnameserver 192.168.111.254\n")
    calls.clear()
    res = resolver.setup_local_resolver(run, str(conf), str(tmp_path / "pve"), status=ok, wait=0, install=False)
    assert conf.read_text().splitlines()[1:] == ["nameserver 127.0.0.1", "domain lan"]
    assert any("von außen überschrieben" in f.text and "192.168.111.254" in f.text for f in res)
    assert calls == [["systemctl", "try-restart", "postfix"]]    # no apt-get, no unbound restart
    assert (tmp_path / "dhcpcd.conf").read_text().count("nohook resolv.conf") == 1    # idempotent
    # guard without unbound: leaves everything alone
    monkeypatch.setattr(resolver.shutil, "which", lambda name: None)
    conf.write_text("nameserver 192.168.111.254\n")
    res = resolver.setup_local_resolver(run, str(conf), str(tmp_path / "pve"), status=ok, wait=0, install=False)
    assert conf.read_text() == "nameserver 192.168.111.254\n" and res[0].ok is None


# --- learning by forwarding (spam@ / kein-spam@<hostname>) ----------------------------------------

def _attached(original_headers, body=b"Hallo\r\n") -> tuple[list, bytes]:
    """Headers and body of a forward with the original as message/rfc822 attachment."""
    inner = "\r\n".join(f"{k}: {v}" for k, v in original_headers).encode() + b"\r\n\r\n" + body
    boundary = "XYZ"
    headers = [("From", "Chef <chef@firma.de>"), ("To", "spam@mx.firma.de"), ("Subject", "WG: Billig"),
               ("Message-ID", "<fwd1@firma.de>"), ("MIME-Version", "1.0"),
               ("Content-Type", f'multipart/mixed; boundary="{boundary}"')]
    out = (f"--{boundary}\r\nContent-Type: text/plain\r\n\r\nSiehe Anhang\r\n--{boundary}\r\n"
           "Content-Type: message/rfc822\r\n\r\n").encode() + inner + f"\r\n--{boundary}--\r\n".encode()
    return headers, out


@pytest.fixture
def trusted_forwarder(monkeypatch):
    from mailguard.relay import learnmail
    monkeypatch.setattr(learnmail, "sender_allowed", lambda *a, **k: (True, "DMARC pass"))


def test_learn_addresses_in_postfix_maps(rcfg):
    assert rcfg.relay.learn_addresses() == {"spam@mx.firma.de": "spam", "kein-spam@mx.firma.de": "ham"}
    plan = postfix.render(rcfg, "/etc/postfix", tls=("", ""))
    assert "mx.firma.de\tOK" in plan.maps["relay_domains"]
    assert "mx.firma.de\tdiscard:" in plan.maps["transport"]
    assert "spam@mx.firma.de\tOK" in plan.maps["relay_recipients"]
    assert "kein-spam@mx.firma.de\tOK" in plan.maps["relay_recipients"]


def test_learn_addresses_can_be_switched_off(config_file):
    cfg = load_config(relay_config(config_file, base_extra=RELAY.replace(
        "web_url = http://192.168.1.50:8080", "web_url =\nlearn_spam_address =\nlearn_ham_address =")))
    assert cfg.relay.learn_addresses() == {}
    assert "discard:" not in postfix.render(cfg, "/etc/postfix", tls=("", "")).maps["transport"]


def test_learn_address_validation(config_file):
    with pytest.raises(ConfigError, match="learn_spam_address"):
        load_config(relay_config(config_file, base_extra=RELAY.replace(
            "web_url = http://192.168.1.50:8080", "learn_spam_address = spam@x.de")))


def test_sender_allowed_needs_own_domain_and_authentication(rcfg):
    from types import SimpleNamespace

    from mailguard.relay.learnmail import sender_allowed
    domains = [d.name for d in rcfg.domains]
    own = SimpleNamespace(from_addr="chef@firma.de", from_domain="firma.de")
    assert sender_allowed(rcfg.relay, domains, own, "", {"dmarc": {"result": "pass"}})[0]
    assert sender_allowed(rcfg.relay, domains, own, "", {"spf": {"result": "pass", "domain": "firma.de"}})[0]
    assert sender_allowed(rcfg.relay, domains, own, "", {"dkim": [{"result": "pass", "domain": "firma.de"}]})[0]
    assert not sender_allowed(rcfg.relay, domains, own, "", {})[0]                      # not authenticated
    assert not sender_allowed(rcfg.relay, domains, own, "", {"dmarc": {"result": "fail"},
                                                             "spf": {"result": "pass", "domain": "firma.de"}})[0]
    assert not sender_allowed(rcfg.relay, domains, own, "",                              # SPF of another domain
                              {"spf": {"result": "pass", "domain": "evil.example"}})[0]
    stranger = SimpleNamespace(from_addr="x@evil.example", from_domain="evil.example")
    assert not sender_allowed(rcfg.relay, domains, stranger, "", {"dmarc": {"result": "pass"}})[0]
    rcfg.relay.learn_senders = ["ich@gmail.com"]
    me = SimpleNamespace(from_addr="ich@gmail.com", from_domain="gmail.com")
    other_gmail = SimpleNamespace(from_addr="du@gmail.com", from_domain="gmail.com")
    assert sender_allowed(rcfg.relay, domains, me, "", {"dmarc": {"result": "pass"}})[0]
    assert not sender_allowed(rcfg.relay, domains, other_gmail, "", {"dmarc": {"result": "pass"}})[0]


def test_find_original_inline_forward():
    from mailguard.message import parse_message
    from mailguard.relay.learnmail import find_original
    raw = ("From: chef@firma.de\r\nTo: spam@mx.firma.de\r\nSubject: WG: Billig\r\n\r\nGuck mal\r\n\r\n"
           "Anfang der weitergeleiteten Nachricht:\r\n\r\nVon: Shop <spam@bad.example>\r\n"
           "Betreff: Billig\r\nDatum: 30. November 2026\r\nAn: chef@firma.de\r\n\r\nKaufen!\r\n").encode()
    orig = find_original(parse_message(raw))
    assert orig.msg is None and orig.from_addr == "spam@bad.example" and orig.subject == "Billig"


def test_forward_as_attachment_relabels_original(runtime, rdb, trusted_forwarder):
    from mailguard.learning import Learner
    rt = runtime()
    run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    learner = Learner(rdb)
    assert learner.item("relay:firma.de", "<m1@example.org>").state == "open"   # delivered mails are remembered
    headers, body = _attached(HAM_HEADERS)
    s, res, _ = run_session(rt, ["spam@mx.firma.de"], headers, body=body, mail_from="chef@firma.de",
                            ip="91.198.157.92")
    assert res.reply == "discard"
    item = learner.item("relay:firma.de", "<m1@example.org>")
    assert item.state == "spam" and item.trained == "spam"
    assert learner.reputation("anna@example.org")[0] > 0
    assert len(rdb.messages(limit=10)) == 1          # the learn mail is no decision of its own


def test_several_mails_attached_to_one_forward(runtime, rdb, trusted_forwarder, caplog):
    from mailguard.learning import Learner
    rt = runtime()
    second = [("From", "Bob <bob@example.net>"), ("To", "chef@firma.de"), ("Subject", "Angebot"),
              ("Message-ID", "<m2@example.net>"), ("Date", "Mon, 30 Nov 2026 11:00:00 +0100")]
    run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    run_session(rt, ["chef@firma.de"], second)
    # a third attachment that itself carries a forwarded mail: only the outer one counts
    nested_h, nested_b = _attached(SPAM_HEADERS)
    nested_h = [(k, v.replace("XYZ", "INNER")) for k, v in nested_h]
    nested_b = nested_b.replace(b"XYZ", b"INNER")
    third = "\r\n".join(f"{k}: {v}" for k, v in [("From", "Carl <carl@example.com>"), ("Subject", "Fwd"),
                                                   ("Message-ID", "<m3@example.com>")] + nested_h[4:]).encode()
    parts = [("\r\n".join(f"{k}: {v}" for k, v in h).encode() + b"\r\n\r\nHallo\r\n")
             for h in (HAM_HEADERS, second)] + [third + b"\r\n\r\n" + nested_b]
    body = b"--XYZ\r\nContent-Type: text/plain\r\n\r\nSiehe Anhang\r\n" + b"".join(
        b"--XYZ\r\nContent-Type: message/rfc822\r\n\r\n" + p + b"\r\n" for p in parts) + b"--XYZ--\r\n"
    headers, _ = _attached(HAM_HEADERS)
    with caplog.at_level("INFO", logger="mailguard.relay"):
        _, res, _ = run_session(rt, ["spam@mx.firma.de"], headers, body=body, mail_from="chef@firma.de")
    assert res.reply == "discard"
    learner = Learner(rdb)
    assert learner.item("relay:firma.de", "<m1@example.org>").state == "spam"
    assert learner.item("relay:firma.de", "<m2@example.net>").state == "spam"
    line = [r.getMessage() for r in caplog.records if "Lern-Mail" in r.getMessage()][-1]
    assert "3 von 3 Mails" in line and "spam@bad.example" not in line


def test_inline_forward_matches_by_sender_and_subject(runtime, rdb, trusted_forwarder):
    from mailguard.learning import Learner
    rt = runtime()
    run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    body = (b"Das ist kein Spam\r\n\r\n---------- Forwarded message ---------\r\n"
            b"From: Anna <anna@example.org>\r\nDate: Mon, 30 Nov 2026\r\nSubject: Termin morgen\r\n"
            b"To: chef@firma.de\r\n\r\nHallo\r\n")
    headers = [("From", "chef@firma.de"), ("To", "kein-spam@mx.firma.de"), ("Subject", "Fwd: Termin morgen"),
               ("Message-ID", "<fwd2@firma.de>")]
    _, res, _ = run_session(rt, ["kein-spam@mx.firma.de"], headers, body=body, mail_from="chef@firma.de")
    assert res.reply == "discard"
    assert Learner(rdb).item("relay:firma.de", "<m1@example.org>").state == "ham"
    assert Learner(rdb).reputation("anna@example.org")[0] < 0


def test_unauthenticated_learn_mail_is_ignored(runtime, rdb):
    from mailguard.learning import Learner
    rt = runtime()
    run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    headers, body = _attached(HAM_HEADERS)
    _, res, _ = run_session(rt, ["spam@mx.firma.de"], headers, body=body, mail_from="chef@firma.de")
    assert res.reply == "discard"                     # never delivered, but …
    assert Learner(rdb).item("relay:firma.de", "<m1@example.org>").state == "open"   # … nothing learned


def test_learn_address_among_normal_recipients(runtime, rdb, trusted_forwarder):
    rt = runtime()
    _, res, _ = run_session(rt, ["chef@firma.de", "spam@mx.firma.de"], HAM_HEADERS)
    assert res.reply == "continue" and res.delete_rcpts == ["spam@mx.firma.de"]


def test_dashboard_learn_buttons(config_file, tmp_path):
    from mailguard.learning import Learner
    from mailguard.webui import WebApp, hash_password
    path = relay_config(config_file)
    text = Path(path).read_text(encoding="utf-8") + f"\n[web]\npassword_hash = {hash_password('richtig-geheim')}\n"
    Path(path).write_text(text, encoding="utf-8")
    app = WebApp(path, str(tmp_path / "e.env"))
    try:
        db = app.db()
        db.record_relay(domain="firma.de", queue_id="Q1", message_id="<m9@x>", from_addr="werbung@shop.example",
                        from_domain="shop.example", subject="Angebot", score=1.0, verdict="ham", llm_used=False,
                        llm_class=None, llm_conf=None, reasons=[], action="deliver", dry_run=False,
                        client_ip="1.2.3.4", envelope_from="werbung@shop.example", recipients=["chef@firma.de"])
        learner = Learner(db)
        learner.remember("relay:firma.de", "<m9@x>", "werbung@shop.example", "ham", "delivered", [1, 2, 3], "ham")
        r = app.handle("POST", "/login", {}, {"password": "richtig-geheim"}, None, "10.0.0.1")
        token = r.headers["Set-Cookie"].split("mg_session=")[1].split(";")[0]
        csrf = app.sessions[token]["csrf"]
        page = app.handle("GET", "/messages", {}, {}, token, "10.0.0.1").body
        row_id = db.messages(limit=1)[0]["id"]
        assert f"/messages/{row_id}/learn" in page and "Kein Spam" in page
        r = app.handle("POST", f"/messages/{row_id}/learn", {}, {"csrf": csrf, "label": "spam", "back": "/messages"},
                       token, "10.0.0.1")
        assert r.status == 303 and r.headers["Location"] == "/messages"
        item = learner.item("relay:firma.de", "<m9@x>")
        assert item.state == "spam" and item.trained == "spam"
        assert "gelernt: Spam" in app.handle("GET", "/messages", {}, {}, token, "10.0.0.1").body
        # foreign redirect targets are not followed
        r = app.handle("POST", f"/messages/{row_id}/learn", {}, {"csrf": csrf, "label": "ham",
                                                                 "back": "//evil.example"}, token, "10.0.0.1")
        assert r.headers["Location"] == "/messages"
    finally:
        app.close()


class BrokenLLM:
    enabled = True

    def classify(self, msg, reasons):
        return None, "KI-Fehler: down"


def test_llm_required_defers_with_451(runtime, rcfg, rdb):
    rcfg.scoring.llm_scope = "not_spam"
    rcfg.scoring.llm_required = True
    rt = runtime(llm=BrokenLLM())
    _, res, _ = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    assert res.reply == "replycode" and res.code.startswith("451 4.7.1")
    assert rdb.messages(limit=5) == []  # retries must not pile up as decisions


def test_llm_required_time_budget_defers(runtime, rcfg):
    rcfg.relay.smtp_time_budget = 1
    rcfg.scoring.llm_scope = "not_spam"
    rcfg.scoring.llm_required = True
    rt = runtime(llm=SlowLLM(3))
    _, res, _ = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    assert res.reply == "replycode" and res.code.startswith("451")


def test_llm_required_dry_run_still_delivers(runtime, rcfg, rdb):
    rcfg.scoring.llm_scope = "not_spam"
    rcfg.scoring.llm_required = True
    rcfg.domain("firma.de").dry_run = True
    rt = runtime(llm=BrokenLLM())
    _, res, _ = run_session(rt, ["chef@firma.de"], HAM_HEADERS)
    assert res.reply == "continue"
    assert "Dry-Run: trotzdem zugestellt" in str(rdb.messages(limit=1)[0]["reasons"])
