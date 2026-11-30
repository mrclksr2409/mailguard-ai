"""LMTP server for ``delivery = imap``: Postfix hands filtered mail to
127.0.0.1:<lmtp_port>, mailguard puts it into the mapped mailbox via IMAP APPEND.

Why IMAP instead of forwarding by SMTP: a provider receiving forwarded mail
from this server sees our IP, so SPF fails and DMARC may reject the mail.
APPEND puts it straight into the mailbox - no second filter, no SPF problem.

The folder follows the signed X-Mailguard-Verdict header and the domain's
settings (``tag`` -> spam/phishing/suspect folder of the mailbox). Errors are
answered with 4xx so Postfix keeps the mail queued and retries.
"""

from __future__ import annotations

import logging
import socketserver
from typing import Callable

from mailguard import actions
from mailguard.engine import HAM, PHISHING, SPAM, SUSPECT
from mailguard.message import parse_message
from mailguard.relay import sign

log = logging.getLogger("mailguard.relay.lmtp")

MAX_SIZE = 200 * 1024 * 1024


class DeliveryError(Exception):
    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"{code} {text}")


def target_folder(mb, dom, category: str) -> str:
    """Folder for a delivered mail; empty = first watched folder (normally INBOX)."""
    if dom is None or dom.dry_run or category == HAM:
        return ""
    if category == SUSPECT and dom.on_suspect == "tag":
        return mb.suspect_folder if mb.move_suspect else ""
    if category == SPAM and dom.on_spam == "tag":
        return mb.spam_folder
    if category == PHISHING and dom.on_phishing == "tag":
        return mb.phishing_folder or mb.spam_folder
    return ""


class ImapDelivery:
    """Delivers one message into IMAP mailboxes. ``connect`` is mailguard.collector.connect."""

    def __init__(self, runtime_getter: Callable, connect: Callable | None = None):
        self.runtime_getter = runtime_getter
        if connect is None:
            from mailguard.collector import connect as connect
        self.connect = connect

    def mailbox_for(self, rcpt: str):
        cfg = self.runtime_getter().config
        domain = rcpt.rsplit("@", 1)[-1].lower()
        dom = cfg.domain(domain)
        if dom is None or dom.delivery != "imap":
            return None, None
        name = dom.mailbox_for(rcpt)
        if not name:
            return dom, None
        try:
            return dom, cfg.mailbox(name)
        except KeyError:
            return dom, None

    def deliver(self, raw: bytes, mailbox_name: str, rcpts: list[str]) -> str:
        rt = self.runtime_getter()
        cfg = rt.config
        mb = cfg.mailbox(mailbox_name)
        dom = cfg.domain(rcpts[0].rsplit("@", 1)[-1])
        msg = parse_message(raw)
        verified = sign.verified_verdict(rt.key, msg)
        category, score = verified if verified else (HAM, 0.0)
        folder = target_folder(mb, dom, category)
        try:
            client = self.connect(mb, timeout=60)
        except Exception as exc:
            raise DeliveryError("451", f"4.4.1 IMAP-Login bei {mb.host} fehlgeschlagen: {exc}")
        try:
            cache = actions.FolderCache()
            wanted = folder or mb.watch_folders[0]
            try:
                real = cache.ensure(client, wanted)
            except Exception as exc:
                log.warning("Ordner %s in %s nicht verfügbar (%s) – lege in %s ab", wanted, mb.name, exc,
                            mb.watch_folders[0])
                real, folder = cache.ensure(client, mb.watch_folders[0]), ""
            flags = []
            if category != HAM and mb.set_flags and not (dom and dom.dry_run):
                flags = [actions.KEYWORDS[category], f"$MailguardScore_{min(max(0, int(round(score))), 99)}"]
            try:
                client.append(real, raw, flags=flags, msg_time=None)
            except Exception as exc:
                if not flags:
                    raise
                log.debug("APPEND mit Keywords abgelehnt (%s) – ohne Keywords", exc)
                client.append(real, raw, flags=[], msg_time=None)
        except DeliveryError:
            raise
        except Exception as exc:
            raise DeliveryError("451", f"4.3.0 IMAP-Ablage in {mb.name} fehlgeschlagen: {exc}")
        finally:
            try:
                client.logout()
            except Exception:
                pass
        if folder:
            self._remember(rt, mb, msg, category, folder)
        log.info("Zugestellt per IMAP: %s → Postfach %s, Ordner %s", ", ".join(rcpts), mb.name, real)
        return real

    def _remember(self, rt, mb, msg, category: str, folder: str) -> None:
        """Mail filed into a spam folder: the IMAP worker of this mailbox learns if the user rescues it."""
        learner = rt.services.learner
        if learner is None or not mb.learn:
            return
        try:
            from mailguard.learning import tokenize
            learner.remember(mb.name, msg.message_id, msg.from_addr, category, folder,
                             learner.hash_tokens(tokenize(msg)), None)
        except Exception as exc:
            log.debug("Merken für das Lernen fehlgeschlagen: %s", exc)


class LMTPHandler(socketserver.StreamRequestHandler):
    """RFC 2033, just enough for Postfix' lmtp client."""

    server: "LMTPServer"

    def reply(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode("utf-8", "replace"))
        self.wfile.flush()

    def readline(self) -> str | None:
        raw = self.rfile.readline(65536)
        if not raw:
            return None
        return raw.decode("utf-8", "surrogateescape").rstrip("\r\n")

    def handle(self) -> None:
        self.request.settimeout(600)
        hostname = self.server.hostname
        self.reply(f"220 {hostname} LMTP mailguard")
        mail_from: str | None = None
        rcpts: list[tuple[str, str]] = []  # (address, mailbox)
        while True:
            line = self.readline()
            if line is None:
                return
            verb = line.split(" ", 1)[0].upper()
            arg = line[len(verb):].strip()
            if verb == "LHLO":
                self.reply(f"250-{hostname}\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250 SIZE {MAX_SIZE}")
            elif verb == "MAIL":
                mail_from, rcpts = _addr(arg), []
                self.reply("250 2.1.0 OK")
            elif verb == "RCPT":
                if mail_from is None:
                    self.reply("503 5.5.1 MAIL first")
                    continue
                rcpt = _addr(arg)
                try:
                    dom, mb = self.server.delivery.mailbox_for(rcpt)
                except Exception as exc:
                    self.reply(f"451 4.3.0 {exc}")
                    continue
                if mb is None:
                    self.reply(f"550 5.1.1 <{rcpt}> kein Postfach zugeordnet")
                    continue
                rcpts.append((rcpt, mb.name))
                self.reply("250 2.1.5 OK")
            elif verb == "DATA":
                if not rcpts:
                    self.reply("503 5.5.1 RCPT first")
                    continue
                self.reply("354 Start mail input; end with <CRLF>.<CRLF>")
                data = self._read_data()
                if data is None:
                    return
                for status in self._deliver(data, rcpts):
                    self.reply(status)
                mail_from, rcpts = None, []
            elif verb == "RSET":
                mail_from, rcpts = None, []
                self.reply("250 2.0.0 OK")
            elif verb == "NOOP":
                self.reply("250 2.0.0 OK")
            elif verb == "QUIT":
                self.reply("221 2.0.0 Bye")
                return
            else:
                self.reply("502 5.5.2 Befehl nicht unterstützt")

    def _read_data(self) -> bytes | None:
        chunks: list[bytes] = []
        size = 0
        while True:
            raw = self.rfile.readline(1 << 20)
            if not raw:
                return None
            if raw in (b".\r\n", b".\n"):
                break
            if raw.startswith(b".."):
                raw = raw[1:]
            size += len(raw)
            if size <= MAX_SIZE:
                chunks.append(raw)
        return b"".join(chunks)

    def _deliver(self, data: bytes, rcpts: list[tuple[str, str]]) -> list[str]:
        """One status line per recipient (LMTP), each mailbox gets the mail once."""
        by_mailbox: dict[str, list[str]] = {}
        for addr, mbname in rcpts:
            by_mailbox.setdefault(mbname, []).append(addr)
        status: dict[str, str] = {}
        for mbname, addrs in by_mailbox.items():
            try:
                folder = self.server.delivery.deliver(data, mbname, addrs)
                line = f"250 2.0.0 in {mbname}/{folder} abgelegt"
            except DeliveryError as exc:
                log.warning("Zustellung an %s fehlgeschlagen: %s", ", ".join(addrs), exc)
                line = f"{exc.code} {exc.text}"
            except Exception as exc:
                log.exception("Zustellung an %s fehlgeschlagen", ", ".join(addrs))
                line = f"451 4.3.0 {exc}"
            for a in addrs:
                status[a] = line.replace("\r", " ").replace("\n", " ")[:400]
        return [status[a] for a, _ in rcpts]


def _addr(arg: str) -> str:
    # "FROM:<a@b> SIZE=123" / "TO:<a@b>"
    _, _, rest = arg.partition(":")
    rest = rest.strip()
    if rest.startswith("<"):
        return rest[1:rest.find(">")] if ">" in rest else rest[1:]
    return rest.split(" ", 1)[0]


class LMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], delivery: ImapDelivery, hostname: str = "localhost"):
        self.delivery = delivery
        self.hostname = hostname
        super().__init__(address, LMTPHandler)

