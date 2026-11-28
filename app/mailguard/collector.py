"""IMAP collector: one worker thread per mailbox, IDLE with polling fallback."""

from __future__ import annotations

import logging
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import date, timedelta

from imapclient import IMAPClient

from mailguard import actions
from mailguard.checks import CheckContext
from mailguard.config import Config, MailboxConfig
from mailguard.db import Database
from mailguard.dnsutil import DNSClient
from mailguard.engine import HAM, PHISHING, SPAM, SUSPECT, VERDICT_LABELS, evaluate
from mailguard.llm import LLMGate
from mailguard.message import parse_message
from mailguard.notify import Notifier

log = logging.getLogger(__name__)

FETCH_BATCH = 20
MAX_MESSAGE_BYTES = 25 * 1024 * 1024
IDLE_MAX_SECONDS = 25 * 60  # RFC 2177: re-issue IDLE at least every 29 minutes
IDLE_CHECK_SLICE = 5


@dataclass
class Services:
    config: Config
    db: Database
    dns: DNSClient
    llm: LLMGate
    notifier: Notifier | None = None
    http_client: object = None

    def check_context(self) -> CheckContext:
        return CheckContext(config=self.config, dns=self.dns, db=self.db, http_client=self.http_client)


def connect(mb: MailboxConfig, timeout: float = 60.0) -> IMAPClient:
    ctx = ssl.create_default_context()
    client = IMAPClient(mb.host, port=mb.port, ssl=mb.ssl, ssl_context=ctx, timeout=timeout)
    if mb.starttls:
        client.starttls(ctx)
    client.login(mb.username, mb.password)
    return client


class MailboxWorker(threading.Thread):
    def __init__(self, mb: MailboxConfig, services: Services, stop: threading.Event):
        super().__init__(name=f"mailbox-{mb.name}", daemon=True)
        self.mb = mb
        self.s = services
        self.stop_event = stop
        self.client: IMAPClient | None = None
        self.caps: set[bytes] = set()
        self.folders = actions.FolderCache()
        self.log = logging.getLogger(f"mailguard.mailbox.{mb.name}")

    # -- lifecycle --------------------------------------------------------

    def run(self) -> None:
        backoff = 5
        while not self.stop_event.is_set():
            try:
                self._connect()
                backoff = 5
                while not self.stop_event.is_set():
                    self.cycle()
                    self._wait_for_changes()
            except Exception as exc:
                if self.stop_event.is_set():
                    break
                self.log.warning("Verbindungsfehler: %s – neuer Versuch in %ds", exc, backoff,
                                 exc_info=self.log.isEnabledFor(logging.DEBUG))
                self._disconnect()
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, 300)
        self._disconnect()
        self.log.info("Worker beendet")

    def _connect(self) -> None:
        self.log.info("Verbinde mit %s:%d als %s", self.mb.host, self.mb.port, self.mb.username)
        self.client = connect(self.mb)
        self.caps = set(self.client.capabilities())
        self.folders = actions.FolderCache()
        self.log.info("Verbunden (IDLE: %s, MOVE: %s, Dry-Run: %s)",
                      "ja" if b"IDLE" in self.caps else "nein",
                      "ja" if b"MOVE" in self.caps else "nein",
                      "ja" if self.mb.dry_run else "nein")
        self.prepare_folders()

    def prepare_folders(self) -> None:
        """Create all configured target folders right away - also in dry-run,
        so the learning folder can be used and the structure is visible."""
        assert self.client is not None
        targets = [("Spam", self.mb.spam_folder), ("Phishing", self.mb.phishing_folder),
                   ("Lernordner", self.mb.learn_spam_folder)]
        if self.mb.move_suspect:
            targets.append(("Verdacht", self.mb.suspect_folder))
        for label, name in targets:
            if not name:
                continue
            try:
                real = self.folders.ensure(self.client, name)
                if real != name:
                    self.log.info("%s-Ordner '%s' ist auf dem Server '%s'", label, name, real)
            except Exception as exc:
                self.log.warning("%s-Ordner '%s' fehlt und konnte nicht angelegt werden: %s", label, name, exc)
        for name in self.mb.watch_folders:
            if self.folders.resolve(self.client, name) is None:
                self.log.warning("Überwachter Ordner '%s' existiert nicht auf dem Server", name)

    def _disconnect(self) -> None:
        if self.client is None:
            return
        try:
            self.client.logout()
        except Exception:
            try:
                self.client.shutdown()
            except Exception:
                pass
        self.client = None

    def _wait_for_changes(self) -> None:
        interval = self.mb.poll_interval
        if not (self.mb.use_idle and b"IDLE" in self.caps):
            self.stop_event.wait(interval)
            return
        assert self.client is not None
        self.client.select_folder(self.mb.watch_folders[0], readonly=True)
        self.client.idle()
        deadline = time.monotonic() + min(interval, IDLE_MAX_SECONDS)
        try:
            while not self.stop_event.is_set() and time.monotonic() < deadline:
                responses = self.client.idle_check(timeout=IDLE_CHECK_SLICE)
                if any(len(r) >= 2 and r[1] in (b"EXISTS", b"RECENT") for r in responses):
                    self.log.debug("IDLE: neue Nachricht signalisiert")
                    break
        finally:
            self.client.idle_done()

    # -- processing -------------------------------------------------------

    def cycle(self) -> None:
        for folder in self.mb.watch_folders:
            self.process_folder(folder)
        if self.mb.learn_spam_folder:
            self.process_learn_folder()

    def _select(self, folder: str) -> tuple[int, int]:
        assert self.client is not None
        info = self.client.select_folder(folder, readonly=self.mb.dry_run)
        uidvalidity = int(info.get(b"UIDVALIDITY", 0))
        uidnext = info.get(b"UIDNEXT")
        if uidnext is None:
            uids = self.client.search(["ALL"])
            uidnext = (max(uids) + 1) if uids else 1
        return uidvalidity, int(uidnext)

    def process_folder(self, folder: str, since_days: int | None = None, force: bool = False) -> int:
        """Evaluate new messages in folder. Returns number of processed messages."""
        assert self.client is not None
        uidvalidity, uidnext = self._select(folder)
        state = self.s.db.get_state(self.mb.name, folder)

        if since_days is not None:
            since = date.today() - timedelta(days=since_days)
            uids = sorted(self.client.search(["SINCE", since]))
            if not force:
                uids = [u for u in uids if not self.s.db.is_processed(self.mb.name, folder, uidvalidity, u)]
            self.log.info("Rescan %s: %d Nachrichten seit %s", folder, len(uids), since.isoformat())
            return self._process_uids(folder, uidvalidity, uids, update_state=False)

        if state is None or state[0] != uidvalidity:
            if state is not None:
                self.log.warning("UIDVALIDITY von %s hat sich geändert – Ordner wird neu initialisiert", folder)
            if self.mb.initial_scan_days > 0 and state is None:
                since = date.today() - timedelta(days=self.mb.initial_scan_days)
                uids = sorted(self.client.search(["SINCE", since]))
                self.s.db.set_state(self.mb.name, folder, uidvalidity, (min(uids) - 1) if uids else uidnext - 1)
                self.log.info("Erststart %s: bewerte %d Nachrichten der letzten %d Tage",
                              folder, len(uids), self.mb.initial_scan_days)
            else:
                self.s.db.set_state(self.mb.name, folder, uidvalidity, uidnext - 1)
                self.log.info("Erststart %s: nur neue Nachrichten ab jetzt werden bewertet", folder)
                return 0
            state = self.s.db.get_state(self.mb.name, folder)

        last_uid = state[1] if state else 0
        if uidnext - 1 <= last_uid:
            return 0
        uids = sorted(u for u in self.client.search(["UID", f"{last_uid + 1}:*"]) if u > last_uid)
        return self._process_uids(folder, uidvalidity, uids, update_state=True)

    def _process_uids(self, folder: str, uidvalidity: int, uids: list[int], update_state: bool) -> int:
        assert self.client is not None
        count = 0
        for i in range(0, len(uids), FETCH_BATCH):
            if self.stop_event.is_set():
                break
            batch = uids[i:i + FETCH_BATCH]
            sizes = self.client.fetch(batch, [b"RFC822.SIZE"])
            fetchable = [u for u in batch if int(sizes.get(u, {}).get(b"RFC822.SIZE", 0)) <= MAX_MESSAGE_BYTES]
            data = self.client.fetch(fetchable, [b"BODY.PEEK[]"]) if fetchable else {}
            for uid in batch:
                raw = data.get(uid, {}).get(b"BODY[]")
                try:
                    if raw is None:
                        self.log.info("UID %d übersprungen (zu groß oder nicht lesbar)", uid)
                    else:
                        self.handle_message(folder, uidvalidity, uid, raw)
                        count += 1
                except Exception:
                    # a single broken mail must never block the mailbox
                    self.log.exception("Fehler bei UID %d in %s – übersprungen", uid, folder)
                if update_state:
                    self.s.db.set_state(self.mb.name, folder, uidvalidity, uid)
        return count

    def handle_message(self, folder: str, uidvalidity: int, uid: int, raw: bytes) -> None:
        assert self.client is not None
        msg = parse_message(raw)

        # user moved a mail we filtered back into the inbox -> learn sender as trusted
        previous = self.s.db.last_verdict_for_message_id(self.mb.name, msg.message_id)
        if previous in (SPAM, PHISHING, SUSPECT) and msg.from_addr:
            added = self.s.db.list_add("allow", msg.from_addr, "learned",
                                       note=f"aus {VERDICT_LABELS[previous]} zurückverschoben")
            self.log.info("Gelernt: %s als vertrauenswürdig (Mail aus %s zurückverschoben)%s",
                          msg.from_addr, VERDICT_LABELS[previous], "" if added else " – bereits bekannt")
            self.s.db.record_message(
                mailbox=self.mb.name, folder=folder, uidvalidity=uidvalidity, uid=uid,
                message_id=msg.message_id, from_addr=msg.from_addr, from_domain=msg.from_domain,
                subject=msg.subject, score=0, verdict=HAM, llm_used=False, llm_class=None,
                llm_conf=None, reasons=["Vom Nutzer zurückverschoben – Absender gelernt"],
                action="learn:allow", dry_run=self.mb.dry_run,
            )
            if self.mb.set_flags and not self.mb.dry_run:
                try:
                    self.client.remove_flags([uid], list(actions.KEYWORDS.values()), silent=True)
                except Exception:
                    pass
            return

        verdict = evaluate(msg, self.s.check_context(), self.s.llm)
        planned = actions.planned_action(self.mb, verdict)
        if self.mb.dry_run:
            action = f"dry-run:{planned}"
        else:
            action = actions.apply(self.client, self.caps, self.folders, self.mb, uid, verdict)

        reasons = verdict.reasons()
        self.s.db.record_message(
            mailbox=self.mb.name, folder=folder, uidvalidity=uidvalidity, uid=uid,
            message_id=msg.message_id, from_addr=msg.from_addr, from_domain=msg.from_domain,
            subject=msg.subject, score=verdict.score, verdict=verdict.category,
            llm_used=verdict.llm_used, llm_class=verdict.llm.classification if verdict.llm else None,
            llm_conf=verdict.llm.confidence if verdict.llm else None, reasons=reasons,
            action=action, dry_run=self.mb.dry_run,
        )
        self.log.info(
            "UID %d %s: %s (Score %g, Stufe 1: %g%s) von %s → %s",
            uid, folder, VERDICT_LABELS[verdict.category], verdict.score, verdict.stage1_score,
            f", KI: {verdict.llm.classification} {verdict.llm.confidence:.2f}" if verdict.llm else "",
            msg.from_addr or "?", action,
            extra={"fields": {"mailbox": self.mb.name, "uid": uid, "verdict": verdict.category,
                              "score": verdict.score, "action": action}},
        )
        self.log.debug("Begründung UID %d: %s", uid, " | ".join(reasons))
        if self.s.notifier is not None:
            self.s.notifier.send(mailbox=self.mb.name, verdict=verdict, from_addr=msg.from_addr,
                                 subject=msg.subject, dry_run=self.mb.dry_run)

    def process_learn_folder(self) -> None:
        assert self.client is not None
        folder = self.mb.learn_spam_folder
        try:
            real = self.folders.ensure(self.client, folder)
            uidvalidity, uidnext = self._select(real)
        except Exception as exc:
            self.log.debug("Lernordner %s nicht verfügbar: %s", folder, exc)
            return
        state = self.s.db.get_state(self.mb.name, folder, table="learn_state")
        last_uid = state[1] if state and state[0] == uidvalidity else 0
        if uidnext - 1 <= last_uid:
            return
        uids = sorted(u for u in self.client.search(["UID", f"{last_uid + 1}:*"]) if u > last_uid)
        if not uids:
            return
        data = self.client.fetch(uids, [b"BODY.PEEK[HEADER]"])
        for uid in uids:
            raw = data.get(uid, {}).get(b"BODY[HEADER]")
            if raw:
                msg = parse_message(raw)
                if msg.from_addr:
                    self.s.db.list_add("block", msg.from_addr, "learned", note=f"Lernordner {folder}")
                    self.log.info("Gelernt: %s wird geblockt (Lernordner)", msg.from_addr)
                if not self.mb.dry_run and self.mb.spam_folder:
                    try:
                        spam = self.folders.ensure(self.client, self.mb.spam_folder)
                        actions._move(self.client, uid, spam, self.caps)
                    except Exception as exc:
                        self.log.warning("Verschieben aus Lernordner fehlgeschlagen: %s", exc)
            self.s.db.set_state(self.mb.name, folder, uidvalidity, uid, table="learn_state")


class Collector:
    """Starts one worker per enabled mailbox plus housekeeping."""

    def __init__(self, services: Services):
        self.s = services
        self.stop_event = threading.Event()
        self.workers: list[MailboxWorker] = []

    def start(self) -> None:
        for mb in self.s.config.mailboxes:
            if not mb.enabled:
                log.info("Postfach %s ist deaktiviert", mb.name)
                continue
            w = MailboxWorker(mb, self.s, self.stop_event)
            w.start()
            self.workers.append(w)

    def run_forever(self) -> None:
        self.start()
        last_cleanup = 0.0
        while not self.stop_event.is_set():
            if time.monotonic() - last_cleanup > 24 * 3600:
                try:
                    removed = self.s.db.cleanup(self.s.config.general.retention_days)
                    if removed:
                        log.info("Aufbewahrung: %d alte Einträge gelöscht", removed)
                except Exception as exc:
                    log.warning("Aufräumen fehlgeschlagen: %s", exc)
                last_cleanup = time.monotonic()
            self.stop_event.wait(60)

    def stop(self, timeout: float = 20.0) -> None:
        self.stop_event.set()
        for w in self.workers:
            w.join(timeout=timeout)
