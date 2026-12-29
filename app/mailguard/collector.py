"""IMAP collector: one worker thread per mailbox, IDLE with polling fallback."""

from __future__ import annotations

import logging
import os
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from imapclient import IMAPClient

from mailguard import actions
from mailguard.checks import CheckContext
from mailguard.config import Config, MailboxConfig
from mailguard.db import Database
from mailguard.dnsutil import DNSClient
from mailguard.engine import HAM, PHISHING, SPAM, SUSPECT, VERDICT_LABELS, evaluate
from mailguard.learning import Learner, tokenize
from mailguard.llm import LLMGate
from mailguard.message import parse_message
from mailguard.notify import Notifier

log = logging.getLogger(__name__)

FETCH_BATCH = 20
MAX_MESSAGE_BYTES = 25 * 1024 * 1024
IDLE_MAX_SECONDS = 25 * 60  # RFC 2177: re-issue IDLE at least every 29 minutes
IDLE_CHECK_SLICE = 5
TRASH_NAMES = {"trash", "papierkorb", "gelöschte elemente", "gelöschte objekte", "deleted items",
               "deleted messages", "gelöscht", "deleted", "bin"}


class LLMVerdictMissing(Exception):
    """llm_required is set but the LLM could not judge the mail - leave it for the next cycle."""


@dataclass
class Services:
    config: Config
    db: Database
    dns: DNSClient
    llm: LLMGate
    notifier: Notifier | None = None
    http_client: object = None
    learner: Learner | None = None

    def __post_init__(self) -> None:
        if self.learner is None and self.db is not None:
            self.learner = Learner(self.db, self.config.learning)

    def check_context(self) -> CheckContext:
        return CheckContext(config=self.config, dns=self.dns, db=self.db, http_client=self.http_client,
                            learner=self.learner)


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
        self._last_move_check = 0.0
        self._legacy_done = False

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
        targets = [("Spam", self.mb.spam_folder), ("Phishing", self.mb.phishing_folder)]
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
        if self.mb.learn_spam_folder and not self._legacy_done:
            self.drain_legacy_learn_folder()
        if self.mb.learn and self.s.learner is not None:
            self.watch_spam_arrivals()
            self.check_moved_items()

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
                except LLMVerdictMissing as exc:
                    # stop here without advancing the state: this and all later mails come again
                    self.log.warning("UID %d %s: ohne KI-Urteil nicht bewertet (%s) – neuer Versuch beim "
                                     "nächsten Durchlauf", uid, folder, exc)
                    return count
                except Exception:
                    # a single broken mail must never block the mailbox
                    self.log.exception("Fehler bei UID %d in %s – übersprungen", uid, folder)
                if update_state:
                    self.s.db.set_state(self.mb.name, folder, uidvalidity, uid)
        return count

    def handle_message(self, folder: str, uidvalidity: int, uid: int, raw: bytes) -> None:
        assert self.client is not None
        msg = parse_message(raw)

        # user moved a mail we filtered back into a watched folder -> correction, never re-filter it
        fingerprint = msg.fingerprint()
        previous = self._moved_back(folder, msg, fingerprint)
        if previous in (SPAM, PHISHING, SUSPECT):
            note = "Vom Nutzer zurückgeholt"
            learner = self.s.learner if self.mb.learn else None
            if learner is not None:
                info = learner.ham_correction(self.mb.name, learner.item(self.mb.name, msg.message_id), msg=msg)
                note += f" – gelernt ({info['corrections']}. Korrektur für {info['address'] or '?'})"
                if info["allowlisted"]:
                    note += ", jetzt auf der Allowlist"
            self.log.info("UID %d %s: %s aus %s zurückgeholt – %s", uid, folder, msg.from_addr or "?",
                          VERDICT_LABELS[previous], note)
            self.s.db.record_message(
                mailbox=self.mb.name, folder=folder, uidvalidity=uidvalidity, uid=uid,
                message_id=msg.message_id, from_addr=msg.from_addr, from_domain=msg.from_domain,
                subject=msg.subject, score=0, verdict=HAM, llm_used=False, llm_class=None,
                llm_conf=None, reasons=[note], action="learn:ham", dry_run=self.mb.dry_run,
                fingerprint=fingerprint,
            )
            if self.mb.set_flags and not self.mb.dry_run:
                try:
                    self.client.remove_flags([uid], list(actions.KEYWORDS.values()), silent=True)
                except Exception:
                    pass
            return

        relayed = self._relay_verdict(msg)
        if relayed is not None:
            self.log.debug("UID %d %s: bereits vom Relay bewertet (%s, Score %g) – übersprungen",
                           uid, folder, VERDICT_LABELS.get(relayed[0], relayed[0]), relayed[1])
            return

        ctx = self.s.check_context()
        verdict = evaluate(msg, ctx, self.s.llm)
        if verdict.llm_missing:
            raise LLMVerdictMissing(verdict.llm_note or "KI fehlt")
        planned = actions.planned_action(self.mb, verdict)
        if self.mb.dry_run:
            action = f"dry-run:{planned}"
        else:
            action = actions.apply(self.client, self.caps, self.folders, self.mb, uid, verdict)
        if self.mb.learn and self.s.learner is not None:
            self._learn_from_verdict(msg, verdict, ctx, action)

        reasons = verdict.reasons()
        self.s.db.record_message(
            mailbox=self.mb.name, folder=folder, uidvalidity=uidvalidity, uid=uid,
            message_id=msg.message_id, from_addr=msg.from_addr, from_domain=msg.from_domain,
            subject=msg.subject, score=verdict.score, verdict=verdict.category,
            llm_used=verdict.llm_used, llm_class=verdict.llm.classification if verdict.llm else None,
            llm_conf=verdict.llm.confidence if verdict.llm else None, reasons=reasons,
            action=action, dry_run=self.mb.dry_run, fingerprint=fingerprint,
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

    def _moved_back(self, folder: str, msg, fingerprint: str) -> str | None:
        """Verdict of the very mail we (or the relay) filed away, if the user brought it back.

        The Message-ID is chosen by the sender: a second mail with the ID of an already filtered
        one must not count as rescued. So it has to be the same copy (Received headers), and for
        mails filtered before fingerprints were stored at least the same content.
        """
        if not msg.message_id:
            return None
        item = self.s.learner.item(self.mb.name, msg.message_id) if self.s.learner is not None else None
        for verdict, stored in self.s.db.moved_messages(self.mb.name, msg.message_id):
            if stored and stored == fingerprint:
                return verdict
            if not stored and item is not None:
                from mailguard.learning import tokenize
                if set(item.tokens) == set(self.s.learner.hash_tokens(tokenize(msg))):
                    return verdict
        if item is not None and item.state == "open" and item.folder and folder != item.folder:
            # filed into a spam folder by the relay (delivery = imap): it carries our signed verdict
            signed = self._relay_verdict(msg)
            if signed is not None and signed[0] == item.verdict:
                return item.verdict
        return None

    def _relay_verdict(self, msg):
        """Mail that came in through our own relay carries a signed verdict - no second evaluation."""
        if not msg.headers("X-Mailguard-Verdict"):
            return None
        from mailguard.relay import sign
        try:
            return sign.verified_verdict(sign.load_key(self.s.config.general.database), msg)
        except OSError:
            return None

    # -- learning ------------------------------------------------------------

    def _learn_from_verdict(self, msg, verdict, ctx, action: str) -> None:
        """Autolearn very clear cases and remember filed mails for later corrections."""
        learner = self.s.learner
        cfg = self.s.config.learning
        hashes = ctx.state.get("token_hashes") or learner.hash_tokens(tokenize(msg))
        bayes_points = sum(c.score for c in verdict.checks if c.name == "bayes")
        clear_score = verdict.stage1_score - bayes_points  # never learn from the filter's own opinion
        trained = None
        if cfg.autolearn and not verdict.decisive:
            if verdict.category == HAM and clear_score <= cfg.autolearn_ham_below:
                trained = "ham"
            elif clear_score >= cfg.autolearn_spam_from:
                trained = "spam"
            if trained:
                learner.train(hashes, trained)
        moved_to = ""
        if "move:" in action and not action.startswith("dry-run"):
            moved_to = action.split("move:", 1)[1].split("(", 1)[0].split("+", 1)[0]
        if moved_to or trained:
            learner.remember(self.mb.name, msg.message_id, msg.from_addr, verdict.category, moved_to,
                             hashes, trained)

    def _arrival_state_key(self, folder: str) -> str:
        return f"arrivals:{folder}"

    def watch_spam_arrivals(self) -> None:
        """Mails the user (or the provider) puts into the spam folder are learned as spam."""
        assert self.client is not None
        learner = self.s.learner
        names = []
        for name in (self.mb.spam_folder, self.mb.phishing_folder):
            real = self.folders.resolve(self.client, name) if name else None
            if real and real not in names:
                names.append(real)
        for real in names:
            try:
                info = self.client.select_folder(real, readonly=True)
            except Exception as exc:
                self.log.debug("Ordner %s nicht lesbar: %s", real, exc)
                continue
            uidvalidity = int(info.get(b"UIDVALIDITY", 0))
            uidnext = int(info.get(b"UIDNEXT") or 1)
            key = self._arrival_state_key(real)
            state = self.s.db.get_state(self.mb.name, key, table="learn_state")
            if state is None or state[0] != uidvalidity:
                self.s.db.set_state(self.mb.name, key, uidvalidity, uidnext - 1, table="learn_state")
                continue
            last_uid = state[1]
            if uidnext - 1 <= last_uid:
                continue
            uids = sorted(u for u in self.client.search(["UID", f"{last_uid + 1}:*"]) if u > last_uid)
            for i in range(0, len(uids), FETCH_BATCH):
                batch = uids[i:i + FETCH_BATCH]
                headers = self.client.fetch(batch, [b"BODY.PEEK[HEADER]"])
                foreign = []
                for uid in batch:
                    head = parse_message(headers.get(uid, {}).get(b"BODY[HEADER]") or b"")
                    item = learner.item(self.mb.name, head.message_id)
                    if item is not None and item.folder and item.state == "open":
                        continue  # filed there by mailguard itself
                    foreign.append(uid)
                bodies = self.client.fetch(foreign, [b"BODY.PEEK[]"]) if foreign else {}
                for uid in batch:
                    raw = bodies.get(uid, {}).get(b"BODY[]")
                    if raw:
                        try:
                            msg = parse_message(raw)
                            # may also come from the provider's own spam filter: reputation only half
                            learner.spam_signal(self.mb.name, msg=msg, folder=real, weight=0.5)
                            self.log.info("Gelernt: Mail von %s liegt im Ordner %s → Spam",
                                          msg.from_addr or "?", real)
                        except Exception:
                            self.log.exception("Lernen aus %s UID %d fehlgeschlagen", real, uid)
                    self.s.db.set_state(self.mb.name, key, uidvalidity, uid, table="learn_state")

    def _message_ids_in(self, folder: str, since_ts: str) -> set[str]:
        """Message-IDs of all mails in folder that arrived around/after since_ts (one FETCH per 200)."""
        assert self.client is not None
        self.client.select_folder(folder, readonly=True)
        since = (datetime.strptime(since_ts[:10], "%Y-%m-%d").date() - timedelta(days=2))
        uids = sorted(self.client.search(["SINCE", since]))
        ids: set[str] = set()
        for i in range(0, len(uids), 200):
            data = self.client.fetch(uids[i:i + 200], [b"BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"])
            for entry in data.values():
                for key, value in entry.items():
                    if isinstance(key, bytes) and key.startswith(b"BODY[") and value:
                        mid = parse_message(value).message_id
                        if mid:
                            ids.add(mid.lower())
        return ids

    def _is_trash(self, flags, name: str) -> bool:
        if any(f in (b"\\Trash", "\\Trash") for f in flags or ()):
            return True
        leaf = name.replace(".", "/").split("/")[-1].strip().lower()
        return leaf in TRASH_NAMES

    def check_moved_items(self, force: bool = False) -> None:
        """Find out what the user did with mails mailguard filed away."""
        assert self.client is not None
        if self.mb.dry_run:
            return  # nothing was moved
        cfg = self.s.config.learning
        if not force and time.monotonic() - self._last_move_check < cfg.check_interval:
            return
        self._last_move_check = time.monotonic()
        learner = self.s.learner
        items = learner.open_items(self.mb.name)
        if not items:
            return
        now = time.time()
        missing = []
        by_folder: dict[str, list] = {}
        for it in items:
            by_folder.setdefault(it.folder, []).append(it)
        for folder, its in by_folder.items():
            real = self.folders.resolve(self.client, folder)
            if real is None:
                missing.extend(its)
                continue
            present = self._message_ids_in(real, min(it.created_at for it in its))
            for it in its:
                if it.message_id.lower() in present:
                    created = _parse_ts(it.created_at)
                    if created and now - created > cfg.confirm_after_days * 86400:
                        learner.confirm(it, explicit=False)
                else:
                    missing.append(it)
        if not missing:
            return

        folders = [(flags, name) for flags, _d, name in self.client.list_folders()
                   if not any(f in (b"\\Noselect", "\\Noselect") for f in flags or ())]
        spam_like = {self.folders.resolve(self.client, n) for n in (self.mb.spam_folder, self.mb.phishing_folder) if n}
        remaining = {it.message_id: it for it in missing}
        found: dict[str, tuple[str, bool]] = {}
        for flags, name in folders:
            if not remaining:
                break
            try:
                self.client.select_folder(name, readonly=True)
            except Exception:
                continue
            for mid in list(remaining):
                if self.client.search(["HEADER", "Message-ID", mid]):
                    found[mid] = (name, self._is_trash(flags, name))
                    del remaining[mid]

        for mid, it in {m.message_id: m for m in missing}.items():
            where = found.get(mid)
            if where is None or where[1] or where[0] in spam_like:
                learner.confirm(it, explicit=True)
                what = "gelöscht" if where is None or where[1] else f"nach {where[0]} verschoben"
                self.log.info("Gelernt: Mail von %s wurde %s → Spam bestätigt", it.from_addr or "?", what)
            else:
                info = learner.ham_correction(self.mb.name, it)
                self.log.info("Gelernt: Mail von %s aus %s nach %s verschoben → erwünscht (%d. Korrektur%s)",
                              it.from_addr or "?", it.folder, where[0], info["corrections"],
                              ", jetzt auf der Allowlist" if info["allowlisted"] else "")

    def drain_legacy_learn_folder(self) -> None:
        """The separate learning folder is no longer needed: learn its mails, move them to
        the spam folder and delete the (then empty) folder."""
        assert self.client is not None
        name = self.mb.learn_spam_folder
        real = self.folders.resolve(self.client, name)
        if real is None:
            self._legacy_done = True
            return
        self.client.select_folder(real, readonly=self.mb.dry_run)
        uids = sorted(self.client.search(["ALL"]))
        learner = self.s.learner if self.mb.learn else None
        if uids:
            data = self.client.fetch(uids, [b"BODY.PEEK[]"])
            for uid in uids:
                raw = data.get(uid, {}).get(b"BODY[]")
                if raw and learner is not None:
                    msg = parse_message(raw)
                    existing = learner.item(self.mb.name, msg.message_id)
                    if existing is None or existing.state != "spam":
                        learner.spam_signal(self.mb.name, msg=msg, folder=real)
                if not self.mb.dry_run and self.mb.spam_folder:
                    spam = self.folders.ensure(self.client, self.mb.spam_folder)
                    actions._move(self.client, uid, spam, self.caps)
            self.log.info("Alter Lernordner %s: %d Mail(s) gelernt%s", real, len(uids),
                          "" if self.mb.dry_run else f" und nach {self.mb.spam_folder} verschoben")
        if self.mb.dry_run:
            self.log.info("Lernordner %s wird nicht mehr benötigt – wird gelöscht, sobald Dry-Run aus ist", real)
            self._legacy_done = True
            return
        if self.client.search(["ALL"]):
            return  # not empty (yet) - try again next cycle
        self.client.select_folder(self.mb.watch_folders[0], readonly=True)
        try:
            self.client.delete_folder(real)
            self.folders.names = None
            self.log.info("Lernordner %s wird nicht mehr benötigt und wurde gelöscht", real)
        except Exception as exc:
            self.log.warning("Lernordner %s konnte nicht gelöscht werden: %s", real, exc)
        self._legacy_done = True


def _mtime(path: str) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


def _parse_ts(value: str) -> float | None:
    from datetime import datetime, timezone
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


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

    def run_forever(self, watch_files: list[str] | None = None, is_valid=None, poll: float = 10.0) -> str:
        """Run until stopped. Returns "reload" if a watched file changed and is_valid() agrees."""
        self.start()
        last_cleanup = 0.0
        mtimes = {p: _mtime(p) for p in watch_files or []}
        while not self.stop_event.is_set():
            changed = [p for p in mtimes if _mtime(p) != mtimes[p]]
            if changed:
                for p in changed:
                    mtimes[p] = _mtime(p)
                if is_valid is None or is_valid():
                    log.info("Konfiguration geändert (%s) – lade neu", ", ".join(changed))
                    return "reload"
                log.error("Konfiguration geändert, aber fehlerhaft – bisherige Einstellungen bleiben aktiv")
            if time.monotonic() - last_cleanup > 24 * 3600:
                try:
                    removed = self.s.db.cleanup(self.s.config.general.retention_days)
                    if self.s.learner is not None:
                        removed += self.s.learner.cleanup(self.s.config.general.retention_days)
                    if removed:
                        log.info("Aufbewahrung: %d alte Einträge gelöscht", removed)
                except Exception as exc:
                    log.warning("Aufräumen fehlgeschlagen: %s", exc)
                last_cleanup = time.monotonic()
            self.stop_event.wait(poll)
        return "stop"

    def stop(self, timeout: float = 20.0) -> None:
        self.stop_event.set()
        for w in self.workers:
            w.join(timeout=timeout)
