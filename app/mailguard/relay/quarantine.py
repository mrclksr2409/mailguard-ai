"""Quarantine of the relay mode.

Held mails are stored as .eml files below ``<datadir>/quarantine`` (mode 600)
plus one row in the ``quarantine`` table. Releasing re-injects the mail into
Postfix on the local re-injection port (no filter there), so it takes the
normal delivery path of its domain (SMTP or IMAP).
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import smtplib
from datetime import datetime, timezone
from email.utils import formatdate
from pathlib import Path

from mailguard.relay import sign

log = logging.getLogger(__name__)

RELEASED_HEADER = "X-Mailguard-Released"


def quarantine_dir(database: str) -> Path:
    return Path(database).parent / "quarantine"


class Quarantine:
    def __init__(self, db, database_path: str, reinject_port: int = 10025, learner=None):
        self.db = db
        self.base = quarantine_dir(database_path)
        self.database_path = database_path
        self.reinject_port = reinject_port
        self.learner = learner

    # -- store --------------------------------------------------------------------

    def store(self, raw: bytes, *, domain: str, envelope_from: str, recipients: list[str], from_addr: str,
              subject: str, message_id: str, client_ip: str, score: float, verdict: str,
              reasons: list[str]) -> int:
        token = secrets.token_urlsafe(18)
        month = datetime.now(timezone.utc).strftime("%Y-%m")
        folder = self.base / month
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = folder / f"{token}.eml"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        return self.db.quarantine_add(
            token=token, domain=domain, envelope_from=envelope_from, recipients=recipients,
            from_addr=from_addr, subject=subject, message_id=message_id, client_ip=client_ip, score=score,
            verdict=verdict, reasons=reasons, path=str(path), size=len(raw))

    def raw(self, row) -> bytes:
        return Path(row["path"]).read_bytes()

    def _remove_file(self, row) -> None:
        try:
            Path(row["path"]).unlink()
        except FileNotFoundError:
            pass

    def _learn_mailbox(self, row) -> str:
        return f"relay:{row['domain']}"

    # -- actions --------------------------------------------------------------------

    def release(self, qid: int, learn: bool = True) -> str:
        """Deliver a held mail. Returns a short description; raises on errors."""
        row = self.db.quarantine_get(qid)
        if row is None or row["state"] != "held":
            raise ValueError("Mail ist nicht (mehr) in der Quarantäne")
        raw = self.raw(row)
        recipients = json.loads(row["recipients"])
        key = sign.load_key(self.database_path)
        stamp = formatdate(localtime=True)
        from email import message_from_bytes, policy
        msg_id = str(message_from_bytes(raw, policy=policy.default).get("Message-ID", "") or "").strip()
        head = (f"{sign.HEADER}: {sign.verdict_header(key, 'ham', 0, msg_id)}\r\n"
                f"{RELEASED_HEADER}: {stamp} (vorher {row['verdict']}, Score {row['score']:g})\r\n").encode()
        reinject(self.reinject_port, row["envelope_from"], recipients, head + raw)
        self.db.quarantine_set_state(qid, "released")
        self._remove_file(row)
        if learn and self.learner is not None:
            item = self.learner.item(self._learn_mailbox(row), row["message_id"] or "")
            try:
                self.learner.ham_correction(self._learn_mailbox(row), item,
                                            msg=None if item else _parse(raw))
            except Exception as exc:
                log.debug("Lernen bei Freigabe fehlgeschlagen: %s", exc)
        log.info("Quarantäne #%d freigegeben: %s an %s", qid, row["from_addr"] or "?", ", ".join(recipients))
        return f"an {', '.join(recipients)} zugestellt"

    def delete(self, qid: int, learn: bool = True) -> None:
        row = self.db.quarantine_get(qid)
        if row is None or row["state"] != "held":
            return
        self.db.quarantine_set_state(qid, "deleted")
        self._remove_file(row)
        if learn and self.learner is not None:
            item = self.learner.item(self._learn_mailbox(row), row["message_id"] or "")
            if item is not None and item.state == "open":
                self.learner.confirm(item, explicit=True)

    def cleanup(self, days: int) -> int:
        n = 0
        for row in self.db.quarantine_expired(days):
            self.db.quarantine_set_state(row["id"], "expired")
            self._remove_file(row)
            item = self.learner.item(self._learn_mailbox(row), row["message_id"] or "") if self.learner else None
            if item is not None and item.state == "open":
                self.learner.confirm(item, explicit=False)
            n += 1
        if n:
            log.info("Quarantäne: %d abgelaufene Mail(s) gelöscht", n)
        return n


def _parse(raw: bytes):
    from mailguard.message import parse_message
    return parse_message(raw)


def reinject(port: int, mail_from: str, recipients: list[str], raw: bytes, host: str = "127.0.0.1") -> None:
    """Hand a mail to Postfix on the local re-injection port (no filter there)."""
    import re
    raw = re.sub(rb"(?<!\r)\n", b"\r\n", raw)
    with smtplib.SMTP(host, port, timeout=60) as s:
        s.ehlo("localhost")
        refused = s.sendmail(mail_from or "", recipients, raw)
    if refused:
        raise RuntimeError("Empfänger abgelehnt: " + ", ".join(f"{k} ({v[0]})" for k, v in refused.items()))
