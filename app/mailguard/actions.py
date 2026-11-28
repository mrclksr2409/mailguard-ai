"""IMAP actions: move, flag, optional subject prefix, folder creation."""

from __future__ import annotations

import email
import email.policy
import logging

from mailguard.config import MailboxConfig
from mailguard.engine import HAM, PHISHING, SPAM, SUSPECT, Verdict

log = logging.getLogger(__name__)

KEYWORDS = {SPAM: "$MailguardSpam", PHISHING: "$MailguardPhishing", SUSPECT: "$MailguardSuspect"}


def target_folder(mb: MailboxConfig, category: str) -> str:
    if category == SPAM:
        return mb.spam_folder
    if category == PHISHING:
        return mb.phishing_folder or mb.spam_folder
    if category == SUSPECT and mb.move_suspect:
        return mb.suspect_folder
    return ""


def planned_action(mb: MailboxConfig, verdict: Verdict) -> str:
    target = target_folder(mb, verdict.category)
    parts = []
    if verdict.category != HAM and mb.set_flags:
        parts.append("flag")
    if target:
        parts.append(f"move:{target}")
    return "+".join(parts) or "none"


class FolderCache:
    def __init__(self) -> None:
        self.names: set[str] | None = None

    def ensure(self, client, name: str) -> None:
        if self.names is None:
            self.names = {f[2] for f in client.list_folders()}
        if name in self.names:
            return
        log.info("Lege IMAP-Ordner '%s' an", name)
        try:
            client.create_folder(name)
        except Exception as exc:
            # may already exist (race, different case) - re-check
            self.names = {f[2] for f in client.list_folders()}
            if name not in self.names:
                raise RuntimeError(f"Ordner '{name}' konnte nicht angelegt werden: {exc}") from exc
        try:
            client.subscribe_folder(name)
        except Exception:
            pass
        self.names.add(name)


def _flags_for(verdict: Verdict) -> list[str]:
    if verdict.category == HAM:
        return []
    score = max(0, int(round(verdict.score)))
    return [KEYWORDS[verdict.category], f"$MailguardScore_{min(score, 99)}"]


def _delete(client, uid: int, caps: set[bytes]) -> None:
    client.add_flags([uid], [b"\\Deleted"], silent=True)
    if b"UIDPLUS" in caps:
        client.uid_expunge([uid])
    else:
        client.expunge()


def _move(client, uid: int, target: str, caps: set[bytes]) -> None:
    if b"MOVE" in caps:
        client.move([uid], target)
    else:
        client.copy([uid], target)
        _delete(client, uid, caps)


def _prefixed_copy(client, uid: int, target: str, prefix: str, flags: list[str], caps: set[bytes]) -> None:
    data = client.fetch([uid], [b"BODY.PEEK[]", b"FLAGS", b"INTERNALDATE"]).get(uid)
    if not data:
        raise RuntimeError("Nachricht für Betreff-Präfix nicht lesbar")
    msg = email.message_from_bytes(data[b"BODY[]"], policy=email.policy.SMTP)
    subject = str(msg.get("Subject", ""))
    if not subject.startswith(prefix):
        del msg["Subject"]
        msg["Subject"] = f"{prefix} {subject}".strip()
    keep = [f for f in data.get(b"FLAGS", ()) if f != b"\\Recent"]
    client.append(target, msg.as_bytes(), flags=list(keep) + [f.encode() for f in flags],
                  msg_time=data.get(b"INTERNALDATE"))
    _delete(client, uid, caps)


def apply(client, caps: set[bytes], folders: FolderCache, mb: MailboxConfig, uid: int,
          verdict: Verdict) -> str:
    """Apply the verdict to the message in the currently selected folder. Returns action string."""
    target = target_folder(mb, verdict.category)
    flags = _flags_for(verdict) if mb.set_flags else []
    done = []

    if flags:
        try:
            client.add_flags([uid], flags, silent=True)
            done.append("flag")
        except Exception as exc:  # some servers do not allow custom keywords
            log.warning("[%s] Keywords konnten nicht gesetzt werden: %s", mb.name, exc)

    if target:
        folders.ensure(client, target)
        if mb.subject_prefix and verdict.category != HAM:
            _prefixed_copy(client, uid, target, mb.subject_prefix, flags, caps)
            done.append(f"move:{target}(prefix)")
        else:
            _move(client, uid, target, caps)
            done.append(f"move:{target}")
    return "+".join(done) or "none"


