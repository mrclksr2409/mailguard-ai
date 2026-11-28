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
    """Knows the folders of one connection and creates missing ones.

    Handles servers that keep personal folders below a namespace prefix
    (e.g. "INBOX." on Courier/Dovecot setups): "Spam" then resolves to
    "INBOX.Spam".
    """

    def __init__(self) -> None:
        self.names: set[str] | None = None
        self.prefix = ""

    def _load(self, client) -> None:
        self.names = {f[2] for f in client.list_folders()}
        try:
            ns = client.namespace()
            if ns.personal:
                prefix = ns.personal[0][0] or ""
                self.prefix = prefix.decode() if isinstance(prefix, bytes) else prefix
        except Exception:
            self.prefix = ""

    def resolve(self, client, name: str) -> str | None:
        """Return the real folder name on the server, or None if missing."""
        if self.names is None:
            self._load(client)
        assert self.names is not None
        if name in self.names:
            return name
        if name.upper() == "INBOX":
            return next((n for n in self.names if n.upper() == "INBOX"), None)
        if self.prefix and f"{self.prefix}{name}" in self.names:
            return f"{self.prefix}{name}"
        lower = {n.lower(): n for n in self.names}
        return lower.get(name.lower())

    def ensure(self, client, name: str) -> str:
        """Make sure the folder exists; returns the real name on the server."""
        found = self.resolve(client, name)
        if found:
            return found
        candidates = [name]
        if self.prefix and not name.startswith(self.prefix):
            candidates.append(f"{self.prefix}{name}")
        errors = []
        for cand in candidates:
            try:
                client.create_folder(cand)
            except Exception as exc:
                errors.append(f"{cand}: {exc}")
                continue
            log.info("IMAP-Ordner '%s' angelegt", cand)
            try:
                client.subscribe_folder(cand)
            except Exception:
                pass
            self._load(client)
            return self.resolve(client, cand) or cand
        # may have been created concurrently - re-check before giving up
        self._load(client)
        found = self.resolve(client, name)
        if found:
            return found
        raise RuntimeError(f"Ordner '{name}' konnte nicht angelegt werden ({'; '.join(errors)})")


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
        target = folders.ensure(client, target)
        if mb.subject_prefix and verdict.category != HAM:
            _prefixed_copy(client, uid, target, mb.subject_prefix, flags, caps)
            done.append(f"move:{target}(prefix)")
        else:
            _move(client, uid, target, caps)
            done.append(f"move:{target}")
    return "+".join(done) or "none"


