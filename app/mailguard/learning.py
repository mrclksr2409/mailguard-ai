"""Learning from the user's corrections: Bayes filter, sender reputation, correction tracking.

Privacy: no readable mail content is stored. The Bayes filter keeps only
salted hashes of words; for mails that mailguard moved, the hashed word set
is kept so a later correction can be (un)learned without the mail itself.

Signals (all come from what the user does in the mailbox, never from text
inside a mail):
- a filtered mail shows up in a watched folder again          -> ham correction
- a filtered mail was moved from a target folder elsewhere    -> ham correction
- a filtered mail was deleted / left in the spam folder       -> spam confirmed
- a mail that mailguard did not file appears in the spam folder -> spam
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from mailguard.checks import domain_of

_WORD_RE = re.compile(r"[a-zäöüß0-9][a-zäöüß0-9'_-]{1,29}", re.IGNORECASE)
MAX_TOKENS = 400
FREEMAIL_HINT = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
                 "yahoo.de", "gmx.de", "gmx.net", "web.de", "t-online.de", "aol.com", "icloud.com",
                 "proton.me", "protonmail.com", "freenet.de", "mail.com", "posteo.de", "mailbox.org"}

REPUTATION_STEP = 2.0
REPUTATION_MAX = 6.0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tokenize(msg) -> list[str]:
    """Words of subject and body plus a few structural tokens (unique, bounded)."""
    tokens: list[str] = []
    seen: set[str] = set()

    def add(tok: str) -> None:
        if tok not in seen and len(tokens) < MAX_TOKENS:
            seen.add(tok)
            tokens.append(tok)

    for word in _WORD_RE.findall(msg.subject or ""):
        add("s:" + word.lower())
    if msg.from_domain:
        add("fd:" + msg.from_domain)
    for link in msg.links[:30]:
        if link.host:
            add("ld:" + link.host)
    for att in msg.attachments[:10]:
        name = (att.filename or "").lower()
        if "." in name:
            add("ax:" + name.rsplit(".", 1)[1])
    for word in _WORD_RE.findall(msg.body_text[:20000]):
        add(word.lower())
    return tokens


@dataclass
class LearnItem:
    id: int
    mailbox: str
    message_id: str
    from_addr: str
    verdict: str
    folder: str
    tokens: list[int]
    trained: str | None
    state: str
    created_at: str


class Learner:
    """All learning state lives in the mailguard SQLite database."""

    def __init__(self, db, cfg=None):
        self.db = db
        self.cfg = cfg  # LearningConfig (optional for read-only use)
        self._salt: bytes | None = None

    # -- low level -----------------------------------------------------------

    def _kv_get(self, key: str, default: str = "") -> str:
        row = self.db.conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def _kv_set(self, key: str, value: str) -> None:
        self.db.conn.execute("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE "
                             "SET value=excluded.value", (key, value))

    @property
    def salt(self) -> bytes:
        if self._salt is None:
            with self.db._lock, self.db.conn:
                value = self._kv_get("bayes_salt")
                if not value:
                    value = secrets.token_hex(16)
                    self._kv_set("bayes_salt", value)
            self._salt = bytes.fromhex(value)
        return self._salt

    def hash_tokens(self, tokens: list[str]) -> list[int]:
        out = []
        for tok in tokens:
            digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=7, key=self.salt).digest()
            out.append(int.from_bytes(digest, "big"))
        return out

    # -- Bayes ---------------------------------------------------------------

    def counts(self) -> tuple[int, int]:
        with self.db._lock:
            return int(self._kv_get("bayes_spam", "0")), int(self._kv_get("bayes_ham", "0"))

    def _train(self, hashes: list[int], label: str, sign: int) -> None:
        col = "spam" if label == "spam" else "ham"
        key = f"bayes_{col}"
        unique = list(dict.fromkeys(hashes))
        with self.db._lock, self.db.conn:
            for h in unique:
                if sign > 0:
                    self.db.conn.execute(
                        f"INSERT INTO bayes_tokens (token, {col}) VALUES (?, 1) "
                        f"ON CONFLICT(token) DO UPDATE SET {col} = {col} + 1", (h,))
                else:
                    self.db.conn.execute(f"UPDATE bayes_tokens SET {col} = MAX({col} - 1, 0) WHERE token=?", (h,))
            n = max(int(self._kv_get(key, "0")) + sign, 0)
            self._kv_set(key, str(n))

    def train(self, hashes: list[int], label: str) -> None:
        self._train(hashes, label, +1)

    def untrain(self, hashes: list[int], label: str) -> None:
        self._train(hashes, label, -1)

    def spam_probability(self, hashes: list[int]) -> float | None:
        """Robinson/Fisher combined spam probability 0..1, None if not trained enough."""
        nspam, nham = self.counts()
        minimum = self.cfg.bayes_min_messages if self.cfg else 20
        if nspam < minimum or nham < minimum or not hashes:
            return None
        unique = list(dict.fromkeys(hashes))
        probs = []
        with self.db._lock:
            for i in range(0, len(unique), 500):
                chunk = unique[i:i + 500]
                q = ",".join("?" * len(chunk))
                for spam, ham in self.db.conn.execute(
                        f"SELECT spam, ham FROM bayes_tokens WHERE token IN ({q})", chunk):
                    n = spam + ham
                    if n == 0:
                        continue
                    sr, hr = spam / nspam, ham / nham
                    p = sr / (sr + hr) if (sr + hr) else 0.5
                    f = (0.45 + n * p) / (1 + n)  # Robinson smoothing, s=1, x=0.45
                    if abs(f - 0.5) >= 0.1:
                        probs.append(min(max(f, 0.01), 0.99))
        if len(probs) < 3:
            return None
        probs = sorted(probs, key=lambda x: abs(x - 0.5), reverse=True)[:150]
        h = _chi2q(-2.0 * sum(math.log(p) for p in probs), 2 * len(probs))
        s = _chi2q(-2.0 * sum(math.log(1.0 - p) for p in probs), 2 * len(probs))
        return (1.0 + h - s) / 2.0

    # -- reputation ------------------------------------------------------------

    @staticmethod
    def _rep_keys(address: str) -> list[str]:
        keys = [address.lower()] if address else []
        dom = domain_of(address)
        if dom and dom not in FREEMAIL_HINT:
            keys.append("@" + dom)
        return keys

    def reputation(self, address: str) -> tuple[float, int, int]:
        """(score, ham_corrections, spam_signals) of the address; for unknown addresses
        half of the domain's reputation applies."""
        keys = self._rep_keys(address)
        with self.db._lock:
            rows = [self.db.conn.execute("SELECT score, ham, spam FROM reputation WHERE sender=?",
                                         (k,)).fetchone() for k in keys]
        if rows and rows[0]:
            return rows[0][0], rows[0][1], rows[0][2]
        if len(rows) > 1 and rows[1]:
            return rows[1][0] * 0.5, 0, 0
        return 0.0, 0, 0

    def _rep_update(self, address: str, delta: float, is_ham: bool) -> int:
        """Apply delta to the address and its domain. Returns the ham count of the address."""
        ham_count = 0
        with self.db._lock, self.db.conn:
            for i, key in enumerate(self._rep_keys(address)):
                d = delta
                self.db.conn.execute(
                    "INSERT INTO reputation (sender, score, ham, spam, updated_at) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(sender) DO UPDATE SET "
                    "score = MAX(MIN(score + excluded.score, ?), ?), ham = ham + excluded.ham, "
                    "spam = spam + excluded.spam, updated_at = excluded.updated_at",
                    (key, max(-REPUTATION_MAX, min(REPUTATION_MAX, d)), int(is_ham), int(not is_ham), _now(),
                     REPUTATION_MAX, -REPUTATION_MAX))
                if i == 0:
                    ham_count = self.db.conn.execute(
                        "SELECT ham FROM reputation WHERE sender=?", (key,)).fetchone()[0]
        return ham_count

    def top_reputation(self, limit: int = 20) -> list[tuple]:
        with self.db._lock:
            return self.db.conn.execute(
                "SELECT sender, score, ham, spam, updated_at FROM reputation "
                "ORDER BY ABS(score) DESC, updated_at DESC LIMIT ?", (limit,)).fetchall()

    # -- tracked items ---------------------------------------------------------

    def remember(self, mailbox: str, message_id: str, from_addr: str, verdict: str, folder: str,
                 hashes: list[int], trained: str | None) -> None:
        if not message_id:
            return
        with self.db._lock, self.db.conn:
            self.db.conn.execute(
                "INSERT INTO learn_items (mailbox, message_id, from_addr, verdict, folder, tokens, trained, "
                "state, created_at, updated_at) VALUES (?,?,?,?,?,?,?, 'open', ?, ?) "
                "ON CONFLICT(mailbox, message_id) DO UPDATE SET verdict=excluded.verdict, "
                "folder=excluded.folder, tokens=excluded.tokens, trained=excluded.trained, "
                "state='open', updated_at=excluded.updated_at",
                (mailbox, message_id, from_addr, verdict, folder, json.dumps(hashes), trained, _now(), _now()))

    def item(self, mailbox: str, message_id: str) -> LearnItem | None:
        if not message_id:
            return None
        with self.db._lock:
            row = self.db.conn.execute("SELECT * FROM learn_items WHERE mailbox=? AND message_id=?",
                                       (mailbox, message_id)).fetchone()
        return _item(row) if row else None

    def open_items(self, mailbox: str, max_age_days: int = 30) -> list[LearnItem]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.db._lock:
            rows = self.db.conn.execute(
                "SELECT * FROM learn_items WHERE mailbox=? AND state='open' AND folder != '' "
                "AND created_at >= ? ORDER BY id", (mailbox, cutoff)).fetchall()
        return [_item(r) for r in rows]

    def _resolve(self, item: LearnItem, state: str, trained: str | None) -> None:
        with self.db._lock, self.db.conn:
            self.db.conn.execute("UPDATE learn_items SET state=?, trained=?, updated_at=? WHERE id=?",
                                 (state, trained, _now(), item.id))

    def _relabel(self, hashes: list[int], previous: str | None, label: str) -> None:
        if previous == label:
            return
        if previous in ("spam", "ham"):
            self.untrain(hashes, previous)
        self.train(hashes, label)

    # -- high level signals ------------------------------------------------------

    def ham_correction(self, mailbox: str, item: LearnItem | None, msg=None,
                       hashes: list[int] | None = None) -> dict:
        """User rescued a mail from a target folder."""
        if hashes is None:
            hashes = self.hash_tokens(tokenize(msg)) if msg is not None else (item.tokens if item else [])
        previous = item.trained if item else None
        self._relabel(hashes, previous, "ham")
        address = (item.from_addr if item else "") or (msg.from_addr if msg is not None else "")
        corrections = self._rep_update(address, -REPUTATION_STEP, is_ham=True) if address else 0
        allowlisted = False
        threshold = self.cfg.allow_after_corrections if self.cfg else 3
        if address and threshold and corrections >= threshold:
            allowlisted = self.db.list_add("allow", address, "learned",
                                           note=f"{corrections}× aus Spam/Verdacht zurückgeholt")
        if item:
            self._resolve(item, "ham", "ham")
        return {"address": address, "corrections": corrections, "allowlisted": allowlisted}

    def spam_signal(self, mailbox: str, msg=None, item: LearnItem | None = None,
                    hashes: list[int] | None = None, folder: str = "", weight: float = 1.0) -> dict:
        """User filed a mail as spam (or confirmed mailguard's decision by deleting it)."""
        if hashes is None:
            hashes = self.hash_tokens(tokenize(msg)) if msg is not None else (item.tokens if item else [])
        existing = item or (self.item(mailbox, msg.message_id) if msg is not None else None)
        self._relabel(hashes, existing.trained if existing else None, "spam")
        address = (existing.from_addr if existing else "") or (msg.from_addr if msg is not None else "")
        if address:
            self._rep_update(address, +REPUTATION_STEP * weight, is_ham=False)
        if existing:
            self._resolve(existing, "spam", "spam")
        elif msg is not None and msg.message_id:
            self.remember(mailbox, msg.message_id, address, "spam", folder, hashes, "spam")
            item2 = self.item(mailbox, msg.message_id)
            if item2:
                self._resolve(item2, "spam", "spam")
        return {"address": address}

    def sender_feedback(self, address: str, label: str) -> dict:
        """Only the sender is known (no word hashes): adjust its reputation."""
        if not address:
            return {"address": ""}
        if label == "spam":
            self._rep_update(address, +REPUTATION_STEP, is_ham=False)
            return {"address": address}
        corrections = self._rep_update(address, -REPUTATION_STEP, is_ham=True)
        threshold = self.cfg.allow_after_corrections if self.cfg else 3
        allowlisted = bool(threshold and corrections >= threshold and self.db.list_add(
            "allow", address, "learned", note=f"{corrections}× als „kein Spam“ gemeldet"))
        return {"address": address, "corrections": corrections, "allowlisted": allowlisted}

    def feedback(self, mailbox: str, label: str, item: LearnItem | None = None, msg=None,
                 address: str = "") -> dict:
        """Explicit user feedback ('spam' / 'ham') on a mail, from the dashboard or a learn address.
        Uses the stored word hashes when the mail is known, else the mail itself, else only the sender."""
        if item is None and msg is None:
            return self.sender_feedback(address, label)
        if label == "spam":
            return self.spam_signal(mailbox, msg=None if item else msg, item=item)
        return self.ham_correction(mailbox, item, msg=None if item else msg)

    def items_state(self, keys: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
        """(mailbox, message_id) -> state of the tracked item, for showing what was learned."""
        out: dict[tuple[str, str], str] = {}
        with self.db._lock:
            for mailbox, mid in keys:
                if not mid:
                    continue
                row = self.db.conn.execute("SELECT state FROM learn_items WHERE mailbox=? AND message_id=?",
                                           (mailbox, mid)).fetchone()
                if row:
                    out[(mailbox, mid)] = row[0]
        return out

    def confirm(self, item: LearnItem, explicit: bool = True) -> None:
        """mailguard was right: the user deleted the mail / moved it to spam (explicit),
        or it simply stayed in the target folder for a long time (implicit).
        A suspect mail nobody looked at is not learned as spam."""
        if item.verdict in ("spam", "phishing") or (explicit and item.verdict == "suspect"):
            self._relabel(item.tokens, item.trained, "spam")
            self._resolve(item, "spam", "spam")
        else:
            self._resolve(item, "done", item.trained)

    def reset(self, bayes: bool = True, reputation: bool = True) -> None:
        with self.db._lock, self.db.conn:
            if bayes:
                self.db.conn.execute("DELETE FROM bayes_tokens")
                self.db.conn.execute("DELETE FROM kv WHERE key IN ('bayes_spam', 'bayes_ham')")
                self.db.conn.execute("UPDATE learn_items SET trained=NULL")
            if reputation:
                self.db.conn.execute("DELETE FROM reputation")

    def cleanup(self, retention_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.db._lock, self.db.conn:
            return self.db.conn.execute("DELETE FROM learn_items WHERE created_at < ?", (cutoff,)).rowcount


def _item(row) -> LearnItem:
    return LearnItem(id=row["id"], mailbox=row["mailbox"], message_id=row["message_id"],
                     from_addr=row["from_addr"] or "", verdict=row["verdict"], folder=row["folder"] or "",
                     tokens=json.loads(row["tokens"] or "[]"), trained=row["trained"], state=row["state"],
                     created_at=row["created_at"])


def _chi2q(x2: float, v: int) -> float:
    """Probability that chi2 with v (even) degrees of freedom is >= x2."""
    m = x2 / 2.0
    total = term = math.exp(-m)
    for i in range(1, v // 2):
        term *= m / i
        total += term
    return min(total, 1.0)
