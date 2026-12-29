"""SQLite persistence: processed messages, IMAP state, sender lists, LLM usage.

Only metadata and verdicts are stored - never message bodies.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

MIGRATIONS: list[str] = [
    # 1: initial schema
    """
    CREATE TABLE mailbox_state (
        mailbox      TEXT NOT NULL,
        folder       TEXT NOT NULL,
        uidvalidity  INTEGER NOT NULL,
        last_uid     INTEGER NOT NULL,
        updated_at   TEXT NOT NULL,
        PRIMARY KEY (mailbox, folder)
    );
    CREATE TABLE messages (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        mailbox      TEXT NOT NULL,
        folder       TEXT NOT NULL,
        uidvalidity  INTEGER NOT NULL,
        uid          INTEGER NOT NULL,
        message_id   TEXT,
        from_addr    TEXT,
        from_domain  TEXT,
        subject      TEXT,
        score        REAL NOT NULL,
        verdict      TEXT NOT NULL,
        llm_used     INTEGER NOT NULL DEFAULT 0,
        llm_class    TEXT,
        llm_conf     REAL,
        reasons      TEXT NOT NULL,
        action       TEXT,
        dry_run      INTEGER NOT NULL DEFAULT 1,
        created_at   TEXT NOT NULL,
        UNIQUE (mailbox, folder, uidvalidity, uid)
    );
    CREATE INDEX idx_messages_created ON messages(created_at);
    CREATE INDEX idx_messages_msgid ON messages(message_id);
    CREATE TABLE sender_list (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        kind        TEXT NOT NULL CHECK (kind IN ('allow', 'block')),
        value       TEXT NOT NULL,
        source      TEXT NOT NULL,
        note        TEXT,
        created_at  TEXT NOT NULL,
        UNIQUE (kind, value)
    );
    CREATE TABLE llm_usage (
        day            TEXT PRIMARY KEY,
        requests       INTEGER NOT NULL DEFAULT 0,
        errors         INTEGER NOT NULL DEFAULT 0,
        input_tokens   INTEGER NOT NULL DEFAULT 0,
        output_tokens  INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE learn_state (
        mailbox      TEXT NOT NULL,
        folder       TEXT NOT NULL,
        uidvalidity  INTEGER NOT NULL,
        last_uid     INTEGER NOT NULL,
        PRIMARY KEY (mailbox, folder)
    );
    """,
    # 2: learning from corrections (Bayes, reputation, tracked items)
    """
    CREATE TABLE kv (
        key    TEXT PRIMARY KEY,
        value  TEXT NOT NULL
    );
    CREATE TABLE bayes_tokens (
        token  INTEGER PRIMARY KEY,
        spam   INTEGER NOT NULL DEFAULT 0,
        ham    INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE reputation (
        sender      TEXT PRIMARY KEY,
        score       REAL NOT NULL DEFAULT 0,
        ham         INTEGER NOT NULL DEFAULT 0,
        spam        INTEGER NOT NULL DEFAULT 0,
        updated_at  TEXT NOT NULL
    );
    CREATE TABLE learn_items (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        mailbox     TEXT NOT NULL,
        message_id  TEXT NOT NULL,
        from_addr   TEXT,
        verdict     TEXT NOT NULL,
        folder      TEXT NOT NULL DEFAULT '',
        tokens      TEXT NOT NULL DEFAULT '[]',
        trained     TEXT,
        state       TEXT NOT NULL DEFAULT 'open',
        created_at  TEXT NOT NULL,
        updated_at  TEXT NOT NULL,
        UNIQUE (mailbox, message_id)
    );
    CREATE INDEX idx_learn_items_open ON learn_items(mailbox, state);
    """,
    # 3: relay mode (MX): envelope data and quarantine
    """
    ALTER TABLE messages ADD COLUMN source TEXT NOT NULL DEFAULT 'imap';
    ALTER TABLE messages ADD COLUMN client_ip TEXT;
    ALTER TABLE messages ADD COLUMN envelope_from TEXT;
    ALTER TABLE messages ADD COLUMN recipients TEXT;
    ALTER TABLE messages ADD COLUMN queue_id TEXT;
    CREATE TABLE quarantine (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        token         TEXT NOT NULL UNIQUE,
        domain        TEXT NOT NULL,
        envelope_from TEXT NOT NULL DEFAULT '',
        recipients    TEXT NOT NULL,
        from_addr     TEXT,
        subject       TEXT,
        message_id    TEXT,
        client_ip     TEXT,
        score         REAL NOT NULL,
        verdict       TEXT NOT NULL,
        reasons       TEXT NOT NULL,
        path          TEXT NOT NULL,
        size          INTEGER NOT NULL,
        state         TEXT NOT NULL DEFAULT 'held',
        reported      INTEGER NOT NULL DEFAULT 0,
        created_at    TEXT NOT NULL,
        updated_at    TEXT NOT NULL
    );
    CREATE INDEX idx_quarantine_state ON quarantine(state, created_at);
    """,
    # 4: recognise a mail the user moved back (a Message-ID alone can be reused by the sender)
    """
    ALTER TABLE messages ADD COLUMN fingerprint TEXT;
    """,
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ListEntry:
    kind: str
    value: str
    source: str
    note: str | None
    created_at: str


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        self.conn.execute("PRAGMA foreign_keys=ON")

    # -- schema -------------------------------------------------------------

    def schema_version(self) -> int:
        with self._lock:
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
            )
            row = self.conn.execute("SELECT version FROM schema_version").fetchone()
            return row[0] if row else 0

    def migrate(self) -> int:
        """Apply pending migrations; returns the number applied."""
        with self._lock:
            current = self.schema_version()
            applied = 0
            for idx, sql in enumerate(MIGRATIONS, start=1):
                if idx <= current:
                    continue
                with self.conn:
                    for stmt in _split_sql(sql):
                        self.conn.execute(stmt)
                    self.conn.execute("DELETE FROM schema_version")
                    self.conn.execute("INSERT INTO schema_version (version) VALUES (?)", (idx,))
                applied += 1
            return applied

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # -- mailbox state --------------------------------------------------------

    def get_state(self, mailbox: str, folder: str, table: str = "mailbox_state") -> tuple[int, int] | None:
        with self._lock:
            row = self.conn.execute(
                f"SELECT uidvalidity, last_uid FROM {table} WHERE mailbox=? AND folder=?",
                (mailbox, folder),
            ).fetchone()
            return (row[0], row[1]) if row else None

    def set_state(self, mailbox: str, folder: str, uidvalidity: int, last_uid: int,
                  table: str = "mailbox_state") -> None:
        with self._lock, self.conn:
            if table == "mailbox_state":
                self.conn.execute(
                    "INSERT INTO mailbox_state (mailbox, folder, uidvalidity, last_uid, updated_at) "
                    "VALUES (?,?,?,?,?) ON CONFLICT(mailbox, folder) DO UPDATE SET "
                    "uidvalidity=excluded.uidvalidity, last_uid=excluded.last_uid, updated_at=excluded.updated_at",
                    (mailbox, folder, uidvalidity, last_uid, _now()),
                )
            else:
                self.conn.execute(
                    "INSERT INTO learn_state (mailbox, folder, uidvalidity, last_uid) VALUES (?,?,?,?) "
                    "ON CONFLICT(mailbox, folder) DO UPDATE SET "
                    "uidvalidity=excluded.uidvalidity, last_uid=excluded.last_uid",
                    (mailbox, folder, uidvalidity, last_uid),
                )

    # -- messages -----------------------------------------------------------

    def is_processed(self, mailbox: str, folder: str, uidvalidity: int, uid: int) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM messages WHERE mailbox=? AND folder=? AND uidvalidity=? AND uid=?",
                (mailbox, folder, uidvalidity, uid),
            ).fetchone()
            return row is not None

    def record_message(self, *, mailbox: str, folder: str, uidvalidity: int, uid: int,
                       message_id: str | None, from_addr: str | None, from_domain: str | None,
                       subject: str | None, score: float, verdict: str, llm_used: bool,
                       llm_class: str | None, llm_conf: float | None, reasons: list[str],
                       action: str | None, dry_run: bool, fingerprint: str | None = None) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO messages (mailbox, folder, uidvalidity, uid, message_id, "
                "from_addr, from_domain, subject, score, verdict, llm_used, llm_class, llm_conf, "
                "reasons, action, dry_run, created_at, fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (mailbox, folder, uidvalidity, uid, message_id, from_addr, from_domain,
                 (subject or "")[:200], round(score, 2), verdict, int(llm_used), llm_class,
                 llm_conf, json.dumps(reasons, ensure_ascii=False), action, int(dry_run), _now(), fingerprint),
            )

    def record_relay(self, *, domain: str, queue_id: str | None, message_id: str | None,
                     from_addr: str | None, from_domain: str | None, subject: str | None, score: float,
                     verdict: str, llm_used: bool, llm_class: str | None, llm_conf: float | None,
                     reasons: list[str], action: str, dry_run: bool, client_ip: str | None,
                     envelope_from: str | None, recipients: list[str]) -> None:
        """One decision of the relay (MX) mode. uid is a unique stamp, the folder is 'relay'."""
        import time as _time
        with self._lock, self.conn:
            uid = _time.time_ns() // 1000
            while self.conn.execute("SELECT 1 FROM messages WHERE mailbox=? AND folder='relay' AND "
                                    "uidvalidity=0 AND uid=?", (f"relay:{domain}", uid)).fetchone():
                uid += 1
            self.conn.execute(
                "INSERT INTO messages (mailbox, folder, uidvalidity, uid, message_id, from_addr, from_domain, "
                "subject, score, verdict, llm_used, llm_class, llm_conf, reasons, action, dry_run, created_at, "
                "source, client_ip, envelope_from, recipients, queue_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"relay:{domain}", "relay", 0, uid, message_id, from_addr, from_domain, (subject or "")[:200],
                 round(score, 2), verdict, int(llm_used), llm_class, llm_conf,
                 json.dumps(reasons, ensure_ascii=False), action, int(dry_run), _now(), "relay", client_ip,
                 envelope_from, ", ".join(recipients)[:500], queue_id),
            )

    # -- quarantine -----------------------------------------------------------

    def quarantine_add(self, *, token: str, domain: str, envelope_from: str, recipients: list[str],
                       from_addr: str, subject: str, message_id: str, client_ip: str, score: float,
                       verdict: str, reasons: list[str], path: str, size: int) -> int:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "INSERT INTO quarantine (token, domain, envelope_from, recipients, from_addr, subject, message_id, "
                "client_ip, score, verdict, reasons, path, size, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (token, domain, envelope_from, json.dumps(recipients), from_addr, (subject or "")[:300],
                 message_id, client_ip, round(score, 2), verdict, json.dumps(reasons, ensure_ascii=False),
                 path, size, _now(), _now()),
            )
            return int(cur.lastrowid)

    def quarantine_get(self, qid: int) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute("SELECT * FROM quarantine WHERE id=?", (qid,)).fetchone()

    def quarantine_list(self, state: str | None = "held", limit: int = 500, search: str | None = None,
                        domain: str | None = None) -> list[sqlite3.Row]:
        sql, params = "SELECT * FROM quarantine WHERE 1=1", []
        if state:
            sql += " AND state=?"
            params.append(state)
        if domain:
            sql += " AND domain=?"
            params.append(domain)
        if search:
            sql += " AND (from_addr LIKE ? OR subject LIKE ? OR recipients LIKE ?)"
            params += [f"%{search}%"] * 3
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def quarantine_set_state(self, qid: int, state: str) -> None:
        with self._lock, self.conn:
            self.conn.execute("UPDATE quarantine SET state=?, updated_at=? WHERE id=?", (state, _now(), qid))

    def quarantine_unreported(self) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(
                "SELECT * FROM quarantine WHERE state='held' AND reported=0 ORDER BY id").fetchall()

    def quarantine_mark_reported(self, ids: list[int]) -> None:
        with self._lock, self.conn:
            self.conn.executemany("UPDATE quarantine SET reported=1 WHERE id=?", [(i,) for i in ids])

    def quarantine_expired(self, days: int) -> list[sqlite3.Row]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            return self.conn.execute(
                "SELECT * FROM quarantine WHERE state='held' AND created_at < ?", (cutoff,)).fetchall()

    def quarantine_counts(self) -> dict[str, int]:
        with self._lock:
            return {r[0]: r[1] for r in self.conn.execute("SELECT state, COUNT(*) FROM quarantine GROUP BY state")}

    def kv_get(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self.conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
            return row[0] if row else default

    def kv_set(self, key: str, value: str) -> None:
        with self._lock, self.conn:
            self.conn.execute("INSERT INTO kv (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET "
                              "value=excluded.value", (key, value))

    def last_verdict_for_message_id(self, mailbox: str, message_id: str) -> str | None:
        """Most recent non-dry-run verdict of a message, matched by Message-ID."""
        found = self.moved_messages(mailbox, message_id)
        return found[0][0] if found else None

    def moved_messages(self, mailbox: str, message_id: str) -> list[tuple[str, str | None]]:
        """(verdict, fingerprint) of all mails with this Message-ID that were moved away, newest first."""
        if not message_id:
            return []
        with self._lock:
            return [(r[0], r[1]) for r in self.conn.execute(
                "SELECT verdict, fingerprint FROM messages WHERE mailbox=? AND message_id=? AND dry_run=0 "
                "AND action LIKE '%move:%' ORDER BY id DESC LIMIT 20", (mailbox, message_id))]

    def cleanup(self, retention_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self.conn:
            cur = self.conn.execute("DELETE FROM messages WHERE created_at < ?", (cutoff,))
            return cur.rowcount

    def stats(self, days: int) -> dict:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        since_day = (date.today() - timedelta(days=days - 1)).isoformat()
        with self._lock:
            verdicts = {
                r[0]: r[1] for r in self.conn.execute(
                    "SELECT verdict, COUNT(*) FROM messages WHERE created_at >= ? GROUP BY verdict",
                    (cutoff,),
                )
            }
            per_mailbox = {
                r[0]: r[1] for r in self.conn.execute(
                    "SELECT mailbox, COUNT(*) FROM messages WHERE created_at >= ? GROUP BY mailbox",
                    (cutoff,),
                )
            }
            llm = self.conn.execute(
                "SELECT COALESCE(SUM(requests),0), COALESCE(SUM(errors),0), "
                "COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) "
                "FROM llm_usage WHERE day >= ?",
                (since_day,),
            ).fetchone()
        return {
            "verdicts": verdicts,
            "mailboxes": per_mailbox,
            "llm_requests": llm[0],
            "llm_errors": llm[1],
            "input_tokens": llm[2],
            "output_tokens": llm[3],
        }

    def mailbox_overview(self, days: int = 7) -> dict[str, dict]:
        """Per mailbox: verdict counts in the last `days` days and the last activity."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out: dict[str, dict] = {}
        with self._lock:
            for mailbox, verdict, n in self.conn.execute(
                    "SELECT mailbox, verdict, COUNT(*) FROM messages WHERE created_at >= ? "
                    "GROUP BY mailbox, verdict", (cutoff,)):
                out.setdefault(mailbox, {"verdicts": {}, "last": None})["verdicts"][verdict] = n
            for mailbox, last in self.conn.execute("SELECT mailbox, MAX(created_at) FROM messages GROUP BY mailbox"):
                out.setdefault(mailbox, {"verdicts": {}, "last": None})["last"] = last
        return out

    def messages(self, limit: int = 100, mailbox: str | None = None, verdict: str | None = None,
                 search: str | None = None) -> list[sqlite3.Row]:
        sql, params = "SELECT * FROM messages WHERE 1=1", []
        if mailbox:
            sql += " AND mailbox=?"
            params.append(mailbox)
        if verdict:
            sql += " AND verdict=?"
            params.append(verdict)
        if search:
            sql += " AND (from_addr LIKE ? OR subject LIKE ?)"
            params += [f"%{search}%", f"%{search}%"]
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def message_row(self, row_id: int) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute("SELECT * FROM messages WHERE id=?", (row_id,)).fetchone()

    def find_relay_message(self, *, message_id: str = "", from_addr: str = "", subject: str | None = None,
                           days: int = 30) -> sqlite3.Row | None:
        """Newest relay decision matching the Message-ID, or else sender (+ subject, if given)."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            if message_id:
                row = self.conn.execute(
                    "SELECT * FROM messages WHERE source='relay' AND message_id=? ORDER BY id DESC LIMIT 1",
                    (message_id,)).fetchone()
                if row:
                    return row
            if not from_addr:
                return None
            rows = self.conn.execute(
                "SELECT * FROM messages WHERE source='relay' AND LOWER(from_addr)=? AND created_at >= ? "
                "ORDER BY id DESC LIMIT 200", (from_addr.lower(), cutoff)).fetchall()
        if subject is None:
            return rows[0] if rows else None
        want = _norm_subject(subject)
        return next((r for r in rows if _norm_subject(r["subject"] or "") == want), None)

    def recent(self, limit: int = 20, mailbox: str | None = None) -> list[sqlite3.Row]:
        with self._lock:
            if mailbox:
                return self.conn.execute(
                    "SELECT * FROM messages WHERE mailbox=? ORDER BY id DESC LIMIT ?", (mailbox, limit)
                ).fetchall()
            return self.conn.execute("SELECT * FROM messages ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    # -- sender lists ---------------------------------------------------------

    def list_add(self, kind: str, value: str, source: str, note: str | None = None) -> bool:
        value = value.strip().lower()
        with self._lock, self.conn:
            # an address/domain can only be on one list at a time
            other = "block" if kind == "allow" else "allow"
            self.conn.execute("DELETE FROM sender_list WHERE kind=? AND value=?", (other, value))
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO sender_list (kind, value, source, note, created_at) VALUES (?,?,?,?,?)",
                (kind, value, source, note, _now()),
            )
            return cur.rowcount > 0

    def list_remove(self, kind: str, value: str) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "DELETE FROM sender_list WHERE kind=? AND value=?", (kind, value.strip().lower())
            )
            return cur.rowcount > 0

    def list_entries(self, kind: str) -> list[ListEntry]:
        with self._lock:
            return [
                ListEntry(r["kind"], r["value"], r["source"], r["note"], r["created_at"])
                for r in self.conn.execute(
                    "SELECT * FROM sender_list WHERE kind=? ORDER BY value", (kind,)
                )
            ]

    def list_lookup(self, address: str, domain: str) -> tuple[str, str] | None:
        """Return (kind, matched_value) for the most specific match, address before domain."""
        candidates = [address.lower()] if address else []
        if domain:
            parts = domain.lower().split(".")
            candidates += [".".join(parts[i:]) for i in range(len(parts) - 1)]
        with self._lock:
            for cand in candidates:
                row = self.conn.execute(
                    "SELECT kind FROM sender_list WHERE value=? ORDER BY kind='block' DESC LIMIT 1", (cand,)
                ).fetchone()
                if row:
                    return row[0], cand
        return None

    # -- LLM usage ------------------------------------------------------------

    def llm_usage_today(self) -> tuple[int, int]:
        with self._lock:
            row = self.conn.execute(
                "SELECT requests, input_tokens + output_tokens FROM llm_usage WHERE day=?",
                (date.today().isoformat(),),
            ).fetchone()
            return (row[0], row[1]) if row else (0, 0)

    def llm_record(self, input_tokens: int, output_tokens: int, error: bool = False) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT INTO llm_usage (day, requests, errors, input_tokens, output_tokens) "
                "VALUES (?, 1, ?, ?, ?) ON CONFLICT(day) DO UPDATE SET "
                "requests = requests + 1, errors = errors + excluded.errors, "
                "input_tokens = input_tokens + excluded.input_tokens, "
                "output_tokens = output_tokens + excluded.output_tokens",
                (date.today().isoformat(), int(error), input_tokens, output_tokens),
            )


def _split_sql(sql: str) -> list[str]:
    return [s.strip() for s in sql.split(";") if s.strip()]


def open_database(path: str) -> Database:
    db = Database(path)
    db.migrate()
    return db


def backup_database(path: str, dest: str) -> None:
    src = sqlite3.connect(path)
    try:
        dst = sqlite3.connect(dest)
        with dst:
            src.backup(dst)
        dst.close()
    finally:
        src.close()
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass


_SUBJECT_PREFIX = re.compile(r"^\s*((re|aw|wg|fw|fwd|wtr|tr|sv|vs|antw)\s*(\[\d+\])?\s*:\s*)+", re.IGNORECASE)


def _norm_subject(subject: str) -> str:
    """Subject without Re:/AW:/WG:/Fwd: prefixes and with collapsed whitespace, for matching."""
    return " ".join(_SUBJECT_PREFIX.sub("", subject or "").split()).lower()[:200]
