"""SQLite persistence: processed messages, IMAP state, sender lists, LLM usage.

Only metadata and verdicts are stored - never message bodies.
"""

from __future__ import annotations

import json
import os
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
                       action: str | None, dry_run: bool) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO messages (mailbox, folder, uidvalidity, uid, message_id, "
                "from_addr, from_domain, subject, score, verdict, llm_used, llm_class, llm_conf, "
                "reasons, action, dry_run, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (mailbox, folder, uidvalidity, uid, message_id, from_addr, from_domain,
                 (subject or "")[:200], round(score, 2), verdict, int(llm_used), llm_class,
                 llm_conf, json.dumps(reasons, ensure_ascii=False), action, int(dry_run), _now()),
            )

    def last_verdict_for_message_id(self, mailbox: str, message_id: str) -> str | None:
        """Most recent non-dry-run verdict of a message, matched by Message-ID."""
        if not message_id:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT verdict FROM messages WHERE mailbox=? AND message_id=? AND dry_run=0 "
                "AND action LIKE '%move:%' ORDER BY id DESC LIMIT 1",
                (mailbox, message_id),
            ).fetchone()
            return row[0] if row else None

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

