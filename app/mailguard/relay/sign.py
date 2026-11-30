"""Signed verdict header.

The relay adds ``X-Mailguard-Verdict: spam; score=9.5; sig=…`` to every mail it
delivers. Foreign X-Mailguard headers are removed on arrival, and the signature
(HMAC over verdict, score and Message-ID with a key that never leaves the
container) lets the IMAP worker and the LMTP delivery trust the header.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

HEADER = "X-Mailguard-Verdict"
_cache: dict[str, bytes] = {}


def key_path(database: str) -> str:
    return str(Path(database).parent / "relay.key")


def load_key(database: str) -> bytes:
    path = key_path(database)
    if path in _cache:
        return _cache[path]
    p = Path(path)
    try:
        key = bytes.fromhex(p.read_text(encoding="ascii").strip())
    except (FileNotFoundError, ValueError):
        key = secrets.token_bytes(32)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(key.hex())
        os.replace(path + ".tmp", path)
    _cache[path] = key
    return key


def _mac(key: bytes, verdict: str, score: str, message_id: str) -> str:
    data = f"{verdict}|{score}|{(message_id or '').strip()}".encode("utf-8", "replace")
    return hmac.new(key, data, hashlib.sha256).hexdigest()[:32]


def verdict_header(key: bytes, verdict: str, score: float, message_id: str) -> str:
    s = f"{score:g}"
    return f"{verdict}; score={s}; sig={_mac(key, verdict, s, message_id)}"


def parse_verdict_header(key: bytes, value: str, message_id: str) -> tuple[str, float] | None:
    """(verdict, score) if the header carries a valid signature, else None."""
    parts = [p.strip() for p in " ".join((value or "").split()).split(";")]
    if len(parts) < 3:
        return None
    verdict = parts[0].lower()
    fields = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
    score, sig = fields.get("score", ""), fields.get("sig", "")
    if not sig or not hmac.compare_digest(sig, _mac(key, verdict, score, message_id)):
        return None
    try:
        return verdict, float(score)
    except ValueError:
        return None


def verified_verdict(key: bytes, msg) -> tuple[str, float] | None:
    """Look at the topmost X-Mailguard-Verdict header of a parsed message."""
    values = msg.headers(HEADER)
    if not values:
        return None
    return parse_verdict_header(key, values[0], msg.message_id)
