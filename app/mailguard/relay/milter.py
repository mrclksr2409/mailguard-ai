"""Minimal milter protocol server (version 6), as spoken by Postfix.

Pure Python, no libmilter needed. Every connection from Postfix gets its own
thread and its own session object (see ``mailguard.relay.filter``). The
session decides at end-of-message; this module only speaks the protocol.

Wire format: 4-byte big-endian length (command byte included), 1 command
byte, payload. Strings are NUL-terminated.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import struct
import threading
from dataclasses import dataclass, field
from typing import Callable, Protocol

log = logging.getLogger(__name__)

MILTER_VERSION = 6

# commands from the MTA
SMFIC_ABORT = b"A"
SMFIC_BODY = b"B"
SMFIC_CONNECT = b"C"
SMFIC_MACRO = b"D"
SMFIC_BODYEOB = b"E"
SMFIC_HELO = b"H"
SMFIC_QUIT_NC = b"K"
SMFIC_HEADER = b"L"
SMFIC_MAIL = b"M"
SMFIC_EOH = b"N"
SMFIC_OPTNEG = b"O"
SMFIC_QUIT = b"Q"
SMFIC_RCPT = b"R"
SMFIC_DATA = b"T"
SMFIC_UNKNOWN = b"U"

# replies / modification actions
SMFIR_ADDRCPT = b"+"
SMFIR_DELRCPT = b"-"
SMFIR_ACCEPT = b"a"
SMFIR_REPLBODY = b"b"
SMFIR_CONTINUE = b"c"
SMFIR_DISCARD = b"d"
SMFIR_ADDHEADER = b"h"
SMFIR_INSHEADER = b"i"
SMFIR_CHGHEADER = b"m"
SMFIR_PROGRESS = b"p"
SMFIR_QUARANTINE = b"q"
SMFIR_REJECT = b"r"
SMFIR_TEMPFAIL = b"t"
SMFIR_REPLYCODE = b"y"

# actions we may take (SMFIF_*)
SMFIF_ADDHDRS = 0x01
SMFIF_ADDRCPT = 0x04
SMFIF_DELRCPT = 0x08
SMFIF_CHGHDRS = 0x10
ACTIONS = SMFIF_ADDHDRS | SMFIF_DELRCPT | SMFIF_CHGHDRS

# protocol steps we do not need (SMFIP_*)
SMFIP_NOUNKNOWN = 0x100
SMFIP_NR_UNKN = 0x20000

MAX_PACKET = 64 * 1024 * 1024


class ProtocolError(Exception):
    pass


@dataclass
class Result:
    """What the session wants at end-of-message."""
    reply: str = "continue"            # continue | accept | discard | tempfail | reject | replycode
    code: str = ""                     # for replycode: "550 5.7.1 text"
    add_headers: list[tuple[str, str]] = field(default_factory=list)
    insert_headers: list[tuple[int, str, str]] = field(default_factory=list)  # (index, name, value)
    delete_headers: list[tuple[str, int]] = field(default_factory=list)       # (name, 1-based index)
    delete_rcpts: list[str] = field(default_factory=list)


class Session(Protocol):
    def connect(self, hostname: str, family: str, port: int, address: str) -> None: ...
    def macros(self, values: dict[str, str]) -> None: ...
    def helo(self, name: str) -> None: ...
    def mail_from(self, address: str, params: list[str]) -> None: ...
    def rcpt(self, address: str, params: list[str]) -> None: ...
    def header(self, name: str, value: str) -> None: ...
    def end_of_headers(self) -> None: ...
    def body(self, chunk: bytes) -> None: ...
    def end_of_message(self, progress: Callable[[], None]) -> Result: ...
    def abort(self) -> None: ...
    def close(self) -> None: ...


def _cstrings(data: bytes) -> list[str]:
    parts = data.split(b"\0")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    return [p.decode("utf-8", errors="surrogateescape") for p in parts]


def _strip_brackets(addr: str) -> str:
    addr = addr.strip()
    if addr.startswith("<") and addr.endswith(">"):
        addr = addr[1:-1]
    return addr


def _enc(text: str) -> bytes:
    return text.encode("utf-8", errors="surrogateescape") + b"\0"


class Connection:
    """One milter connection: reads commands, drives a session, writes replies."""

    def __init__(self, sock: socket.socket, session_factory: Callable[[], Session]):
        self.sock = sock
        self.session_factory = session_factory
        self.session: Session | None = None
        self.wlock = threading.Lock()
        self.protocol_flags = 0

    # -- io -------------------------------------------------------------------------

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return bytes(buf)

    def read_packet(self) -> tuple[bytes, bytes]:
        (length,) = struct.unpack("!I", self._recv_exact(4))
        if length < 1 or length > MAX_PACKET:
            raise ProtocolError(f"ungültige Paketlänge {length}")
        data = self._recv_exact(length)
        return data[:1], data[1:]

    def send(self, cmd: bytes, data: bytes = b"") -> None:
        packet = struct.pack("!I", len(data) + 1) + cmd + data
        with self.wlock:
            self.sock.sendall(packet)

    # -- protocol ----------------------------------------------------------------------

    def _session(self) -> Session:
        if self.session is None:
            self.session = self.session_factory()
        return self.session

    def serve(self) -> None:
        try:
            while True:
                try:
                    cmd, data = self.read_packet()
                except EOFError:
                    return
                if not self.dispatch(cmd, data):
                    return
        finally:
            if self.session is not None:
                try:
                    self.session.close()
                except Exception:
                    pass

    def dispatch(self, cmd: bytes, data: bytes) -> bool:
        """Handle one command; False ends the connection."""
        if cmd == SMFIC_OPTNEG:
            if len(data) < 12:
                raise ProtocolError("OPTNEG zu kurz")
            version, mta_actions, mta_proto = struct.unpack("!III", data[:12])
            if version < 2:
                raise ProtocolError(f"Milter-Protokoll {version} wird nicht unterstützt")
            want = SMFIP_NOUNKNOWN | SMFIP_NR_UNKN
            self.protocol_flags = want & mta_proto
            self.send(SMFIC_OPTNEG, struct.pack("!III", min(version, MILTER_VERSION),
                                                ACTIONS & mta_actions, self.protocol_flags))
            return True
        if cmd == SMFIC_MACRO:
            strings = _cstrings(data[1:])
            values = {}
            for i in range(0, len(strings) - 1, 2):
                values[strings[i].strip("{}")] = strings[i + 1]
            self._session().macros(values)
            return True  # no reply
        if cmd == SMFIC_CONNECT:
            hostname, _, rest = data.partition(b"\0")
            family = chr(rest[0]) if rest else "U"
            port, address = 0, ""
            if family in ("4", "6") and len(rest) >= 3:
                port = struct.unpack("!H", rest[1:3])[0]
                address = rest[3:].split(b"\0", 1)[0].decode("ascii", "replace")
            self._session().connect(hostname.decode("utf-8", "replace"), family, port, address)
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_HELO:
            self._session().helo((_cstrings(data) or [""])[0])
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_MAIL:
            args = _cstrings(data)
            self._session().mail_from(_strip_brackets(args[0]) if args else "", args[1:])
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_RCPT:
            args = _cstrings(data)
            self._session().rcpt(_strip_brackets(args[0]) if args else "", args[1:])
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_DATA:
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_HEADER:
            strings = _cstrings(data)
            name = strings[0] if strings else ""
            value = strings[1] if len(strings) > 1 else ""
            self._session().header(name, value)
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_EOH:
            self._session().end_of_headers()
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_BODY:
            self._session().body(data)
            self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_BODYEOB:
            if data:
                self._session().body(data)
            self.finish(self._session())
            return True
        if cmd == SMFIC_ABORT:
            if self.session is not None:
                self.session.abort()
            return True  # no reply
        if cmd == SMFIC_UNKNOWN:
            if not self.protocol_flags & SMFIP_NR_UNKN:
                self.send(SMFIR_CONTINUE)
            return True
        if cmd == SMFIC_QUIT_NC:
            # connection is reused for a new SMTP session
            if self.session is not None:
                self.session.close()
            self.session = None
            return True
        if cmd == SMFIC_QUIT:
            return False
        log.debug("Unbekanntes Milter-Kommando %r ignoriert", cmd)
        self.send(SMFIR_CONTINUE)
        return True

    def finish(self, session: Session) -> None:
        try:
            result = session.end_of_message(lambda: self.send(SMFIR_PROGRESS))
        except Exception:
            log.exception("Fehler bei der Bewertung – Mail wird vorläufig abgewiesen (4xx)")
            result = Result(reply="tempfail")
        for name, index in result.delete_headers:
            self.send(SMFIR_CHGHEADER, struct.pack("!I", index) + _enc(name) + _enc(""))
        for index, name, value in result.insert_headers:
            self.send(SMFIR_INSHEADER, struct.pack("!I", index) + _enc(name) + _enc(value))
        for name, value in result.add_headers:
            self.send(SMFIR_ADDHEADER, _enc(name) + _enc(value))
        for rcpt in result.delete_rcpts:
            self.send(SMFIR_DELRCPT, _enc(f"<{rcpt}>"))
        reply = {
            "continue": SMFIR_CONTINUE, "accept": SMFIR_ACCEPT, "discard": SMFIR_DISCARD,
            "tempfail": SMFIR_TEMPFAIL, "reject": SMFIR_REJECT,
        }.get(result.reply)
        if result.reply == "replycode":
            self.send(SMFIR_REPLYCODE, _enc(result.code))
        else:
            self.send(reply or SMFIR_CONTINUE)
        session.abort()  # ready for the next transaction on this connection


class MilterServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], session_factory: Callable[[], Session]):
        self.session_factory = session_factory

        server = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3600)
                try:
                    Connection(self.request, server.session_factory).serve()
                except (ProtocolError, OSError) as exc:
                    log.warning("Milter-Verbindung beendet: %s", exc)

        super().__init__(address, Handler)


def serve_in_thread(server: socketserver.BaseServer, name: str) -> threading.Thread:
    t = threading.Thread(target=server.serve_forever, name=name, daemon=True)
    t.start()
    return t
