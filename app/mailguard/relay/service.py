"""``mailguard relay run``: milter + LMTP server + scheduler, reloads config.ini on change."""

from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime

from mailguard.relay import sign
from mailguard.relay.filter import RelayRuntime
from mailguard.relay.lmtp import ImapDelivery, LMTPServer
from mailguard.relay.milter import MilterServer, serve_in_thread
from mailguard.relay.quarantine import Quarantine
from mailguard.relay.report import run_reports

log = logging.getLogger("mailguard.relay")

EXIT_RESTART = 75  # ports changed: systemd restarts the service


def build_runtime(cfg, services) -> RelayRuntime:
    key = sign.load_key(cfg.general.database)
    q = Quarantine(services.db, cfg.general.database, cfg.relay.reinject_port, services.learner)
    return RelayRuntime(config=cfg, services=services, key=key, quarantine=q)


class RelayService:
    def __init__(self, cfg, services_factory, load_config, watch_files: list[str], poll: float = 10.0):
        self.services_factory = services_factory
        self.load_config = load_config
        self.watch_files = watch_files
        self.poll = poll
        self.stop_event = threading.Event()
        self.runtime = build_runtime(cfg, services_factory(cfg))
        self.milter: MilterServer | None = None
        self.lmtp: LMTPServer | None = None

    def _ports(self, cfg) -> tuple:
        return (cfg.relay.milter_port, cfg.relay.lmtp_port)

    def start(self) -> None:
        cfg = self.runtime.config
        self.milter = MilterServer(("127.0.0.1", cfg.relay.milter_port), self._session)
        self.lmtp = LMTPServer(("127.0.0.1", cfg.relay.lmtp_port), ImapDelivery(lambda: self.runtime),
                               hostname=cfg.relay.hostname or "localhost")
        serve_in_thread(self.milter, "milter")
        serve_in_thread(self.lmtp, "lmtp")
        log.info("Relay-Filter bereit: Milter 127.0.0.1:%d, IMAP-Zustellung (LMTP) 127.0.0.1:%d, %d Domain(s)%s",
                 cfg.relay.milter_port, cfg.relay.lmtp_port, len([d for d in cfg.domains if d.enabled]),
                 "" if cfg.relay.enabled else " – [relay] enabled = false, Postfix nimmt nichts an")

    def _session(self):
        return self.runtime.session()

    def stop(self) -> None:
        self.stop_event.set()
        for srv in (self.milter, self.lmtp):
            if srv is not None:
                srv.shutdown()
                srv.server_close()

    def _mtimes(self) -> tuple:
        out = []
        for p in self.watch_files:
            try:
                out.append(os.stat(p).st_mtime_ns)
            except OSError:
                out.append(0)
        return tuple(out)

    def run_forever(self) -> int:
        self.start()
        mtimes = self._mtimes()
        last_cleanup = 0.0
        while not self.stop_event.wait(self.poll):
            now = self._mtimes()
            if now != mtimes:
                mtimes = now
                code = self.reload()
                if code:
                    return code
            if time.monotonic() - last_cleanup > 3600:
                last_cleanup = time.monotonic()
                self.housekeeping()
            self.reports()
        return 0

    def reload(self) -> int:
        cfg = self.load_config()
        if cfg is None:
            log.error("Konfiguration fehlerhaft – Relay arbeitet mit dem bisherigen Stand weiter")
            return 0
        if self._ports(cfg) != self._ports(self.runtime.config):
            log.info("Interne Ports geändert – Relay-Dienst startet neu")
            return EXIT_RESTART
        old = self.runtime
        self.runtime = build_runtime(cfg, self.services_factory(cfg))
        log.info("Konfiguration neu geladen: %d Domain(s)", len([d for d in cfg.domains if d.enabled]))
        # running sessions keep the old services a moment longer
        threading.Timer(600, _close_services, args=(old.services,)).start()
        return 0

    def housekeeping(self) -> None:
        rt = self.runtime
        try:
            rt.quarantine.cleanup(rt.config.relay.quarantine_days)
        except Exception as exc:
            log.warning("Quarantäne aufräumen fehlgeschlagen: %s", exc)
        try:
            if rt.services.learner is not None:  # word hashes of relay mails (also without IMAP mailboxes)
                rt.services.learner.cleanup(rt.config.general.retention_days)
        except Exception as exc:
            log.warning("Lerndaten aufräumen fehlgeschlagen: %s", exc)

    def reports(self, now: datetime | None = None) -> None:
        rt = self.runtime
        if not rt.config.relay.enabled:
            return
        try:
            run_reports(rt.services.db, rt.config, now)
        except Exception as exc:
            log.warning("Quarantänebericht fehlgeschlagen: %s", exc)


def _close_services(services) -> None:
    try:
        services.llm.close()
        services.db.close()
    except Exception:
        pass
