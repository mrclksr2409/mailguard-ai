"""Optional notifications (webhook / Home Assistant, ntfy, Gotify, e-mail). Never contains mail bodies."""

from __future__ import annotations

import base64
import logging
import smtplib
import ssl
from email.message import EmailMessage

import httpx

from mailguard import __version__
from mailguard.config import NotifyConfig
from mailguard.engine import VERDICT_LABELS, Verdict

log = logging.getLogger(__name__)


class Notifier:
    def __init__(self, cfg: NotifyConfig, transport: httpx.BaseTransport | None = None):
        self.cfg = cfg
        self.client = httpx.Client(timeout=10.0, transport=transport,
                                   headers={"User-Agent": f"mailguard-ai/{__version__}"})

    def wants(self, category: str) -> bool:
        return self.cfg.enabled and category in self.cfg.notify_on

    def send(self, *, mailbox: str, verdict: Verdict, from_addr: str, subject: str,
             dry_run: bool) -> None:
        if not self.wants(verdict.category):
            return
        label = VERDICT_LABELS[verdict.category]
        title = f"mailguard: {label} in Postfach {mailbox}"
        summary = verdict.llm.summary if verdict.llm else ""
        lines = [
            f"Von: {from_addr}",
            f"Betreff: {subject[:150]}",
            f"Score: {verdict.score:g}{' (Dry-Run)' if dry_run else ''}",
        ]
        if summary:
            lines.append(f"KI: {summary}")
        text = "\n".join(lines)
        try:
            self._dispatch(title, text, {
                "event": "mailguard_verdict",
                "mailbox": mailbox,
                "category": verdict.category,
                "score": verdict.score,
                "from": from_addr,
                "subject": subject[:200],
                "dry_run": dry_run,
                "summary": summary,
                "reasons": verdict.scoring_reasons()[:10],
            })
        except Exception as exc:
            log.warning("Benachrichtigung (%s) fehlgeschlagen: %s", self.cfg.type, exc)

    def _dispatch(self, title: str, text: str, payload: dict) -> None:
        t = self.cfg.type
        headers = {"Authorization": f"Bearer {self.cfg.token}"} if self.cfg.token else {}
        if t == "webhook":
            r = self.client.post(self.cfg.url, json=payload, headers=headers)
            r.raise_for_status()
        elif t == "ntfy":
            encoded = base64.b64encode(title.encode("utf-8")).decode("ascii")
            h = dict(headers, Title=f"=?UTF-8?B?{encoded}?=", Priority="high", Tags="warning")
            r = self.client.post(self.cfg.url, content=text.encode("utf-8"), headers=h)
            r.raise_for_status()
        elif t == "gotify":
            url = self.cfg.url.rstrip("/") + "/message"
            r = self.client.post(url, params={"token": self.cfg.token},
                                 json={"title": title, "message": text, "priority": 7})
            r.raise_for_status()
        elif t == "email":
            msg = EmailMessage()
            msg["Subject"] = title
            msg["From"] = self.cfg.mail_from
            msg["To"] = self.cfg.mail_to
            msg.set_content(text + "\n")
            ctx = ssl.create_default_context()
            if self.cfg.smtp_port == 465:
                with smtplib.SMTP_SSL(self.cfg.smtp_host, 465, context=ctx, timeout=20) as s:
                    self._smtp_send(s, msg)
            else:
                with smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port, timeout=20) as s:
                    if self.cfg.smtp_starttls:
                        s.starttls(context=ctx)
                    self._smtp_send(s, msg)

    def _smtp_send(self, s: smtplib.SMTP, msg: EmailMessage) -> None:
        if self.cfg.smtp_username:
            s.login(self.cfg.smtp_username, self.cfg.smtp_password)
        s.send_message(msg)

    def alert(self, title: str, text: str, payload: dict) -> bool:
        """Message about mailguard itself (problem found / solved); False if it could not be sent."""
        try:
            self._dispatch(title, text, payload)
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("Benachrichtigung (%s) fehlgeschlagen: %s", self.cfg.type, exc)
            return False

    def test(self) -> None:
        """Send a test notification; raises on errors."""
        self._dispatch("mailguard: Testbenachrichtigung",
                       "Diese Nachricht bestätigt, dass Benachrichtigungen funktionieren.",
                       {"event": "mailguard_test"})

    def close(self) -> None:
        self.client.close()
