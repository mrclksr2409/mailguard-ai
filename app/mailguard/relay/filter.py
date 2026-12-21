"""Evaluation of one SMTP transaction in relay mode.

Postfix hands every message to the milter at end-of-DATA. The session builds
the raw message (with a Received header describing the real client), runs the
normal two-stage evaluation under a time budget and decides per recipient,
based on the settings of the recipient's domain:

* ham, or ``tag``  -> deliver with X-Mailguard headers
* ``quarantine``   -> hold (recipient removed; the whole mail discarded if no one is left)
* ``reject``       -> 550 during the SMTP dialogue, only if *all* recipients want that,
                      otherwise treated as quarantine (no backscatter possible)
"""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import format_datetime

from mailguard.checks import CheckContext
from mailguard.engine import HAM, PHISHING, SPAM, SUSPECT, VERDICT_LABELS, Verdict, evaluate
from mailguard.message import parse_message
from mailguard.relay import sign
from mailguard.relay.milter import Result

log = logging.getLogger("mailguard.relay")

# headers a sender must never be able to set for us
_OWN_HEADER_PREFIX = "x-mailguard-"


@dataclass
class RelayRuntime:
    """Everything a session needs; swapped atomically when the configuration is reloaded."""
    config: object
    services: object             # mailguard.collector.Services
    key: bytes
    quarantine: object           # mailguard.relay.quarantine.Quarantine

    def session(self) -> "RelaySession":
        return RelaySession(self)


@dataclass
class Envelope:
    client_name: str = ""
    client_ip: str = ""
    helo: str = ""
    mail_from: str = ""
    rcpts: list[str] = field(default_factory=list)
    queue_id: str = ""


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[1].lower().rstrip(".") if "@" in addr else ""


def _clean(value: str) -> str:
    return re.sub(r"[\r\n\t]+", " ", value or "").strip()


class RelaySession:
    def __init__(self, rt: RelayRuntime):
        self.rt = rt
        self.env = Envelope()
        self.headers: list[tuple[str, str]] = []
        self.body_parts: list[bytes] = []
        self.size = 0
        self._ctx: CheckContext | None = None

    # -- milter callbacks -------------------------------------------------------------

    def connect(self, hostname: str, family: str, port: int, address: str) -> None:
        self.env.client_name = hostname
        self.env.client_ip = address

    def macros(self, values: dict[str, str]) -> None:
        if values.get("i"):
            self.env.queue_id = values["i"]

    def helo(self, name: str) -> None:
        self.env.helo = name

    def mail_from(self, address: str, params: list[str]) -> None:
        self._reset_message()
        self.env.mail_from = address

    def rcpt(self, address: str, params: list[str]) -> None:
        self.env.rcpts.append(address)

    def header(self, name: str, value: str) -> None:
        self.headers.append((name, value))

    def end_of_headers(self) -> None:
        pass

    def body(self, chunk: bytes) -> None:
        self.size += len(chunk)
        self.body_parts.append(chunk)

    def abort(self) -> None:
        self._reset_message()

    def close(self) -> None:
        pass

    def _reset_message(self) -> None:
        self.env.mail_from = ""
        self.env.rcpts = []
        self.headers = []
        self.body_parts = []
        self.size = 0
        self._ctx = None

    # -- message --------------------------------------------------------------------------

    def received_header(self) -> str:
        cfg = self.rt.config.relay
        rcpt = f"\r\n\tfor <{self.env.rcpts[0]}>" if len(self.env.rcpts) == 1 else ""
        return (f"from {self.env.helo or 'unknown'} ({self.env.client_name or 'unknown'} "
                f"[{self.env.client_ip or '0.0.0.0'}])\r\n\tby {cfg.hostname or 'mailguard'} (mailguard) "
                f"with ESMTP id {self.env.queue_id or '-'}{rcpt};\r\n\t"
                f"{format_datetime(datetime.now(timezone.utc))}")

    def raw_message(self, return_path: bool = True) -> bytes:
        """The message as Postfix will deliver it, plus our view of the client (and Return-Path for SPF)."""
        lines = [f"Return-Path: <{self.env.mail_from}>"] if return_path else []
        lines.append(f"Received: {self.received_header()}")
        for name, value in self.headers:
            value = value.replace("\r\n", "\n").replace("\n", "\r\n")
            lines.append(f"{name}: {value}")
        head = "\r\n".join(lines).encode("utf-8", errors="surrogateescape")
        return head + b"\r\n\r\n" + b"".join(self.body_parts)

    # -- decision ---------------------------------------------------------------------------

    def end_of_message(self, progress) -> Result:
        rt = self.rt
        cfg = rt.config
        start = time.monotonic()
        raw = self.raw_message()
        msg = parse_message(raw)

        learn_map = cfg.relay.learn_addresses()
        learn_rcpts = [r for r in self.env.rcpts if r.lower() in learn_map]
        if learn_rcpts:
            self._learn_mail(msg, [learn_map[r.lower()] for r in learn_rcpts])
            self.env.rcpts = [r for r in self.env.rcpts if r not in learn_rcpts]
            if not self.env.rcpts:
                return Result(reply="discard")

        verdict = self._evaluate(msg, progress)

        if verdict.llm_missing:
            live = [r for r in self.env.rcpts if (d := cfg.domain(_domain(r))) is not None and not d.dry_run]
            if live:
                return self._defer(msg, verdict, start)
            verdict.llm_note += " – Dry-Run: trotzdem zugestellt"

        result = Result()
        result.delete_headers = self._foreign_headers()

        # per-recipient action
        actions: dict[str, str] = {}
        dry: dict[str, bool] = {}
        for rcpt in self.env.rcpts:
            dom = cfg.domain(_domain(rcpt))
            dry[rcpt] = dom.dry_run if dom else True
            if verdict.category == HAM:
                actions[rcpt] = "deliver"
            elif dom is None:
                actions[rcpt] = "tag"
            else:
                actions[rcpt] = {SUSPECT: dom.on_suspect, SPAM: dom.on_spam,
                                 PHISHING: dom.on_phishing}.get(verdict.category, "tag")
        effective = {r: ("tag" if dry[r] and a != "deliver" else a) for r, a in actions.items()}
        primary = _domain(self.env.rcpts[0]) if self.env.rcpts else "?"

        held = [r for r, a in effective.items() if a in ("quarantine", "reject")]
        deliver = [r for r in self.env.rcpts if r not in held]
        action_desc: str
        qid = None
        if held and not deliver and all(effective[r] == "reject" for r in held):
            label = "Phishing" if verdict.category == PHISHING else "Spam"
            result.reply = "replycode"
            result.code = f"550 5.7.1 Nachricht als {label} abgelehnt / message rejected as {label.lower()}"
            action_desc = "reject"
        else:
            if held:
                qid = rt.quarantine.store(
                    self.raw_message(return_path=False), domain=_domain(held[0]), envelope_from=self.env.mail_from, recipients=held,
                    from_addr=msg.from_addr, subject=msg.subject, message_id=msg.message_id,
                    client_ip=self.env.client_ip, score=verdict.score, verdict=verdict.category,
                    reasons=verdict.reasons())
            if held and not deliver:
                result.reply = "discard"
                action_desc = f"quarantine#{qid}"
            else:
                result.delete_rcpts = held + learn_rcpts
                result.reply = "continue"
                self._add_headers(result, msg, verdict)
                action_desc = "deliver" if verdict.category == HAM else "tag"
                if held:
                    action_desc += f"+quarantine#{qid}({len(held)} Empfänger)"
        downgraded = [r for r in self.env.rcpts if actions[r] != effective[r]]
        dry_run = any(dry.values())
        if downgraded and not held:
            action_desc = "dry-run:" + "+".join(sorted({actions[r] for r in downgraded}))

        self._record(msg, verdict, action_desc, dry_run, primary, qid)
        log.info("%s %s: %s (Score %g, Stufe 1: %g%s) von %s an %s → %s [%.1fs]",
                 self.env.queue_id or "-", self.env.client_ip or "?", VERDICT_LABELS[verdict.category],
                 verdict.score, verdict.stage1_score,
                 f", KI: {verdict.llm.classification} {verdict.llm.confidence:.2f}" if verdict.llm else "",
                 msg.from_addr or self.env.mail_from or "?", ", ".join(self.env.rcpts), action_desc,
                 time.monotonic() - start,
                 extra={"fields": {"relay": primary, "verdict": verdict.category, "score": verdict.score,
                                   "action": action_desc, "queue_id": self.env.queue_id}})
        return result

    def _defer(self, msg, verdict: Verdict, start: float) -> Result:
        """llm_required: no LLM verdict yet -> 451, the sender's server tries again later."""
        # only logged: every retry would otherwise show up as a separate decision in the statistics
        primary = _domain(self.env.rcpts[0]) if self.env.rcpts else "?"
        log.warning("%s %s: ohne KI-Urteil nicht zugestellt (%s) – Absender soll es später erneut "
                    "versuchen (Stufe 1: %s, Score %g) von %s an %s [%.1fs]",
                    self.env.queue_id or "-", self.env.client_ip or "?", verdict.llm_note or "KI fehlt",
                    VERDICT_LABELS[verdict.category], verdict.stage1_score,
                    msg.from_addr or self.env.mail_from or "?", ", ".join(self.env.rcpts),
                    time.monotonic() - start,
                    extra={"fields": {"relay": primary, "verdict": verdict.category, "score": verdict.stage1_score,
                                      "action": "tempfail:KI", "queue_id": self.env.queue_id}})
        return Result(reply="replycode",
                      code="451 4.7.1 Nachricht konnte noch nicht geprueft werden, bitte spaeter erneut "
                           "versuchen / message not yet checked, please try again later")

    def _learn_mail(self, msg, labels: list[str]) -> None:
        """A forward to spam@/kein-spam@<hostname>: authenticate the sender (stage 1 only), then learn."""
        from mailguard.relay import learnmail
        try:
            ctx = self._context()
            evaluate(msg, ctx, self.rt.services.llm, use_llm=False)
            text = learnmail.handle(self.rt, msg, self.env.mail_from, labels, ctx.state)
        except Exception as exc:  # noqa: BLE001 - a learn mail must never break mail flow
            log.exception("Lern-Mail konnte nicht verarbeitet werden")
            text = f"Fehler: {exc}"
        log.info("%s Lern-Mail von %s: %s", self.env.queue_id or "-", msg.from_addr or self.env.mail_from or "?",
                 text, extra={"fields": {"learn": labels[0], "queue_id": self.env.queue_id}})

    def _evaluate(self, msg, progress) -> Verdict:
        """Full evaluation within smtp_time_budget, otherwise stage 1 only."""
        rt = self.rt
        budget = rt.config.relay.smtp_time_budget
        box: dict = {}
        ctx = self._context()

        def work():
            try:
                box["verdict"] = evaluate(msg, ctx, rt.services.llm)
            except Exception as exc:  # noqa: BLE001 - reported below
                box["error"] = exc

        t = threading.Thread(target=work, name="relay-eval", daemon=True)
        t.start()
        deadline = time.monotonic() + budget
        while t.is_alive() and time.monotonic() < deadline:
            t.join(min(5.0, max(0.1, deadline - time.monotonic())))
            if t.is_alive():
                progress()  # keeps Postfix from timing out
        if "verdict" in box:
            v = box["verdict"]
            self._ctx = ctx
            return v
        if "error" in box:
            log.warning("Bewertung fehlgeschlagen (%s) – entscheide nur mit Stufe 1", box["error"])
        else:
            log.warning("KI-Zeitbudget von %ds überschritten – entscheide nur mit Stufe 1", budget)
        ctx = self._context()
        v = evaluate(msg, ctx, rt.services.llm, use_llm=False)
        v.llm_note = ("KI-Zeitbudget überschritten – nur Stufe 1" if "error" not in box
                      else f"Fehler bei der Bewertung: {box['error']}")
        self._ctx = ctx
        return v

    def _context(self) -> CheckContext:
        ctx = self.rt.services.check_context()
        ctx.relay = True
        return ctx

    def _foreign_headers(self) -> list[tuple[str, int]]:
        """X-Mailguard-* headers and Authentication-Results claiming to be from us must go."""
        own = (self.rt.config.relay.hostname or "").lower()
        out: list[tuple[str, int]] = []
        counts: dict[str, int] = {}
        for name, value in self.headers:
            lname = name.lower()
            counts[lname] = counts.get(lname, 0) + 1
            if lname.startswith(_OWN_HEADER_PREFIX) or lname in ("x-spam-flag", "x-spam-score"):
                out.append((name, counts[lname]))
            elif lname == "authentication-results" and own:
                authserv = value.strip().split(";", 1)[0].split()[0].lower() if value.strip() else ""
                if authserv == own:
                    out.append((name, counts[lname]))
        # delete from the highest index down so earlier indexes stay valid
        return sorted(out, key=lambda x: (x[0].lower(), -x[1]))

    def _add_headers(self, result: Result, msg, verdict: Verdict) -> None:
        rt = self.rt
        result.insert_headers.append((0, "Authentication-Results", self._authres(msg)))
        result.add_headers.append((sign.HEADER, sign.verdict_header(rt.key, verdict.category, verdict.score,
                                                                     msg.message_id)))
        if verdict.category != HAM:
            result.add_headers.append(("X-Spam-Flag", "YES" if verdict.category in (SPAM, PHISHING) else "NO"))
        result.add_headers.append(("X-Spam-Score", f"{verdict.score:g}"))
        summary = "; ".join(verdict.scoring_reasons()[:6])
        if summary and verdict.category != HAM:
            result.add_headers.append(("X-Mailguard-Reasons", _clean(summary)[:900]))

    def _authres(self, msg) -> str:
        state = self._ctx.state if self._ctx is not None else {}
        parts = [self.rt.config.relay.hostname or "mailguard"]
        spf = state.get("spf")
        if spf:
            parts.append(f"spf={spf['result']} smtp.mailfrom={self.env.mail_from or 'postmaster@' + (self.env.helo or '')}")
        for d in state.get("dkim") or []:
            parts.append(f"dkim={d['result']} header.d={d.get('domain') or 'unknown'}")
        if not state.get("dkim"):
            parts.append("dkim=none")
        dmarc = state.get("dmarc")
        if dmarc and msg.from_domain:
            parts.append(f"dmarc={dmarc['result']} header.from={msg.from_domain}")
        arc = state.get("arc")
        if arc:
            parts.append(f"arc={arc['result']}")
        return ";\n\t".join(parts)  # Postfix turns \n into CRLF itself

    def _record(self, msg, verdict: Verdict, action: str, dry_run: bool, primary: str, qid: int | None) -> None:
        rt = self.rt
        s = rt.services
        try:
            s.db.record_relay(
                domain=primary, queue_id=self.env.queue_id, message_id=msg.message_id, from_addr=msg.from_addr,
                from_domain=msg.from_domain, subject=msg.subject, score=verdict.score, verdict=verdict.category,
                llm_used=verdict.llm_used, llm_class=verdict.llm.classification if verdict.llm else None,
                llm_conf=verdict.llm.confidence if verdict.llm else None, reasons=verdict.reasons(),
                action=action, dry_run=dry_run, client_ip=self.env.client_ip, envelope_from=self.env.mail_from,
                recipients=self.env.rcpts)
        except Exception as exc:
            log.warning("Entscheidung konnte nicht gespeichert werden: %s", exc)
        self._learn(msg, verdict, primary, qid)
        if s.notifier is not None:
            s.notifier.send(mailbox=f"Relay {primary}", verdict=verdict, from_addr=msg.from_addr,
                            subject=msg.subject, dry_run=dry_run)

    def _learn(self, msg, verdict: Verdict, primary: str, qid: int | None) -> None:
        learner = self.rt.services.learner
        if learner is None:
            return
        try:
            from mailguard.learning import tokenize
            ctx = self._ctx
            hashes = (ctx.state.get("token_hashes") if ctx else None) or learner.hash_tokens(tokenize(msg))
            cfg = self.rt.config.learning
            bayes_points = sum(c.score for c in verdict.checks if c.name == "bayes")
            clear_score = verdict.stage1_score - bayes_points
            trained = None
            if cfg.autolearn and not verdict.decisive:
                if verdict.category == HAM and clear_score <= cfg.autolearn_ham_below:
                    trained = "ham"
                elif clear_score >= cfg.autolearn_spam_from:
                    trained = "spam"
                if trained:
                    learner.train(hashes, trained)
            # every relay mail is remembered (word hashes only), so a later correction via the
            # dashboard or a learn address can relabel exactly what was trained
            learner.remember(f"relay:{primary}", msg.message_id, msg.from_addr, verdict.category,
                             "quarantine" if qid is not None else "delivered", hashes, trained)
        except Exception as exc:
            log.debug("Lernen fehlgeschlagen: %s", exc)
