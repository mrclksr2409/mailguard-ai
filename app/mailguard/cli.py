"""Command line interface: ``mailguard <command>``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import subprocess
import sys
from pathlib import Path

from mailguard import __version__
from mailguard.config import DEFAULT_CONFIG_PATH, DEFAULT_ENV_PATH, Config, ConfigError, GeneralConfig, load_config, \
    load_env_file, missing_example_keys
from mailguard.engine import VERDICT_LABELS
from mailguard.logsetup import setup_logging

MAILGUARD_HOME = os.environ.get("MAILGUARD_HOME", "/opt/mailguard")

GREEN, RED, YELLOW, BOLD, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[0m"


def _color(enabled: bool):
    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if enabled else text
    return c


C = _color(sys.stdout.isatty())


def ok(msg: str) -> None:
    print(f"  {C(GREEN, '✓')} {msg}")


def fail(msg: str) -> None:
    print(f"  {C(RED, '✗')} {msg}")


def warn(msg: str) -> None:
    print(f"  {C(YELLOW, '!')} {msg}")


def _load(args, check_secrets: bool = True) -> Config:
    load_env_file(args.env_file)
    try:
        return load_config(args.config, check_secrets=check_secrets)
    except ConfigError as exc:
        print(C(RED, "Konfiguration fehlerhaft:"), file=sys.stderr)
        for p in exc.problems:
            print(f"  - {p}", file=sys.stderr)
        raise SystemExit(2)


def _services(cfg: Config, with_llm: bool = True):
    import httpx

    from mailguard.collector import Services
    from mailguard.db import open_database
    from mailguard.dnsutil import DNSClient
    from mailguard.llm import LLMGate, create_provider
    from mailguard.notify import Notifier

    db = open_database(cfg.general.database)
    dns = DNSClient(cfg.general.dns_servers, cfg.general.dns_timeout)
    provider = create_provider(cfg.llm) if with_llm else None
    llm = LLMGate(cfg.llm, provider, db)
    notifier = Notifier(cfg.notify) if cfg.notify.enabled else None
    http_client = httpx.Client(timeout=10.0) if cfg.checks.rdap_young_domain_days else None
    return Services(cfg, db, dns, llm, notifier, http_client)


# -- commands -----------------------------------------------------------------

def cmd_run(args) -> int:
    cfg = _load(args)
    setup_logging(cfg.general.log_level, cfg.general.log_format, cfg.general.log_file,
                  journald=bool(os.environ.get("JOURNAL_STREAM")))
    log = logging.getLogger("mailguard")
    from mailguard.collector import Collector

    current: dict = {}

    def handle_signal(signum, _frame):
        log.info("Signal %s empfangen – beende", signal.Signals(signum).name)
        current["stop"] = True
        if "collector" in current:
            current["collector"].stop_event.set()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    def config_is_valid() -> bool:
        load_env_file(args.env_file, override=True)
        try:
            load_config(args.config)
            return True
        except ConfigError as exc:
            for p in exc.problems:
                log.error("Konfiguration: %s", p)
            return False

    while True:
        if not cfg.mailboxes:
            log.warning("Keine Postfächer konfiguriert – warte auf Änderungen an %s", cfg.path)
        services = _services(cfg)
        collector = Collector(services)
        current["collector"] = collector
        log.info("mailguard-ai %s startet: %d Postfach/Postfächer, KI-Provider: %s, Dry-Run global: %s",
                 __version__, len(cfg.mailboxes), cfg.llm.provider, "ja" if cfg.general.dry_run else "nein")
        try:
            result = collector.run_forever([args.config, args.env_file], config_is_valid)
        finally:
            collector.stop()
            services.llm.close()
            services.db.close()
        if result != "reload" or current.get("stop"):
            return 0
        cfg = load_config(args.config)
        setup_logging(cfg.general.log_level, cfg.general.log_format, cfg.general.log_file,
                      journald=bool(os.environ.get("JOURNAL_STREAM")))


def cmd_check_config(args) -> int:
    print(C(BOLD, f"mailguard-ai {__version__} – Konfigurationsprüfung ({args.config})"))
    cfg = _load(args)
    ok("Konfiguration syntaktisch und inhaltlich gültig")
    problems = 0

    example = Path(MAILGUARD_HOME) / "config" / "config.example.ini"
    if example.exists():
        missing = missing_example_keys(args.config, str(example))
        if missing:
            warn("Optionen aus config.example.ini, die in deiner Config fehlen (Default wird genutzt):")
            for m in missing:
                print(f"      {m}")

    try:
        from mailguard.db import open_database
        db = open_database(cfg.general.database)
        ok(f"Datenbank {cfg.general.database} (Schema v{db.schema_version()})")
        db.close()
    except Exception as exc:
        fail(f"Datenbank {cfg.general.database}: {exc}")
        problems += 1

    from mailguard.dnsutil import DNSClient
    dns = DNSClient(cfg.general.dns_servers, cfg.general.dns_timeout)
    if dns.txt("_dmarc.google.com"):
        ok(f"DNS funktioniert ({', '.join(cfg.general.dns_servers) or 'System-Resolver'})")
    else:
        fail("DNS-Abfrage fehlgeschlagen – SPF/DKIM/DMARC/DNSBL funktionieren nicht")
        problems += 1
    if cfg.checks.enabled.get("dnsbl") and any("spamhaus" in z for z in cfg.checks.dnsbl_lists):
        answer = dns.a("2.0.0.127.zen.spamhaus.org")
        if answer and any(a.startswith("127.255.255.") for a in answer):
            warn("Spamhaus verweigert Abfragen über diesen Resolver (öffentlicher DNS?) – "
                 "eigenen Resolver oder DQS-Key verwenden")
        elif answer:
            ok("Spamhaus-Testabfrage erfolgreich")
    for mb in cfg.mailboxes:
        if mb.learn_spam_folder and args.no_connect:
            warn(f"Postfach {mb.name}: learn_spam_folder wird nicht mehr benötigt – mailguard lernt jetzt "
                 f"aus deinen Verschiebungen. Der Ordner '{mb.learn_spam_folder}' wird abgearbeitet und "
                 "gelöscht; die Option kann aus der Config entfernt werden.")
    if not cfg.checks.trusted_authserv_id:
        warn("trusted_authserv_id nicht gesetzt – Authentication-Results des Providers werden ignoriert. "
             "Automatisch ermitteln: mailguard detect-authserv")

    if not args.no_connect:
        from mailguard.actions import FolderCache
        from mailguard.collector import connect
        legacy_gone, legacy_pending = [], []
        for mb in cfg.mailboxes:
            if not mb.enabled:
                warn(f"Postfach {mb.name}: deaktiviert")
                continue
            try:
                client = connect(mb, timeout=30)
                caps = set(client.capabilities())
                names = {f[2] for f in client.list_folders()}
                missing = [f for f in mb.watch_folders if f not in names]
                if mb.learn_spam_folder:
                    if FolderCache().resolve(client, mb.learn_spam_folder) is None:
                        legacy_gone.append(mb.name)
                    else:
                        legacy_pending.append(mb.name)
                client.logout()
                extras = [x for x, c in (("IDLE", b"IDLE"), ("MOVE", b"MOVE")) if c in caps]
                ok(f"Postfach {mb.name}: Login OK ({', '.join(extras) or 'ohne IDLE/MOVE'}), "
                   f"Dry-Run: {'ja' if mb.dry_run else 'nein'}")
                for f in missing:
                    fail(f"Postfach {mb.name}: Ordner '{f}' existiert nicht. Vorhanden: "
                         f"{', '.join(sorted(names))[:300]}")
                    problems += 1
            except Exception as exc:
                fail(f"Postfach {mb.name}: {exc}")
                problems += 1

        for name in legacy_pending:
            warn(f"Postfach {name}: alter Lernordner '{cfg.mailbox(name).learn_spam_folder}' existiert noch – "
                 "mailguard arbeitet ihn ab und löscht ihn (bei Dry-Run erst, wenn Dry-Run aus ist)")
        if legacy_gone:
            label = ", ".join(legacy_gone)
            if args.fix or _confirm(f"Veraltete Option learn_spam_folder bei {label} entfernen? "
                                    "(Ordner ist bereits abgearbeitet)"):
                _remove_option(args.config, [f"mailbox:{n}" for n in legacy_gone], "learn_spam_folder")
                ok(f"Veraltete Option learn_spam_folder entfernt ({label}) – kein Neustart nötig")
            else:
                warn(f"Veraltete Option learn_spam_folder bei {label} – entfernen mit: "
                     "mailguard check-config --fix")

        if cfg.llm.provider == "none":
            warn("KI-Analyse deaktiviert (provider = none) – Grauzone wird als Verdacht einsortiert")
        else:
            from mailguard.llm import LLMGate, create_provider
            from mailguard.message import parse_message
            gate = LLMGate(cfg.llm, create_provider(cfg.llm))
            test = parse_message(
                b"From: Test <test@example.com>\r\nSubject: Termin morgen\r\n\r\n"
                b"Hallo, passt dir morgen 10 Uhr fuer das Meeting? Gruss\r\n"
            )
            result, note = gate.classify(test, [])
            gate.close()
            if result:
                ok(f"KI ({cfg.llm.provider}, {cfg.llm.model}): Antwort OK "
                   f"({result.classification}, {result.input_tokens}+{result.output_tokens} Tokens)")
            else:
                fail(f"KI ({cfg.llm.provider}): {note}")
                problems += 1

        if cfg.notify.enabled and args.notify:
            from mailguard.notify import Notifier
            try:
                Notifier(cfg.notify).test()
                ok(f"Testbenachrichtigung über {cfg.notify.type} gesendet")
            except Exception as exc:
                fail(f"Benachrichtigung ({cfg.notify.type}): {exc}")
                problems += 1

    if cfg.relay.enabled or cfg.domains:
        import shutil
        state = "aktiv" if cfg.relay.enabled else "aus"
        ok(f"Relay-Modus {state}: {cfg.relay.hostname or '–'}, Domains: "
           + ", ".join(f"{d.name} ({d.delivery}{', Dry-Run' if d.dry_run else ''})" for d in cfg.domains))
        if cfg.relay.enabled and not shutil.which("postconf"):
            fail("Postfix fehlt – mailguard relay setup ausführen")
            problems += 1
        elif cfg.relay.enabled:
            print("      Weitere Prüfungen: mailguard relay check-dns · mailguard relay test-delivery <domain>")

    print()
    if problems:
        print(C(RED, f"{problems} Problem(e) gefunden."))
        return 1
    print(C(GREEN, "Alles in Ordnung.") + (" Dienst neu starten: systemctl restart mailguard"))
    return 0


def _confirm(question: str, default: bool = True) -> bool:
    """Ask on an interactive terminal; never blocks scripts (returns False without a TTY)."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    answer = input(f"  ? {question} [{'J/n' if default else 'j/N'}] ").strip().lower()
    return default if not answer else answer in ("j", "ja", "y", "yes")


def _remove_option(config_path: str, sections: list[str], key: str) -> None:
    from mailguard.inifile import IniEditor, atomic_write
    ed = IniEditor.load(config_path)
    for sec in sections:
        ed.delete(sec, key)
    atomic_write(config_path, ed.text(), owner="mailguard")


def _set_option(config_path: str, section: str, key: str, value: str) -> None:
    from mailguard.inifile import IniEditor, atomic_write
    ed = IniEditor.load(config_path)
    ed.set(section, key, value)
    atomic_write(config_path, ed.text(), owner="mailguard")


def cmd_detect_authserv(args) -> int:
    from mailguard.checks.authres import pick_authserv, scan_authserv, trusted_authserv_ids

    cfg = _load(args)
    if args.mailbox:
        try:
            mailboxes = [cfg.mailbox(args.mailbox)]
        except KeyError:
            print(f"Postfach '{args.mailbox}' nicht in der Config", file=sys.stderr)
            return 2
    else:
        mailboxes = [m for m in cfg.mailboxes if m.enabled]
    print(C(BOLD, f"authserv-id ermitteln (je Postfach die letzten {args.limit} Mails)"))
    chosen: set[str] = set()
    for mb in mailboxes:
        try:
            counts, total = scan_authserv(mb, args.limit)
        except Exception as exc:
            fail(f"{mb.name}: Verbindung fehlgeschlagen: {exc}")
            continue
        if not counts:
            warn(f"{mb.name}: keine Authentication-Results-Header in {total} Mails gefunden")
            continue
        best, n = counts.most_common(1)[0]
        others = ", ".join(f"{k} ({v})" for k, v in counts.most_common()[1:4])
        if pick_authserv(counts, total):
            chosen.add(best)
            ok(f"{mb.name}: {best}  ({n} von {total} Mails){' – außerdem: ' + others if others else ''}")
        else:
            warn(f"{mb.name}: kein eindeutiges Ergebnis – {best} ({n} von {total}){', ' + others if others else ''}")

    if not chosen:
        print("Keine eindeutige authserv-id gefunden – trusted_authserv_id bleibt unverändert.")
        return 1
    current = trusted_authserv_ids(cfg.checks.trusted_authserv_id)
    if chosen == current:
        ok(f"trusted_authserv_id ist bereits korrekt eingetragen: {', '.join(sorted(chosen))}")
        return 0
    value = ", ".join(sorted(chosen))
    if current:
        print(f"  Aktuell eingetragen: {', '.join(sorted(current))}")
    if args.yes or _confirm(f"trusted_authserv_id = {value} in die Config schreiben?"):
        _set_option(args.config, "checks", "trusted_authserv_id", value)
        ok(f"trusted_authserv_id = {value} gespeichert")
        print("  Wirksam nach: systemctl restart mailguard")
    else:
        print(f"  Nicht gespeichert. Von Hand: [checks] trusted_authserv_id = {value}")
    return 0


def cmd_test(args) -> int:
    cfg = _load(args, check_secrets=False)  # offline test: mailbox passwords not needed
    setup_logging("DEBUG" if args.verbose else "WARNING")
    from mailguard.checks import CheckContext
    from mailguard.db import open_database
    from mailguard.dnsutil import DNSClient
    from mailguard.engine import evaluate
    from mailguard.llm import LLMGate, create_provider
    from mailguard.message import parse_message

    raw = getattr(args, "raw_bytes", None) or Path(args.file).read_bytes()
    msg = parse_message(raw)
    db = None
    try:
        db = open_database(cfg.general.database)
    except Exception:
        pass
    dns = DNSClient(cfg.general.dns_servers, cfg.general.dns_timeout)
    ctx = CheckContext(config=cfg, dns=dns, db=db)
    gate = LLMGate(cfg.llm, None if args.no_llm else create_provider(cfg.llm), None)
    verdict = evaluate(msg, ctx, gate, force_llm=args.force_llm, use_llm=not args.no_llm)
    gate.close()

    if args.json:
        print(json.dumps({
            "category": verdict.category, "score": verdict.score, "stage1_score": verdict.stage1_score,
            "llm": verdict.llm.__dict__ if verdict.llm else None, "llm_note": verdict.llm_note,
            "decisive": verdict.decisive, "reasons": verdict.reasons(),
        }, ensure_ascii=False, indent=2))
        return 0

    label = VERDICT_LABELS[verdict.category]
    color = {"ham": GREEN, "suspect": YELLOW}.get(verdict.category, RED)
    print(C(BOLD, f"Datei:    {args.file}"))
    print(f"Von:      {msg.from_name} <{msg.from_addr}>")
    print(f"Betreff:  {msg.subject}")
    print(f"Ergebnis: {C(color, label)}  (Score {verdict.score:g}, Stufe 1: {verdict.stage1_score:g}, "
          f"Schwellen: Ham < {cfg.scoring.ham_below:g}, Spam ≥ {cfg.scoring.spam_from:g})")
    if verdict.decisive:
        print(f"Entscheidend: {verdict.decisive}")
    print()
    for c in verdict.checks:
        if not c.reasons:
            continue
        print(C(BOLD, f"[{c.name}] {c.score:+g}"))
        for r in c.reasons:
            print(f"   {r}")
    if verdict.llm:
        r = verdict.llm
        print(C(BOLD, f"[llm] {r.classification} (confidence {r.confidence:.2f})"))
        print(f"   {r.summary}")
        if r.indicators:
            print(f"   Indikatoren: {', '.join(r.indicators)}")
        print(f"   Sprachqualität: {r.language_quality}, Tokens: {r.input_tokens}+{r.output_tokens}")
    elif verdict.llm_note:
        print(C(BOLD, "[llm]") + f" {verdict.llm_note}")
    return 0


def cmd_stats(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import open_database
    db = open_database(cfg.general.database)
    st = db.stats(args.days)
    total = sum(st["verdicts"].values())
    print(C(BOLD, f"Statistik der letzten {args.days} Tage"))
    print(f"  Bewertete Mails: {total}")
    for key in ("ham", "suspect", "spam", "phishing"):
        print(f"    {VERDICT_LABELS[key]:<10} {st['verdicts'].get(key, 0)}")
    if st["mailboxes"]:
        print("  Pro Postfach:")
        for name, n in sorted(st["mailboxes"].items()):
            print(f"    {name:<16} {n}")
    print(f"  KI-Anfragen: {st['llm_requests']} (davon Fehler: {st['llm_errors']})")
    print(f"  Tokens: {st['input_tokens']} Eingabe, {st['output_tokens']} Ausgabe")
    if cfg.llm.cost_per_1k_input or cfg.llm.cost_per_1k_output:
        cost = st["input_tokens"] / 1000 * cfg.llm.cost_per_1k_input + \
            st["output_tokens"] / 1000 * cfg.llm.cost_per_1k_output
        print(f"  Geschätzte Kosten: {cost:.2f} (Preise aus [llm] cost_per_1k_*)")
    else:
        print("  Kosten-Schätzung: cost_per_1k_input/cost_per_1k_output in [llm] setzen")
    return 0


def cmd_recent(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import open_database
    db = open_database(cfg.general.database)
    for row in reversed(db.recent(args.limit, args.mailbox)):
        print(f"{row['created_at']}  {row['mailbox']:<10} {VERDICT_LABELS.get(row['verdict'], row['verdict']):<9}"
              f" {row['score']:>6g}  {(row['from_addr'] or '?')[:35]:<35} {(row['subject'] or '')[:50]}"
              f"  [{row['action']}]")
        if args.verbose:
            for r in json.loads(row["reasons"]):
                print(f"      {r}")
    return 0


def cmd_list(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import open_database
    db = open_database(cfg.general.database)
    kind = args.kind
    config_entries = cfg.checks.allow_senders if kind == "allow" else cfg.checks.block_senders
    label = "Allowlist" if kind == "allow" else "Blocklist"
    print(C(BOLD, label))
    for v in config_entries:
        print(f"  {v:<40} Config")
    for e in db.list_entries(kind):
        print(f"  {e.value:<40} {e.source:<8} {e.created_at}  {e.note or ''}")
    if not config_entries and not db.list_entries(kind):
        print("  (leer)")
    return 0


def cmd_listedit(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import open_database
    db = open_database(cfg.general.database)
    value = args.value.strip().lower().lstrip("@")
    if args.action == "add":
        db.list_add(args.kind, value, "cli", note=args.note)
        print(f"{value} zur {'Allowlist' if args.kind == 'allow' else 'Blocklist'} hinzugefügt")
    else:
        if db.list_remove(args.kind, value):
            print(f"{value} entfernt")
        else:
            print(f"{value} nicht gefunden (Einträge aus der Config bitte dort entfernen)")
            return 1
    return 0


def cmd_rescan(args) -> int:
    cfg = _load(args)
    setup_logging(cfg.general.log_level, "text")
    try:
        mb = cfg.mailbox(args.mailbox)
    except KeyError:
        print(f"Postfach '{args.mailbox}' nicht in der Config", file=sys.stderr)
        return 2
    if args.dry_run:
        mb.dry_run = True
    from mailguard.collector import MailboxWorker
    import threading
    services = _services(cfg)
    worker = MailboxWorker(mb, services, threading.Event())
    worker._connect()
    total = 0
    try:
        for folder in mb.watch_folders:
            total += worker.process_folder(folder, since_days=args.days, force=args.force)
    finally:
        worker._disconnect()
        services.llm.close()
    print(f"{total} Nachrichten bewertet{' (Dry-Run)' if mb.dry_run else ''}. Details: mailguard recent")
    return 0


def cmd_migrate(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import Database
    db = Database(cfg.general.database)
    n = db.migrate()
    print(f"Datenbank-Schema v{db.schema_version()} ({n} Migration(en) angewendet)")
    return 0


def cmd_backup(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import backup_database
    if not Path(cfg.general.database).exists():
        print("Noch keine Datenbank vorhanden – nichts zu sichern")
        return 0
    backup_database(cfg.general.database, args.dest)
    print(f"Datenbank gesichert nach {args.dest}")
    return 0


def cmd_update(args) -> int:
    script = Path(MAILGUARD_HOME) / "update.sh"
    if os.geteuid() != 0:
        print("mailguard update muss als root ausgeführt werden", file=sys.stderr)
        return 1
    cmd = ["bash", str(script)] + ([args.ref] if args.ref else [])
    return subprocess.call(cmd)


LOCAL_LLM_SETTINGS = {
    "llm": {
        "provider": "ollama",
        "api_key": "",
        # CPU inference: the first request also loads the model into RAM
        "timeout_seconds": "300",
        "max_retries": "1",
        "max_body_chars": "2000",
        "max_output_tokens": "400",
        "context_length": "4096",
        "keep_alive": "24h",
        "think": "false",
        "temperature": "0",
        "daily_request_limit": "0",
    },
    # small models err more often - weight their verdict more cautiously
    "scoring": {"llm_weight": "4", "phishing_confidence": "0.9"},
}


def cmd_local_llm(args) -> int:
    from mailguard.inifile import IniEditor, atomic_write
    ed = IniEditor.load(args.config)
    for section, values in LOCAL_LLM_SETTINGS.items():
        for key, value in values.items():
            ed.set(section, key, value)
    ed.set("llm", "model", args.model)
    ed.set("llm", "base_url", args.base_url)
    atomic_write(args.config, ed.text(), owner="mailguard")
    print(f"KI-Stufe auf lokales Modell {args.model} ({args.base_url}) umgestellt.")
    print("Dienst neu starten: systemctl restart mailguard")
    return 0


def cmd_test_llm(args) -> int:
    import time

    # mailbox passwords are irrelevant for an AI test (fresh installations have none yet)
    cfg = _load(args, check_secrets=False)
    if cfg.llm.provider == "none":
        print("Kein KI-Anbieter konfiguriert ([llm] provider)", file=sys.stderr)
        return 1
    from mailguard.llm import LLMGate, create_provider
    from mailguard.message import parse_message
    gate = LLMGate(cfg.llm, create_provider(cfg.llm))
    raw = getattr(args, "raw_bytes", None) or (Path(args.file).read_bytes() if args.file else (
        b"From: Paket Service <info@dhl-zustellung-info.example>\r\nSubject: Ihr Paket konnte nicht "
        b"zugestellt werden\r\n\r\nSehr geehrter Kunde, Ihr Paket wartet. Bitte bestaetigen Sie Ihre "
        b"Adresse und zahlen Sie 1,99 EUR Gebuehr innerhalb von 24 Stunden: "
        b"http://dhl-paket.example/track\r\n"))
    msg = parse_message(raw)
    print(f"Anfrage an {cfg.llm.provider} / {cfg.llm.model} …", flush=True)
    start = time.monotonic()
    result, note = gate.classify(msg, [])
    duration = time.monotonic() - start
    gate.close()
    if result is None:
        print(f"Fehlgeschlagen nach {duration:.1f}s: {note}", file=sys.stderr)
        return 1
    print(f"  Klassifikation: {result.classification} (Confidence {result.confidence:.2f})")
    print(f"  Begründung:     {result.summary}")
    if result.indicators:
        print(f"  Indikatoren:    {', '.join(result.indicators)}")
    print(f"  Tokens:         {result.input_tokens} + {result.output_tokens}")
    print(f"{result.classification} in {duration:.1f}s")
    return 0


def cmd_learn(args) -> int:
    cfg = _load(args, check_secrets=args.action == "bootstrap")
    from mailguard.db import open_database
    from mailguard.learning import Learner
    db = open_database(cfg.general.database)
    learner = Learner(db, cfg.learning)

    if args.action == "status":
        nspam, nham = learner.counts()
        need = cfg.learning.bayes_min_messages
        active = nspam >= need and nham >= need
        print(C(BOLD, "Lernstand"))
        print(f"  Bayes-Filter: {nspam} Spam / {nham} Ham gelernt – "
              + ("aktiv" if active else f"aktiv ab je {need} (noch nicht aktiv)"))
        with db._lock:
            open_items = db.conn.execute("SELECT COUNT(*) FROM learn_items WHERE state='open' "
                                         "AND folder != ''").fetchone()[0]
            corrections = db.conn.execute("SELECT COUNT(*) FROM learn_items WHERE state='ham'").fetchone()[0]
        print(f"  Beobachtete einsortierte Mails: {open_items}, Korrekturen bisher: {corrections}")
        print(f"  Allowlist automatisch ab {cfg.learning.allow_after_corrections} Korrekturen "
              f"desselben Absenders" if cfg.learning.allow_after_corrections else "  Keine automatische Allowlist")
        rows = learner.top_reputation(args.limit)
        if rows:
            print(C(BOLD, "Absender-Reputation") + " (negativ = vertrauenswürdig, positiv = Spam)")
            for sender, score, ham, spam, updated in rows:
                print(f"  {sender:<40} {score:+5.1f}   {ham}× erwünscht, {spam}× Spam   {updated[:10]}")
        return 0

    if args.action == "reset":
        what = args.what
        learner.reset(bayes=what in ("all", "bayes"), reputation=what in ("all", "reputation"))
        print(f"Gelerntes zurückgesetzt: {what}")
        return 0

    # bootstrap: pre-train the Bayes filter from existing folders
    try:
        mb = cfg.mailbox(args.mailbox)
    except KeyError:
        print(f"Postfach '{args.mailbox}' nicht in der Config", file=sys.stderr)
        return 2
    from mailguard.actions import FolderCache
    from mailguard.collector import connect
    from mailguard.learning import tokenize
    from mailguard.message import parse_message
    client = connect(mb)
    folders = FolderCache()
    plan = [(args.spam_folder or mb.spam_folder, "spam"), (args.ham_folder or mb.watch_folders[0], "ham")]
    try:
        for name, label in plan:
            real = folders.resolve(client, name)
            if real is None:
                print(f"  Ordner '{name}' nicht gefunden – übersprungen")
                continue
            client.select_folder(real, readonly=True)
            uids = sorted(client.search(["ALL"]))[-args.limit:]
            learned = skipped = 0
            for i in range(0, len(uids), 20):
                data = client.fetch(uids[i:i + 20], [b"BODY.PEEK[]"])
                for uid, entry in data.items():
                    raw = entry.get(b"BODY[]")
                    if not raw:
                        continue
                    msg = parse_message(raw)
                    if msg.message_id and learner.item(mb.name, msg.message_id):
                        skipped += 1
                        continue
                    hashes = learner.hash_tokens(tokenize(msg))
                    learner.train(hashes, label)
                    learner.remember(mb.name, msg.message_id, msg.from_addr, label, "", hashes, label)
                    item = learner.item(mb.name, msg.message_id)
                    if item:
                        learner._resolve(item, "bootstrap", label)
                    learned += 1
            print(f"  {real}: {learned} Mail(s) als {label.upper()} gelernt"
                  + (f", {skipped} bereits bekannt" if skipped else ""))
    finally:
        client.logout()
    nspam, nham = learner.counts()
    print(f"Bayes-Filter jetzt: {nspam} Spam / {nham} Ham")
    if args.ham_folder is None:
        print("Hinweis: Als Ham wurde der Posteingang genutzt – liegt dort noch Spam, besser einen "
              "sauberen Ordner angeben (--ham-folder).")
    return 0


def cmd_web(args) -> int:
    cfg = _load(args, check_secrets=False)
    setup_logging(cfg.general.log_level, "text", journald=bool(os.environ.get("JOURNAL_STREAM")))
    if not cfg.web.enabled:
        logging.getLogger("mailguard").info("Dashboard ist deaktiviert ([web] enabled = false)")
        return 0
    from mailguard.webui import serve
    serve(args.config, args.env_file, args.listen or cfg.web.listen, args.port or cfg.web.port)
    return 0


def cmd_web_password(args) -> int:
    import getpass

    from mailguard.webui import hash_password
    while True:
        pw = getpass.getpass("Neues Dashboard-Passwort (mind. 8 Zeichen): ")
        if len(pw) < 8:
            print("Zu kurz.")
            continue
        if getpass.getpass("Wiederholen: ") != pw:
            print("Stimmt nicht überein.")
            continue
        break
    _set_option(args.config, "web", "password_hash", hash_password(pw))
    print("Passwort gespeichert. Anmelden unter http://<container-ip>:8080")
    return 0


def cmd_web_setup(args) -> int:
    """Install and start the dashboard service (root). Safe to run repeatedly."""
    if os.geteuid() != 0:
        print("mailguard web-setup muss als root ausgeführt werden", file=sys.stderr)
        return 1
    import shutil
    unit_src = Path(MAILGUARD_HOME) / "systemd" / "mailguard-web.service"
    if not unit_src.exists():
        print(f"{unit_src} fehlt – zuerst mailguard update", file=sys.stderr)
        return 1
    shutil.copyfile(unit_src, "/etc/systemd/system/mailguard-web.service")
    # read access to the service log for the "Dienst & Log" page
    subprocess.call(["usermod", "-a", "-G", "systemd-journal", "mailguard"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.call(["systemctl", "daemon-reload"])
    subprocess.call(["systemctl", "enable", "--now", "mailguard-web"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.call(["systemctl", "restart", "mailguard-web"])
    ok("Dienst mailguard-web eingerichtet und gestartet")
    _install_heal_units()
    from mailguard.inifile import IniEditor
    if not IniEditor.load(args.config).get("web", "password_hash", "") and not args.no_password:
        if sys.stdin.isatty():
            # runs as root here: drop to the service user for writing the config like everywhere else
            subprocess.call([sys.argv[0], "--config", args.config, "--env-file", args.env_file, "web-password"])
        else:
            warn("Noch kein Passwort gesetzt: mailguard web-password")
    port = IniEditor.load(args.config).get("web", "port", "8080") or "8080"
    try:
        ip = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()[0]
    except (OSError, IndexError):
        ip = "<container-ip>"
    print(f"Dashboard: http://{ip}:{port}")
    return 0


# -- relay (MX) --------------------------------------------------------------------

def _finding(f) -> None:
    if f.ok is True:
        ok(f.text)
    elif f.ok is False:
        fail(f.text)
    else:
        warn(f.text)


def cmd_relay(args) -> int:
    action = args.action
    if action == "run":
        return _relay_run(args)
    if action in ("apply", "setup", "setup-dns", "cert"):
        if os.geteuid() != 0:
            print(f"mailguard relay {action} muss als root ausgeführt werden", file=sys.stderr)
            return 1
        from mailguard.heal import root_lock
        with root_lock():
            if action == "setup":
                return _relay_setup(args)
            if action == "setup-dns":
                return _relay_setup_dns(guard=getattr(args, "guard", False))
            if action == "cert":
                return _relay_cert(args)
            return _relay_apply(_load(args, check_secrets=False), quiet=args.quiet)
    # missing secrets of unrelated mailboxes must not stop the relay configuration
    cfg = _load(args, check_secrets=False)
    if action == "status":
        return _relay_status(cfg)
    if action == "check-dns":
        from mailguard.relay.diagnose import check_dns, check_server, public_ip
        domains = [args.domain] if args.domain else [d.name for d in cfg.domains]
        if not domains:
            warn("Keine Domain konfiguriert ([domain:...])")
            return 1
        ip = public_ip()
        problems = 0
        print(C(BOLD, "Server"))
        for f in check_server(cfg):
            _finding(f)
            problems += f.ok is False
        for name in domains:
            print(C(BOLD, name))
            for f in check_dns(cfg, name, ip):
                _finding(f)
                problems += f.ok is False
        return 1 if problems else 0
    if action == "doctor":
        from mailguard.relay import setupcheck
        steps = setupcheck.run(cfg, run_delivery=not args.no_delivery)
        for n, st in enumerate(steps, 1):
            print(C(BOLD, f"{n}. {st.title}"))
            for f in st.findings:
                _finding(f)
            if st.status != "ok":
                for line in dict.fromkeys(st.fix):
                    print(f"      → {line}")
                for rec in dict.fromkeys(st.records):
                    print(f"        {rec}")
        good = sum(st.status == "ok" for st in steps)
        failed = [st.title for st in steps if st.status == "fail"]
        print()
        (fail if failed else ok)(f"{good} von {len(steps)} Schritten in Ordnung"
                                 + (f" – zu beheben: {', '.join(failed)}" if failed else ""))
        return 1 if failed else 0
    if action == "test-delivery":
        from mailguard.relay.diagnose import test_delivery
        dom = cfg.domain(args.domain)
        if dom is None:
            fail(f"Domain {args.domain} ist nicht konfiguriert")
            return 1
        findings = test_delivery(cfg, dom)
        for f in findings:
            _finding(f)
        return 1 if any(f.ok is False for f in findings) else 0
    if action == "report":
        from mailguard.db import open_database
        from mailguard.relay.report import run_reports
        db = open_database(cfg.general.database)
        n = run_reports(db, cfg, force=True)
        print(f"{n} Bericht(e) versendet" if n else "Keine neuen Mails in der Quarantäne – kein Bericht nötig")
        return 0
    return 1


def _relay_run(args) -> int:
    # an unrelated mailbox without password must not take the MX down (IMAP delivery reports it per mail)
    cfg = _load(args, check_secrets=False)
    setup_logging(cfg.general.log_level, cfg.general.log_format, cfg.general.log_file,
                  journald=bool(os.environ.get("JOURNAL_STREAM")))
    log = logging.getLogger("mailguard.relay")
    from mailguard.relay.service import RelayService

    def reload_config():
        load_env_file(args.env_file, override=True)
        try:
            return load_config(args.config, check_secrets=False)
        except ConfigError as exc:
            for p in exc.problems:
                log.error("Konfiguration: %s", p)
            return None

    svc = RelayService(cfg, _services, reload_config, [args.config, args.env_file])

    def handle_signal(signum, _frame):
        log.info("Signal %s empfangen – beende", signal.Signals(signum).name)
        svc.stop_event.set()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    log.info("mailguard-ai %s – Relay-Dienst startet", __version__)
    try:
        return svc.run_forever()
    finally:
        svc.stop()


def _relay_apply(cfg, quiet: bool = False) -> int:
    import shutil
    from mailguard.relay import postfix
    if not shutil.which("postconf"):
        if cfg.relay.enabled:
            fail("Postfix ist nicht installiert – zuerst: mailguard relay setup")
            return 1
        return 0
    try:
        changes = postfix.apply(cfg)
    except Exception as exc:
        fail(f"Postfix-Konfiguration fehlgeschlagen: {exc}")
        return 1
    if not quiet:
        if changes:
            for c in changes:
                ok(c)
            ok("Postfix neu geladen")
        else:
            ok("Postfix-Konfiguration ist aktuell")
    return 0


def _relay_status(cfg) -> int:
    from mailguard.db import open_database
    from mailguard.relay import postfix
    print(C(BOLD, "Relay-Modus (MX)"))
    print(f"  aktiv: {'ja' if cfg.relay.enabled else 'nein'} · Hostname: {cfg.relay.hostname or '–'} · "
          f"Port {cfg.relay.port}")
    for unit in ("postfix", "mailguard-relay"):
        state = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()
        (ok if state == "active" else warn)(f"{unit}: {state or 'unbekannt'}")
    for d in cfg.domains:
        target = d.deliver_to if d.delivery == "smtp" else "IMAP: " + ", ".join(
            sorted(set(d.mailbox_map.values()) | ({d.catchall_mailbox} if d.catchall_mailbox else set())))
        print(f"  {d.name}: {'aktiv' if d.enabled else 'aus'}{', Dry-Run' if d.dry_run else ''} → {target} "
              f"(Verdacht: {d.on_suspect}, Spam: {d.on_spam}, Phishing: {d.on_phishing})")
    q = postfix.queue_summary()
    if q["error"]:
        warn(f"Warteschlange: {q['error']}")
    else:
        print(f"  Warteschlange: {q['total']} Mail(s), davon {len(q['deferred'])} verzögert")
        for it in q["deferred"][:10]:
            print(f"    {it['id']} an {it['to']}: {it['reason'][:120]}")
    counts = open_database(cfg.general.database).quarantine_counts()
    print(f"  Quarantäne: {counts.get('held', 0)} zurückgehalten, {counts.get('released', 0)} freigegeben")
    learn = cfg.relay.learn_addresses()
    if learn:
        label = {"spam": "Spam", "ham": "kein Spam"}
        print("  Lern-Adressen (falsch bewertete Mails hierhin weiterleiten): "
              + ", ".join(f"{addr} ({label[kind]})" for addr, kind in learn.items()))
    else:
        print("  Lern-Adressen: aus (hostname oder learn_spam_address/learn_ham_address leer)")
    return 0


def cmd_heal(args) -> int:
    """Check and repair services, Postfix and DNS (root, called by mailguard-heal.timer/.path)."""
    if os.geteuid() != 0:
        print("mailguard heal muss als root ausgeführt werden", file=sys.stderr)
        return 1
    from dataclasses import asdict

    from mailguard import heal

    def mtimes() -> list[float]:
        return [os.stat(p).st_mtime if os.path.exists(p) else 0 for p in (args.config, args.env_file)]

    logging.basicConfig(level=logging.WARNING, format="%(message)s")
    system = heal.System(home=MAILGUARD_HOME)
    args.verbose = args.verbose or sys.stdin.isatty()
    for _ in range(3):
        before = mtimes()
        with heal.root_lock():
            load_env_file(args.env_file, override=True)
            problems: list[str] = []
            try:
                cfg = load_config(args.config, check_secrets=False)
            except ConfigError as exc:       # the dashboard must stay up so it can be corrected
                cfg, problems = None, exc.problems
            healer = heal.Healer(cfg, system)
            report = healer.run()
            if problems:
                report.bad("config", "config.ini ist fehlerhaft: " + "; ".join(problems))
            data = asdict(report)
            asked = heal.request_time()
            data["requested"] = asked > healer.memory.get("request", 0) or args.deep
            healer.memory["request"] = asked
            system.save_state(healer.memory)
        # database, notifications and network checks: as the service user, never as root
        try:
            subprocess.run([sys.argv[0], "--config", args.config, "--env-file", args.env_file, "health-record"],
                           input=json.dumps(data), text=True, timeout=300,
                           stderr=subprocess.DEVNULL if not args.verbose else None)
        except (OSError, subprocess.TimeoutExpired) as exc:
            warn(f"Status konnte nicht gespeichert werden: {exc}")
        for text in report.repairs:
            ok(f"Repariert: {text}")
        for item in report.items:
            if not item.ok:
                fail(item.text)
            elif args.verbose:
                ok(item.text)
        if mtimes() == before:               # saved again meanwhile? then once more with the new state
            break
    if args.verbose and not report.problems:
        ok("Alle Dienste laufen")
    return 1 if report.problems and args.verbose else 0


def cmd_health_record(args) -> int:
    """Second half of ``mailguard heal``: runs as the service user, reads the result from stdin."""
    from mailguard import heal
    from mailguard.db import open_database
    from mailguard.notify import Notifier
    report = json.load(sys.stdin)
    load_env_file(args.env_file, override=True)
    try:
        cfg = load_config(args.config, check_secrets=False)
    except ConfigError:
        cfg = None
    db = open_database(cfg.general.database if cfg else GeneralConfig().database)
    notifier = Notifier(cfg.notify) if cfg and cfg.notify.enabled else None
    heal.record(db, cfg, report, notifier)
    return 0


def _install_heal_units() -> None:
    """Self-healing runs on every installation; called by web-setup, i.e. on each install and update."""
    from mailguard import heal
    healer = heal.Healer(None, heal.System(home=MAILGUARD_HOME))
    healer.step_units()
    subprocess.call(["systemctl", "start", "--no-block", "mailguard-heal.service"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok("Selbstheilung aktiv (prüft alle 3 Minuten und nach jeder Änderung: mailguard-heal.timer)")


def _install_units(names: list[str]) -> None:
    from mailguard.heal import System
    System(home=MAILGUARD_HOME).install_units(names)


def _relay_setup(args) -> int:
    import shutil
    print(C(BOLD, "mailguard – Relay-Modus einrichten"))
    if not shutil.which("postconf"):
        print("  Postfix installieren…")
        from mailguard.heal import install_postfix
        if not install_postfix():
            fail("Installation von Postfix fehlgeschlagen")
            return 1
    ok("Postfix installiert")
    _relay_setup_dns()
    _install_units(["mailguard-relay.service"])
    _install_heal_units()
    ok("systemd-Units installiert (Konfigurationsänderungen werden automatisch an Postfix übergeben)")
    # postqueue (queue display in the dashboard) needs the postdrop group
    subprocess.call(["usermod", "-a", "-G", "postdrop", "mailguard"], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
    subprocess.call(["systemctl", "try-restart", "mailguard-web"], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
    cfg = _load(args, check_secrets=False)
    if _relay_apply(cfg) != 0:
        return 1
    subprocess.call(["systemctl", "enable", "mailguard-relay"], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
    subprocess.call(["systemctl", "restart", "mailguard-relay"])
    ok("Dienst mailguard-relay gestartet")
    if not cfg.relay.enabled:
        warn("Noch nicht aktiv: im Dashboard unter „Relay“ hostname und eine Domain eintragen und "
             "Relay aktivieren (oder [relay] enabled = true)")
    else:
        print("  Nächste Schritte: mailguard relay check-dns · mailguard relay test-delivery <domain>")
    return 0


GUARD_UNITS = ["mailguard-resolv-guard.service", "mailguard-resolv-guard.path"]


def _relay_setup_dns(guard: bool = False) -> int:
    """guard=True: called by mailguard-resolv-guard.path when /etc/resolv.conf changed."""
    from mailguard.relay.resolver import setup_local_resolver
    if not guard:
        print("  Eigenen DNS-Resolver einrichten (unbound, für Spamhaus-Abfragen)…")
    findings = setup_local_resolver(install=not guard)
    for f in findings:
        _finding(f)
    failed = any(f.ok is False for f in findings)
    if not guard and not failed and Path(MAILGUARD_HOME, "systemd", GUARD_UNITS[1]).exists():
        _install_units(GUARD_UNITS)
        subprocess.call(["systemctl", "enable", "--now", GUARD_UNITS[1]],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ok("Wächter aktiv: wird /etc/resolv.conf überschrieben, stellt mailguard sie wieder auf 127.0.0.1")
    return 1 if failed else 0


def _relay_cert(args) -> int:
    import shutil
    cfg = _load(args, check_secrets=False)
    host = cfg.relay.hostname
    if not host:
        fail("[relay] hostname fehlt")
        return 1
    if not shutil.which("certbot"):
        r = subprocess.run(["apt-get", "install", "-y", "-q", "certbot"],
                           env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
        if r.returncode != 0:
            fail("certbot konnte nicht installiert werden")
            return 1
    print(f"  Zertifikat für {host} anfordern (Port 80 muss von außen auf den Container zeigen)…")
    cmd = ["certbot", "certonly", "--standalone", "--non-interactive", "--agree-tos", "-d", host,
           "--deploy-hook", "postfix reload"]
    cmd += ["-m", args.email] if args.email else ["--register-unsafely-without-email"]
    if subprocess.run(cmd).returncode != 0:
        fail("Zertifikat konnte nicht ausgestellt werden")
        return 1
    ok("Zertifikat ausgestellt – wird automatisch erneuert")
    return _relay_apply(cfg)


def cmd_quarantine(args) -> int:
    cfg = _load(args, check_secrets=False)
    from mailguard.db import open_database
    from mailguard.learning import Learner
    from mailguard.relay.quarantine import Quarantine
    db = open_database(cfg.general.database)
    q = Quarantine(db, cfg.general.database, cfg.relay.reinject_port, Learner(db, cfg.learning))
    if args.action == "list":
        rows = db.quarantine_list(state=None if args.all else "held", limit=args.limit)
        if not rows:
            print("Quarantäne ist leer")
        for r in rows:
            rcpts = ", ".join(json.loads(r["recipients"]))
            print(f"#{r['id']:<5} {r['created_at'][:16].replace('T', ' ')}  {r['state']:<8} "
                  f"{VERDICT_LABELS.get(r['verdict'], r['verdict']):<9} {r['score']:>5g}  "
                  f"{(r['from_addr'] or r['envelope_from'] or '?')[:35]:<35} → {rcpts[:40]}  {(r['subject'] or '')[:50]}")
        return 0
    row = db.quarantine_get(args.id)
    if row is None:
        fail(f"#{args.id} gibt es nicht")
        return 1
    if args.action == "show":
        print(f"#{row['id']} {row['state']} – {VERDICT_LABELS.get(row['verdict'])} (Score {row['score']:g})")
        print(f"Client-IP: {row['client_ip']} · Envelope-From: {row['envelope_from']}")
        for reason in json.loads(row["reasons"]):
            print(f"  - {reason}")
        if row["state"] == "held":
            raw = q.raw(row)
            print("\n" + raw.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace"))
        return 0
    try:
        if args.action == "release":
            ok(f"#{args.id} freigegeben: {q.release(args.id)}")
        elif args.action == "delete":
            q.delete(args.id)
            ok(f"#{args.id} gelöscht")
    except Exception as exc:
        fail(str(exc))
        return 1
    return 0


def cmd_config(args) -> int:
    from mailguard.configui import run_ui
    return run_ui(args.config, args.env_file)


def cmd_version(_args) -> int:
    print(f"mailguard-ai {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mailguard", description="KI-gestützter IMAP-Spamfilter")
    p.add_argument("--config", default=os.environ.get("MAILGUARD_CONFIG", DEFAULT_CONFIG_PATH),
                   help=f"Pfad zur Config (Default: {DEFAULT_CONFIG_PATH})")
    p.add_argument("--env-file", default=os.environ.get("MAILGUARD_ENV_FILE", DEFAULT_ENV_PATH),
                   help="Datei mit Secrets (KEY=VALUE)")
    p.add_argument("--version", action="version", version=f"mailguard-ai {__version__}")
    sub = p.add_subparsers(dest="command", metavar="<befehl>")

    sub.add_parser("run", help="Dienst starten (wird von systemd genutzt)").set_defaults(func=cmd_run)

    sub.add_parser("config", help="Konfigurationsmenü öffnen (wie mailguard-config)").set_defaults(func=cmd_config)

    s = sub.add_parser("check-config", help="Config prüfen, IMAP-Login und KI testen")
    s.add_argument("--no-connect", action="store_true", help="keine IMAP-/KI-Verbindung testen")
    s.add_argument("--notify", action="store_true", help="zusätzlich Testbenachrichtigung senden")
    s.add_argument("--fix", action="store_true", help="veraltete Optionen ohne Rückfrage entfernen")
    s.set_defaults(func=cmd_check_config)

    s = sub.add_parser("detect-authserv", help="authserv-id des Providers aus empfangenen Mails ermitteln")
    s.add_argument("mailbox", nargs="?", help="nur dieses Postfach (Default: alle)")
    s.add_argument("--limit", type=int, default=30, help="so viele neueste Mails je Postfach auswerten")
    s.add_argument("-y", "--yes", action="store_true", help="ohne Rückfrage in die Config schreiben")
    s.set_defaults(func=cmd_detect_authserv)

    s = sub.add_parser("test", help="eine .eml-Datei offline bewerten")
    s.add_argument("file")
    s.add_argument("--no-llm", action="store_true", help="ohne KI-Analyse")
    s.add_argument("--force-llm", action="store_true", help="KI auch außerhalb der Grauzone fragen")
    s.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_test)

    s = sub.add_parser("stats", help="Statistik anzeigen")
    s.add_argument("--days", type=int, default=7)
    s.set_defaults(func=cmd_stats)

    s = sub.add_parser("recent", help="zuletzt bewertete Mails anzeigen")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--mailbox")
    s.add_argument("-v", "--verbose", action="store_true", help="mit Begründungen")
    s.set_defaults(func=cmd_recent)

    s = sub.add_parser("list", help="Allow- oder Blocklist anzeigen")
    s.add_argument("kind", choices=["allow", "block"])
    s.set_defaults(func=cmd_list)

    for kind in ("allow", "block"):
        s = sub.add_parser(kind, help=f"{'Allow' if kind == 'allow' else 'Block'}list bearbeiten")
        s.add_argument("action", choices=["add", "remove"])
        s.add_argument("value", help="E-Mail-Adresse oder Domain")
        s.add_argument("--note")
        s.set_defaults(func=cmd_listedit, kind=kind)

    s = sub.add_parser("rescan", help="Postfach erneut bewerten")
    s.add_argument("mailbox")
    s.add_argument("--days", type=int, required=True)
    s.add_argument("--force", action="store_true", help="auch bereits bewertete Mails")
    s.add_argument("--dry-run", action="store_true", help="nur bewerten, nichts verschieben")
    s.set_defaults(func=cmd_rescan)

    sub.add_parser("migrate", help="Datenbank-Migrationen ausführen").set_defaults(func=cmd_migrate)

    s = sub.add_parser("backup", help="Datenbank sichern")
    s.add_argument("dest")
    s.set_defaults(func=cmd_backup)

    s = sub.add_parser("update", help="auf neue Version aktualisieren (root)")
    s.add_argument("ref", nargs="?", help="Branch oder Tag, z. B. v0.2.0")
    s.set_defaults(func=cmd_update)

    s = sub.add_parser("learn", help="Lernfunktion: Status, Vortrainieren, Zurücksetzen")
    lsub = s.add_subparsers(dest="action", required=True, metavar="<aktion>")
    ls = lsub.add_parser("status", help="Lernstand und Absender-Reputation anzeigen")
    ls.add_argument("--limit", type=int, default=20)
    lb = lsub.add_parser("bootstrap", help="Bayes-Filter einmalig aus vorhandenen Ordnern trainieren")
    lb.add_argument("mailbox")
    lb.add_argument("--spam-folder", help="Ordner mit Spam (Default: spam_folder des Postfachs)")
    lb.add_argument("--ham-folder", help="Ordner mit erwünschten Mails (Default: erster überwachter Ordner)")
    lb.add_argument("--limit", type=int, default=300, help="höchstens so viele (neueste) Mails je Ordner")
    lr = lsub.add_parser("reset", help="Gelerntes löschen")
    lr.add_argument("what", choices=["all", "bayes", "reputation"])
    s.set_defaults(func=cmd_learn)

    s = sub.add_parser("test-llm", help="Testanfrage an die KI senden und Dauer messen")
    s.add_argument("file", nargs="?", help="optionale .eml-Datei (sonst Beispiel-Phishing)")
    s.set_defaults(func=cmd_test_llm)

    s = sub.add_parser("local-llm", help="KI-Stufe auf ein lokales Ollama-Modell umstellen")
    s.add_argument("--model", default="qwen3.5:4b")
    s.add_argument("--base-url", default="http://127.0.0.1:11434")
    s.set_defaults(func=cmd_local_llm)

    s = sub.add_parser("web", help="Web-Dashboard starten (wird von systemd genutzt)")
    s.add_argument("--listen")
    s.add_argument("--port", type=int)
    s.set_defaults(func=cmd_web)
    sub.add_parser("web-password", help="Passwort für das Web-Dashboard setzen").set_defaults(func=cmd_web_password)
    s = sub.add_parser("web-setup", help="Web-Dashboard als Dienst einrichten (root)")
    s.add_argument("--no-password", action="store_true", help="nicht nach einem Passwort fragen")
    s.set_defaults(func=cmd_web_setup)

    s = sub.add_parser("heal", help="Dienste, Postfix und DNS prüfen und reparieren (root, läuft automatisch)")
    s.add_argument("-v", "--verbose", action="store_true", help="auch anzeigen, was in Ordnung ist")
    s.add_argument("--deep", action="store_true", help="DNS-Einträge, Blocklisten und Zustellziele sofort mitprüfen")
    s.set_defaults(func=cmd_heal)
    sub.add_parser("health-record").set_defaults(func=cmd_health_record)

    s = sub.add_parser("relay", help="Relay-Modus (MX): einrichten, Status, Diagnose")
    rsub = s.add_subparsers(dest="action", required=True, metavar="<aktion>")
    rsub.add_parser("run", help="Relay-Dienst starten (wird von systemd genutzt)")
    rsub.add_parser("setup", help="Postfix und Dienste installieren (root)")
    rdns = rsub.add_parser("setup-dns", help="eigenen DNS-Resolver (unbound) für Spamhaus einrichten (root)")
    rdns.add_argument("--guard", action="store_true", help=argparse.SUPPRESS)
    ra = rsub.add_parser("apply", help="Postfix-Konfiguration aus config.ini erzeugen (root)")
    ra.add_argument("-q", "--quiet", action="store_true")
    rc = rsub.add_parser("cert", help="Let's-Encrypt-Zertifikat für hostname holen (root, Port 80)")
    rc.add_argument("--email", help="Kontaktadresse für Let's Encrypt (optional)")
    rsub.add_parser("status", help="Dienste, Domains, Warteschlange, Quarantäne")
    rd = rsub.add_parser("check-dns", help="MX/A/PTR-Einträge prüfen")
    rd.add_argument("domain", nargs="?")
    rdoc = rsub.add_parser("doctor", help="Einrichtung Schritt für Schritt prüfen (wie im Dashboard)")
    rdoc.add_argument("--no-delivery", action="store_true", help="Zustellziele nicht testen")
    rt = rsub.add_parser("test-delivery", help="Zustellziel einer Domain testen")
    rt.add_argument("domain")
    rsub.add_parser("report", help="Quarantänebericht jetzt versenden")
    s.set_defaults(func=cmd_relay)

    s = sub.add_parser("quarantine", help="Quarantäne des Relay-Modus")
    qsub = s.add_subparsers(dest="action", required=True, metavar="<aktion>")
    ql = qsub.add_parser("list", help="zurückgehaltene Mails anzeigen")
    ql.add_argument("--all", action="store_true", help="auch freigegebene/gelöschte")
    ql.add_argument("--limit", type=int, default=50)
    for name, text in (("show", "Details und Header"), ("release", "freigeben und zustellen"),
                       ("delete", "löschen (als Spam bestätigt)")):
        qp = qsub.add_parser(name, help=text)
        qp.add_argument("id", type=int)
    s.set_defaults(func=cmd_quarantine)

    sub.add_parser("version", help="Version anzeigen").set_defaults(func=cmd_version)
    return p


SERVICE_USER = "mailguard"


def _drop_privileges(args) -> None:
    """When called as root, run as the service user so DB/log files keep the right owner."""
    if os.geteuid() != 0 or args.command in ("update", "version", "config", "local-llm", "web-setup", "heal"):
        return
    # doctor stays root: it looks at root-only things like /etc/letsencrypt and only reads
    if args.command == "relay" and args.action in ("apply", "setup", "setup-dns", "cert", "doctor"):
        return
    import pwd
    try:
        pw = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return  # not installed as a service (e.g. development checkout)
    load_env_file(args.env_file)
    if args.command in ("test", "test-llm") and getattr(args, "file", None):
        args.raw_bytes = Path(args.file).read_bytes()
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ["HOME"] = pw.pw_dir


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 1
    try:
        _drop_privileges(args)
    except OSError as exc:
        print(f"Fehler: {exc}", file=sys.stderr)
        return 1
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
