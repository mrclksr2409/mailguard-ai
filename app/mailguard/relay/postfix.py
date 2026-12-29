"""Postfix configuration for the relay mode (runs as root: ``mailguard relay apply``).

Everything mailguard needs is derived from config.ini: lookup tables below
/etc/postfix/mailguard, a handful of main.cf parameters (set with postconf -e)
and the master.cf services (postconf -M). Only what differs is changed;
Postfix is reloaded only if something changed. Applying is idempotent.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

POSTFIX_DIR = "/etc/postfix"
MAP_SUBDIR = "mailguard"
SNAKEOIL = ("/etc/ssl/certs/ssl-cert-snakeoil.pem", "/etc/ssl/private/ssl-cert-snakeoil.key")


# The target server refuses *us* (blocklist, HELO, reverse DNS), not the mail or the recipient.
# Postfix would treat its 5xx as final: mails bounce and valid recipients are rejected with 550.
# As a temporary error the sender keeps the mail and tries again until the cause is fixed.
_SERVER_REFUSED = (
    r"blocked using|block ?list|black ?list|dnsbl|spamhaus|spamcop|barracudacentral|"
    r"client host (\[[^]]*\] )?(rejected|blocked)|helo command rejected|reverse (dns|hostname)|"
    r"(poor|bad|low) reputation"
)
DELIVERY_STATUS_FILTER = rf"/^5(\.[0-9]+\.[0-9]+ .*(said|refused to talk to me): .*({_SERVER_REFUSED}).*)$/ 4$1" + "\n"


@dataclass
class Plan:
    maps: dict[str, str] = field(default_factory=dict)          # file name -> content
    secret_maps: set[str] = field(default_factory=set)          # written with mode 600
    plain_maps: set[str] = field(default_factory=set)           # regexp tables, no postmap needed
    main: dict[str, str] = field(default_factory=dict)          # main.cf parameter -> value
    map_lines: dict[str, int] = field(default_factory=dict)     # file name -> expected number of lines
    master: dict[str, str] = field(default_factory=dict)        # "service/type" -> master.cf line
    master_remove: list[str] = field(default_factory=list)      # "service/type"
    notes: list[str] = field(default_factory=list)


def _exists(path: Path) -> bool:
    """exists() that raises PermissionError instead of guessing – certificate folders are root-only."""
    try:
        path.stat()
        return True
    except PermissionError:
        raise
    except OSError:
        return False


def tls_files(relay) -> tuple[str, str]:
    """Certificate for Postfix. Raises PermissionError when not run as root and the folder is root-only."""
    if relay.tls_cert_file and _exists(Path(relay.tls_cert_file)) and _exists(Path(relay.tls_key_file)):
        return relay.tls_cert_file, relay.tls_key_file
    le = Path("/etc/letsencrypt/live") / relay.hostname
    if relay.hostname and _exists(le / "fullchain.pem"):
        return str(le / "fullchain.pem"), str(le / "privkey.pem")
    if _exists(Path(SNAKEOIL[0])) and _exists(Path(SNAKEOIL[1])):
        return SNAKEOIL
    return "", ""


def render(cfg, postfix_dir: str = POSTFIX_DIR, tls: tuple[str, str] | None = None) -> Plan:
    relay = cfg.relay
    maps_dir = f"{postfix_dir}/{MAP_SUBDIR}"
    plan = Plan()
    domains = [d for d in cfg.domains if d.enabled]

    relay_domains, transport, recipients, access, tls_policy, sasl = [], [], [], [], [], []
    for d in domains:
        relay_domains.append(f"{d.name}\tOK")
        if d.delivery == "imap":
            transport.append(f"{d.name}\tlmtp:inet:127.0.0.1:{relay.lmtp_port}")
            recipients += [f"{a}\tOK" for a in sorted(d.mailbox_map)]
            if d.catchall_mailbox:
                recipients.append(f"@{d.name}\tOK")
            continue
        nexthop = f"[{d.deliver_host}]:{d.deliver_port}"
        transport.append(f"{d.name}\tsmtp:{nexthop}")
        if d.recipients == "list":
            recipients += [f"{a}\tOK" for a in sorted(set(d.recipient_list))]
        else:
            recipients.append(f"@{d.name}\tOK")
            if d.recipients == "verify":
                access.append(f"{d.name}\treject_unverified_recipient")
        if d.deliver_tls != "may":
            tls_policy.append(f"{nexthop}\t{d.deliver_tls}")
        if d.deliver_username:
            sasl.append(f"{nexthop}\t{d.deliver_username}:{d.deliver_password}")

    # learn addresses (spam@<hostname> …): accepted, read by the milter, then discarded by Postfix
    learn = relay.learn_addresses()
    if learn and relay.hostname not in {d.name for d in domains}:
        relay_domains.append(f"{relay.hostname}\tOK")
        transport.append(f"{relay.hostname}\tdiscard:")
        recipients += [f"{a}\tOK" for a in sorted(learn)]

    header = "# erzeugt von mailguard (mailguard relay apply) – nicht von Hand ändern\n"
    for name, lines in (("relay_domains", relay_domains), ("transport", transport),
                        ("relay_recipients", recipients), ("recipient_access", access),
                        ("tls_policy", tls_policy), ("sasl_passwd", sasl)):
        plan.maps[name] = header + "".join(line + "\n" for line in lines)
        plan.map_lines[name] = len(lines) + 1
    plan.secret_maps.add("sasl_passwd")
    plan.maps["delivery_status"] = header + DELIVERY_STATUS_FILTER
    plan.plain_maps.add("delivery_status")

    def m(name: str) -> str:
        return f"hash:{maps_dir}/{name}"

    cert, key = tls if tls is not None else tls_files(relay)
    main = {
        "compatibility_level": "3.6",
        "biff": "no",
        "append_dot_mydomain": "no",
        "myhostname": relay.hostname or "localhost",
        "myorigin": "$myhostname",
        "mydestination": "localhost",
        "mynetworks": "127.0.0.0/8 [::1]/128",
        "inet_interfaces": relay.listen if relay.enabled else "loopback-only",
        "inet_protocols": "all",
        "smtpd_banner": "$myhostname ESMTP",
        "relay_domains": m("relay_domains"),
        "relay_recipient_maps": m("relay_recipients"),
        "transport_maps": m("transport"),
        "smtpd_relay_restrictions": "permit_mynetworks, reject_unauth_destination",
        "smtpd_recipient_restrictions": (f"permit_mynetworks, reject_unauth_destination, "
                                         f"reject_non_fqdn_recipient, check_recipient_access {m('recipient_access')}"),
        "smtpd_helo_required": "yes",
        "disable_vrfy_command": "yes",
        "unverified_recipient_reject_code": "550",
        # a mailbox created at the provider a minute ago must not stay "unknown" for hours
        "address_verify_negative_expire_time": "1h",
        "address_verify_negative_refresh_time": "5m",
        "smtp_delivery_status_filter": f"regexp:{maps_dir}/delivery_status",
        "message_size_limit": str(relay.max_message_size_mb * 1024 * 1024),
        "mailbox_size_limit": "0",
        "smtpd_client_connection_rate_limit": "30",
        "smtpd_client_message_rate_limit": "60",
        "smtpd_milters": f"inet:127.0.0.1:{relay.milter_port}" if relay.enabled else "",
        "non_smtpd_milters": "",
        "milter_default_action": relay.on_failure,
        "milter_protocol": "6",
        "milter_connect_timeout": "10s",
        "milter_command_timeout": "60s",
        "milter_content_timeout": f"{max(300, relay.smtp_time_budget + 120)}s",
        "smtp_tls_security_level": "may",
        "smtp_tls_CAfile": "/etc/ssl/certs/ca-certificates.crt",
        "smtp_tls_policy_maps": m("tls_policy"),
        "smtp_tls_loglevel": "1",
        "smtp_sasl_auth_enable": "yes",
        "smtp_sasl_password_maps": m("sasl_passwd"),
        "smtp_sasl_security_options": "noanonymous",
        "smtp_sasl_tls_security_options": "noanonymous",
        "lmtp_tls_security_level": "none",
        "postscreen_access_list": "permit_mynetworks",
        "postscreen_dnsbl_sites": "zen.spamhaus.org=127.0.0.[2..11]*3, bl.spamcop.net=127.0.0.2*1",
        "postscreen_dnsbl_threshold": "3",
        "postscreen_dnsbl_action": "enforce",
        "postscreen_greet_action": "enforce",
    }
    if cert:
        main.update({"smtpd_tls_cert_file": cert, "smtpd_tls_key_file": key, "smtpd_tls_security_level": "may",
                     "smtpd_tls_loglevel": "1", "smtpd_tls_received_header": "yes"})
    else:
        main.update({"smtpd_tls_cert_file": "", "smtpd_tls_key_file": "", "smtpd_tls_security_level": "none"})
        plan.notes.append("Kein TLS-Zertifikat gefunden – eingehende Verbindungen laufen unverschlüsselt")
    if relay.tls_cert_file and cert != relay.tls_cert_file:
        plan.notes.append(f"Zertifikat {relay.tls_cert_file} oder der Schlüssel fehlt – Ersatz: {cert or 'keiner'}")
    plan.main = main

    port = str(relay.port)
    listener = f"{port}" if port != "25" else "smtp"
    if relay.postscreen:
        plan.master[f"{listener}/inet"] = f"{listener} inet n - n - 1 postscreen"
        plan.master["smtpd/pass"] = "smtpd pass - - n - - smtpd"
        plan.master["dnsblog/unix"] = "dnsblog unix - - n - 0 dnsblog"
        plan.master["tlsproxy/unix"] = "tlsproxy unix - - n - 0 tlsproxy"
    else:
        plan.master[f"{listener}/inet"] = f"{listener} inet n - n - - smtpd"
        plan.master_remove.append("smtpd/pass")
    if listener != "smtp":
        plan.master_remove.append("smtp/inet")
    reinject = f"127.0.0.1:{relay.reinject_port}"
    plan.master[f"{reinject}/inet"] = (
        f"{reinject} inet n - n - - smtpd -o syslog_name=postfix/reinject -o smtpd_milters= "
        "-o receive_override_options=no_milters -o mynetworks=127.0.0.0/8 "
        "-o smtpd_client_restrictions= -o smtpd_helo_restrictions= -o smtpd_sender_restrictions= "
        "-o smtpd_relay_restrictions=permit_mynetworks,reject "
        "-o smtpd_recipient_restrictions=permit_mynetworks,reject")
    _reject_control_chars(plan)
    return plan


def _reject_control_chars(plan: Plan) -> None:
    """config.ini is writable by the service user, this runs as root: a line break smuggled into a
    value (INI continuation lines) must not become an extra Postfix setting or map entry."""
    expected = {name: content.count("\n") for name, content in plan.maps.items()}
    for name, n in plan.map_lines.items():
        if expected[name] != n:
            raise ValueError(f"Unerlaubter Zeilenumbruch in der Konfiguration (Tabelle {name})")
    for key, value in plan.main.items():
        if any(ord(c) < 32 for c in value):
            raise ValueError(f"Unerlaubtes Steuerzeichen in der Konfiguration ({key})")


Runner = Callable[..., subprocess.CompletedProcess]


def _run(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)


def _norm(line: str) -> str:
    return " ".join(line.split())


def apply(cfg, postfix_dir: str = POSTFIX_DIR, run: Runner = _run, reload: bool = True) -> list[str]:
    """Bring Postfix in line with the configuration. Returns a list of changes made."""
    changes: list[str] = []
    main_cf = Path(postfix_dir) / "main.cf"
    if not main_cf.exists():
        template = Path("/usr/share/postfix/main.cf.debian")
        if template.exists():
            shutil.copyfile(template, main_cf)
        else:
            main_cf.write_text("# main.cf – angelegt von mailguard\n", encoding="utf-8")
        changes.append("main.cf angelegt")

    plan = render(cfg, postfix_dir)
    maps_dir = Path(postfix_dir) / MAP_SUBDIR
    maps_dir.mkdir(mode=0o755, exist_ok=True)
    # Written before anything changes and removed once Postfix took it over. If a run dies in
    # between, the next one knows that Postfix still works with the old settings.
    pending = maps_dir / ".pending"
    interrupted = pending.exists()
    pending.touch()
    for name, content in plan.maps.items():
        path = maps_dir / name
        mode = 0o600 if name in plan.secret_maps else 0o644
        old = path.read_text(encoding="utf-8") if path.exists() else None
        if old != content:
            tmp = path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.chmod(tmp, mode)
            os.replace(tmp, path)
            changes.append(f"Tabelle {name} aktualisiert")
        if name in plan.plain_maps:
            continue
        if old != content or not (maps_dir / f"{name}.db").exists():
            r = run(["postmap", f"hash:{path}"])
            if r.returncode != 0:
                raise RuntimeError(f"postmap {name}: {r.stderr.strip()}")
            if name in plan.secret_maps:
                os.chmod(maps_dir / f"{name}.db", 0o600)

    r = run(["postconf", "-c", postfix_dir, "-h", *plan.main.keys()])
    current_values = r.stdout.splitlines() if r.returncode == 0 else []
    current = dict(zip(plan.main.keys(), current_values)) if len(current_values) == len(plan.main) else {}
    updates = [f"{k}={v}" for k, v in plan.main.items() if current.get(k) != v]
    # Postfix only binds its listeners at start: a reload keeps the old interfaces
    needs_restart = any(u.split("=", 1)[0] in RESTART_PARAMS for u in updates)
    if updates:
        r = run(["postconf", "-c", postfix_dir, "-e", *updates])
        if r.returncode != 0:
            raise RuntimeError(f"postconf -e: {r.stderr.strip()}")
        changes.append("main.cf: " + ", ".join(u.split("=", 1)[0] for u in updates))

    for svc, line in plan.master.items():
        r = run(["postconf", "-c", postfix_dir, "-M", svc])
        if _norm(r.stdout) != _norm(line):
            r = run(["postconf", "-c", postfix_dir, "-Me", f"{svc}={line}"])
            if r.returncode != 0:
                raise RuntimeError(f"postconf -M {svc}: {r.stderr.strip()}")
            changes.append(f"master.cf: {svc}")
    for svc in plan.master_remove:
        r = run(["postconf", "-c", postfix_dir, "-M", svc])
        if r.stdout.strip():
            run(["postconf", "-c", postfix_dir, "-MX", svc])
            changes.append(f"master.cf: {svc} entfernt")
    # dedicated container: no chroot (avoids copying resolv.conf & co. into the spool)
    r = run(["postconf", "-c", postfix_dir, "-F", "*/*/chroot"])
    if any(line.rsplit("=", 1)[-1].strip() not in ("n", "-") for line in r.stdout.splitlines() if "=" in line):
        run(["postconf", "-c", postfix_dir, "-Fe", "*/*/chroot=n"])
        changes.append("master.cf: chroot aus")

    for note in plan.notes:
        log.warning(note)
    if interrupted and not changes:
        changes.append("Änderungen eines abgebrochenen Laufs übernommen")
    if changes and reload:
        r = run(["postfix", "-c", postfix_dir, "check"])
        if r.returncode != 0:
            raise RuntimeError(f"postfix check: {(r.stderr or r.stdout).strip()}")
        restart_postfix(run, full=needs_restart or interrupted)
    pending.unlink(missing_ok=True)
    return changes


def _has_systemd() -> bool:
    return os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None


# main.cf parameters that only take effect on a full restart, not on "postfix reload"
RESTART_PARAMS = {"inet_interfaces", "inet_protocols"}


def restart_postfix(run: Runner = _run, full: bool = False) -> None:
    if _has_systemd():
        run(["systemctl", "enable", "postfix"])
        state = run(["systemctl", "is-active", "postfix"]).stdout.strip()
        r = run(["systemctl", "reload" if state == "active" and not full else "restart", "postfix"])
    else:
        running = run(["postfix", "status"]).returncode == 0
        if running and full:
            run(["postfix", "stop"])
            running = False
        r = run(["postfix", "reload" if running else "start"])
    if r.returncode != 0:
        raise RuntimeError(f"Postfix (neu) starten fehlgeschlagen: {(r.stderr or r.stdout).strip()}")


def queue_summary(run: Runner = _run) -> dict:
    """Number of queued mails and the deferred ones with their reason (postqueue -j)."""
    import json
    try:
        r = run(["postqueue", "-j"], timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error": str(exc), "total": 0, "deferred": []}
    if r.returncode != 0:
        return {"error": (r.stderr or "").strip() or "postqueue nicht verfügbar", "total": 0, "deferred": []}
    items = []
    for line in r.stdout.splitlines():
        try:
            items.append(json.loads(line))
        except ValueError:
            continue
    deferred = []
    for it in items:
        if it.get("queue_name") == "deferred":
            for rc in it.get("recipients", []):
                deferred.append({"id": it.get("queue_id"), "to": rc.get("address"), "from": it.get("sender"),
                                 "reason": rc.get("delay_reason", ""), "arrival": it.get("arrival_time")})
    return {"error": "", "total": len(items), "deferred": deferred}


def flush_queue(run: Runner = _run) -> str:
    r = run(["postqueue", "-f"], timeout=20)
    return (r.stderr or r.stdout).strip()
