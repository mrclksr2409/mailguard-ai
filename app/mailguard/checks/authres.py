"""Evaluate Authentication-Results headers written by the trusted provider.

Only the topmost header whose authserv-id matches ``trusted_authserv_id`` is
used; anything else could have been forged by the sender. The parsed results
are put into ``ctx.state['authres']`` for the SPF/DKIM/DMARC/ARC checks.
"""

from __future__ import annotations

import re

from mailguard.checks import CheckContext, CheckResult

NAME = "authres"

_COMMENT_RE = re.compile(r"\([^()]*\)")


def _strip_comments(value: str) -> str:
    prev = None
    while prev != value:
        prev = value
        value = _COMMENT_RE.sub(" ", value)
    return value


def parse_authres(value: str) -> tuple[str, list[dict]]:
    """Parse one Authentication-Results header into (authserv_id, [results])."""
    value = " ".join(_strip_comments(value).split())
    parts = [p.strip() for p in value.split(";")]
    authserv = parts[0].split()[0].lower() if parts and parts[0] else ""
    results = []
    for part in parts[1:]:
        if not part or "=" not in part:
            continue
        tokens = part.split()
        method, _, result = tokens[0].partition("=")
        entry = {"method": method.lower(), "result": result.lower().strip('"')}
        for tok in tokens[1:]:
            if "=" in tok:
                k, _, v = tok.partition("=")
                entry[k.lower()] = v.strip('"').lower()
        results.append(entry)
    return authserv, results


def trusted_authserv_ids(value: str) -> set[str]:
    """trusted_authserv_id may list several ids (mailboxes at different providers)."""
    return {v.strip().lower() for v in (value or "").split(",") if v.strip()}


def topmost_authserv(msg) -> str | None:
    """authserv-id of the topmost Authentication-Results header (added by the receiving provider)."""
    headers = msg.headers("Authentication-Results")
    if not headers:
        return None
    authserv, results = parse_authres(headers[0])
    if not authserv or not any(r["method"] in ("spf", "dkim", "dmarc") for r in results):
        return None
    return authserv


def scan_authserv(mb, limit: int = 30):
    """Connect to a mailbox and count the topmost authserv-ids of the newest mails.

    Returns (Counter, number_of_mails). Raises on connection errors."""
    from collections import Counter

    from mailguard.collector import connect
    from mailguard.message import parse_message
    counts: Counter = Counter()
    total = 0
    client = connect(mb, timeout=30)
    try:
        client.select_folder(mb.watch_folders[0], readonly=True)
        uids = sorted(client.search(["ALL"]))[-limit:]
        for i in range(0, len(uids), 50):
            for entry in client.fetch(uids[i:i + 50], [b"BODY.PEEK[HEADER]"]).values():
                head = entry.get(b"BODY[HEADER]")
                if not head:
                    continue
                total += 1
                found = topmost_authserv(parse_message(head))
                if found:
                    counts[found] += 1
    finally:
        try:
            client.logout()
        except Exception:
            pass
    return counts, total


def pick_authserv(counts, total: int) -> str | None:
    """The clear majority id, or None if the result is ambiguous."""
    if not counts:
        return None
    best, n = counts.most_common(1)[0]
    return best if n >= max(3, 0.6 * total) else None


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    if ctx.relay:
        res.skipped = True
        res.info("Relay-Modus: SPF/DKIM/DMARC werden selbst geprüft, fremde Authentication-Results ignoriert")
        return res
    trusted_ids = trusted_authserv_ids(ctx.config.checks.trusted_authserv_id)
    if not trusted_ids:
        res.skipped = True
        res.info("Kein trusted_authserv_id konfiguriert – Provider-Header werden ignoriert")
        return res

    for header in msg.headers("Authentication-Results"):
        authserv, results = parse_authres(header)
        if authserv not in trusted_ids:
            continue
        trusted = authserv
        parsed: dict = {"spf": None, "dkim": [], "dmarc": None, "arc": None}
        for r in results:
            m = r["method"]
            if m == "spf":
                domain = r.get("smtp.mailfrom", "")
                if "@" in domain:
                    domain = domain.rsplit("@", 1)[1]
                parsed["spf"] = {"result": r["result"], "domain": domain or r.get("smtp.helo", "")}
            elif m == "dkim":
                d = r.get("header.d") or r.get("header.i", "").lstrip("@").split("@")[-1]
                parsed["dkim"].append({"result": r["result"], "domain": d})
            elif m == "dmarc":
                parsed["dmarc"] = {"result": r["result"], "domain": r.get("header.from", "")}
            elif m == "arc":
                parsed["arc"] = {"result": r["result"]}
        ctx.state["authres"] = parsed
        summary = []
        if parsed["spf"]:
            summary.append(f"spf={parsed['spf']['result']}")
        for d in parsed["dkim"]:
            summary.append(f"dkim={d['result']}" + (f"({d['domain']})" if d["domain"] else ""))
        if parsed["dmarc"]:
            summary.append(f"dmarc={parsed['dmarc']['result']}")
        if parsed["arc"]:
            summary.append(f"arc={parsed['arc']['result']}")
        res.info(f"Authentication-Results von {trusted}: {', '.join(summary) or 'leer'}")
        return res

    res.info(f"Kein Authentication-Results-Header von {', '.join(sorted(trusted_ids))} gefunden – eigene Prüfung")
    return res
