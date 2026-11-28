"""Local allow/block lists from the config and learned entries in SQLite.

An allowlist entry is ignored when the sender authentication failed - otherwise
a forged mail from a trusted address would slip through.
"""

from __future__ import annotations

from mailguard.checks import TAG_ALLOWLISTED, TAG_BLOCKLISTED, CheckContext, CheckResult

NAME = "lists"


def _match(value_list: list[str], addr: str, domain: str) -> str | None:
    if addr and addr in value_list:
        return addr
    if domain:
        parts = domain.split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in value_list:
                return cand
    return None


def lookup(msg, ctx: CheckContext) -> tuple[str, str, str] | None:
    """Return (kind, value, source) for the sender, or None."""
    addr, dom = msg.from_addr, msg.from_domain
    cfg = ctx.config.checks
    hit = _match(cfg.block_senders, addr, dom)
    if hit:
        return "block", hit, "Config"
    hit = _match(cfg.allow_senders, addr, dom)
    if hit:
        return "allow", hit, "Config"
    if ctx.db is not None:
        found = ctx.db.list_lookup(addr, dom)
        if found:
            return found[0], found[1], "gelernt/CLI"
    return None


def _authenticated(ctx: CheckContext) -> bool:
    dmarc = (ctx.state.get("dmarc") or {}).get("result")
    if dmarc == "pass":
        return True
    if dmarc == "fail":
        arc = ctx.state.get("arc") or {}
        return False if arc.get("result") != "pass" else True
    spf = (ctx.state.get("spf") or {}).get("result")
    dkim = any(r["result"] == "pass" for r in ctx.state.get("dkim") or [])
    return spf == "pass" or dkim


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    found = lookup(msg, ctx)
    if not found:
        return res
    kind, value, source = found
    if kind == "block":
        res.add(15.0, f"Absender {value} auf Blocklist ({source})", TAG_BLOCKLISTED)
    elif _authenticated(ctx):
        res.add(-10.0, f"Absender {value} auf Allowlist ({source})", TAG_ALLOWLISTED)
    else:
        res.info(f"Absender {value} auf Allowlist, aber Authentifizierung fehlgeschlagen – ignoriert")
    return res
