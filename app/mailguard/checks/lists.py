"""Local allow/block lists from the config and learned entries in SQLite.

An allowlist entry is ignored when the sender authentication failed - otherwise
a forged mail from a trusted address would slip through.
"""

from __future__ import annotations

from mailguard.checks import TAG_ALLOWLISTED, TAG_BLOCKLISTED, CheckContext, CheckResult, aligned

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


def authenticated(msg, ctx: CheckContext) -> bool:
    """Is the visible From address proven? SPF/DKIM only count for the domain in From –
    anybody can pass both for a domain of their own."""
    dmarc = (ctx.state.get("dmarc") or {}).get("result")
    if dmarc == "pass":
        return True
    if dmarc == "fail":
        # forwarded mail: believe a trusted forwarder that says DMARC was fine when it arrived there
        arc = ctx.state.get("arc") or {}
        return arc.get("result") == "pass" and bool(arc.get("trusted")) and bool(arc.get("dmarc_pass"))
    # no DMARC policy, or it could not be looked up
    spf = ctx.state.get("spf") or {}
    if spf.get("result") == "pass" and aligned(spf.get("domain", ""), msg.from_domain):
        return True
    return any(r["result"] == "pass" and aligned(r.get("domain", ""), msg.from_domain)
               for r in ctx.state.get("dkim") or [])


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    found = lookup(msg, ctx)
    if not found:
        return res
    kind, value, source = found
    if kind == "block":
        res.add(15.0, f"Absender {value} auf Blocklist ({source})", TAG_BLOCKLISTED)
    elif authenticated(msg, ctx):
        res.add(-10.0, f"Absender {value} auf Allowlist ({source})", TAG_ALLOWLISTED)
    else:
        res.info(f"Absender {value} auf Allowlist, aber Authentifizierung fehlgeschlagen – ignoriert")
    return res
