"""ARC: compensate DMARC failures caused by forwarding/mailing lists.

An intact ARC chain is only trusted if the most recent sealer is listed in
``trusted_arc_sealers`` - otherwise anyone could seal their own spam.
"""

from __future__ import annotations

import logging

from mailguard.checks import CheckContext, CheckResult, org_domain

NAME = "arc"
log = logging.getLogger(__name__)


def _tags(header: str) -> dict[str, str]:
    tags = {}
    for part in " ".join(header.split()).split(";"):
        k, _, v = part.strip().partition("=")
        tags.setdefault(k.strip().lower(), v.strip().lower())
    return tags


def _instance(tags: dict[str, str]) -> int:
    try:
        return int(tags.get("i", "0"))
    except ValueError:
        return 0


def _latest_sealer(msg) -> tuple[str, int]:
    best_i, best_d = -1, ""
    for header in msg.headers("ARC-Seal"):
        tags = _tags(header)
        if _instance(tags) > best_i:
            best_i, best_d = _instance(tags), tags.get("d", "")
    return best_d, best_i


def _sealed_dmarc_pass(msg, instance: int) -> bool:
    """Did the newest sealer itself see DMARC pass (its ARC-Authentication-Results)?"""
    for header in msg.headers("ARC-Authentication-Results"):
        tags = _tags(header)
        if _instance(tags) == instance:
            return tags.get("dmarc", "").split(" ")[0] == "pass"
    return False


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    if not msg.headers("ARC-Seal"):
        res.skipped = True
        return res

    provider = (ctx.state.get("authres") or {}).get("arc")
    if provider:
        cv = provider["result"]
    else:
        try:
            import dkim
            cv_raw, _results, _reason = dkim.arc_verify(msg.raw, dnsfunc=ctx.dns.dkim_dnsfunc)
            cv = cv_raw.decode() if isinstance(cv_raw, bytes) else str(cv_raw)
        except Exception as exc:
            log.debug("ARC-Prüfung fehlgeschlagen: %s", exc)
            cv = "temperror"

    sealer, instance = _latest_sealer(msg)
    trusted = {org_domain(s) for s in ctx.config.checks.trusted_arc_sealers}
    ctx.state["arc"] = {"result": cv, "sealer": sealer, "trusted": org_domain(sealer) in trusted,
                        "dmarc_pass": _sealed_dmarc_pass(msg, instance)}
    dmarc = ctx.state.get("dmarc") or {}

    if cv != "pass":
        res.info(f"ARC-Kette: {cv} (Sealer {sealer or '?'})")
        return res
    if org_domain(sealer) not in trusted:
        res.info(f"ARC pass, aber Sealer {sealer or '?'} nicht vertrauenswürdig")
        return res
    if dmarc.get("result") == "fail":
        policy = dmarc.get("policy")
        comp = {"reject": -6.0, "quarantine": -4.0}.get(policy, -1.0)
        res.add(comp, f"DMARC-Fehler durch Weiterleitung erklärbar: ARC pass von {sealer}")
    else:
        res.info(f"ARC pass von {sealer}")
    return res
