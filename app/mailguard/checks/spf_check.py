"""SPF: use the trusted provider result, otherwise check the first external hop."""

from __future__ import annotations

import logging

from mailguard.checks import CheckContext, CheckResult, domain_of

NAME = "spf"
log = logging.getLogger(__name__)

POINTS = {
    "pass": -1.0,
    "fail": 3.0,
    "softfail": 1.5,
    "neutral": 0.5,
    "none": 0.5,
    "temperror": 0.0,
    "permerror": 0.5,
}


def _own_check(msg, ctx: CheckContext) -> tuple[str, str, str] | None:
    hop = msg.first_external_hop(ctx.config.checks.trusted_networks)
    if hop is None or not hop.ip:
        return None
    helo = hop.helo.strip("[]") or "unknown"
    mailfrom = msg.return_path or f"postmaster@{helo}"
    try:
        import spf
        result, _expl = spf.check2(i=hop.ip, s=mailfrom, h=helo, timeout=ctx.config.general.dns_timeout * 2)
    except Exception as exc:
        log.debug("SPF-Abfrage fehlgeschlagen: %s", exc)
        return ("temperror", domain_of(mailfrom), hop.ip)
    return (result.lower(), domain_of(mailfrom), hop.ip)


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    authres = ctx.state.get("authres") or {}
    source = "Provider"
    spf_res = authres.get("spf")
    if spf_res:
        result, domain, ip = spf_res["result"], spf_res["domain"], None
    else:
        own = _own_check(msg, ctx)
        if own is None:
            res.skipped = True
            res.info("SPF: keine externe Absender-IP in Received-Headern gefunden")
            return res
        result, domain, ip = own
        source = f"eigene Prüfung, IP {ip}"

    ctx.state["spf"] = {"result": result, "domain": domain}
    points = POINTS.get(result, 0.5)
    label = f"SPF {result} für {domain or '?'} ({source})"
    if points:
        res.add(points, label)
    else:
        res.info(label)
    return res
