"""DKIM: verify signatures (or use provider results) and check From alignment."""

from __future__ import annotations

import logging

from mailguard.checks import CheckContext, CheckResult, aligned

NAME = "dkim"
log = logging.getLogger(__name__)


def _sig_domain(header_value: str) -> str:
    for tag in " ".join(header_value.split()).split(";"):
        k, _, v = tag.strip().partition("=")
        if k.strip() == "d":
            return v.strip().lower()
    return ""


def _own_verify(msg, ctx: CheckContext) -> list[dict]:
    sigs = msg.headers("DKIM-Signature")
    if not sigs:
        return []
    import dkim

    out = []
    for idx, header in enumerate(sigs):
        domain = _sig_domain(header)
        try:
            verifier = dkim.DKIM(msg.raw)
            ok = verifier.verify(idx=idx, dnsfunc=ctx.dns.dkim_dnsfunc)
            result = "pass" if ok else "fail"
        except dkim.KeyFormatError:
            result = "permerror"
        except dkim.DKIMException as exc:
            log.debug("DKIM-Prüfung Signatur %d: %s", idx, exc)
            result = "fail"
        except Exception as exc:
            log.debug("DKIM-Prüfung Signatur %d Fehler: %s", idx, exc)
            result = "temperror"
        out.append({"result": result, "domain": domain})
    return out


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    authres = ctx.state.get("authres") or {}
    if authres.get("dkim"):
        results = authres["dkim"]
        source = "Provider"
    else:
        results = _own_verify(msg, ctx)
        source = "eigene Prüfung"
    results = [r for r in results if r["result"] not in ("none", "neutral")]
    ctx.state["dkim"] = results

    if not results:
        res.add(0.5, "Keine DKIM-Signatur")
        return res

    passing = [r for r in results if r["result"] == "pass"]
    aligned_pass = [r for r in passing if aligned(r["domain"], msg.from_domain)]
    if aligned_pass:
        res.add(-1.5, f"DKIM pass, aligned mit From ({aligned_pass[0]['domain']}, {source})")
    elif passing:
        res.add(-0.3, f"DKIM pass nur für fremde Domain {passing[0]['domain']} ({source})")
    elif all(r["result"] == "temperror" for r in results):
        res.info("DKIM: temporärer Fehler bei der Prüfung")
    else:
        doms = ", ".join(sorted({r["domain"] or "?" for r in results}))
        res.add(2.0, f"DKIM-Signatur ungültig ({doms}, {source})")
    return res
