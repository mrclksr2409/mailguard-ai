"""DMARC: fetch the policy of the From domain and evaluate SPF/DKIM alignment."""

from __future__ import annotations

from mailguard.checks import CheckContext, CheckResult, aligned, org_domain

NAME = "dmarc"


def parse_record(txt: str) -> dict[str, str]:
    tags = {}
    for part in txt.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            tags[k.strip().lower()] = v.strip().lower()
    return tags


def fetch_policy(domain: str, dns) -> tuple[dict | None, bool]:
    """Return (record_tags, is_subdomain_lookup). None if no record, raises on DNS errors."""
    for name, is_sub in ((domain, False), (org_domain(domain), True)):
        if is_sub and name == domain:
            break
        records = dns.txt(f"_dmarc.{name}")
        if records is None:
            raise TimeoutError(f"DNS-Fehler bei _dmarc.{name}")
        for rec in records:
            if rec.lower().startswith("v=dmarc1"):
                return parse_record(rec), is_sub
    return None, False


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    domain = msg.from_domain
    if not domain:
        res.add(2.0, "Keine gültige From-Adresse")
        return res

    try:
        record, is_sub = fetch_policy(domain, ctx.dns)
    except TimeoutError as exc:
        res.skipped = True
        res.info(f"DMARC: {exc}")
        return res

    if record is None:
        ctx.state["dmarc"] = {"result": "none", "policy": None}
        res.add(0.5, f"Keine DMARC-Policy für {domain}")
        return res

    policy = record.get("sp", record.get("p", "none")) if is_sub else record.get("p", "none")
    strict_spf = record.get("aspf") == "s"
    strict_dkim = record.get("adkim") == "s"

    spf = ctx.state.get("spf") or {}
    dkim_results = ctx.state.get("dkim") or []
    spf_ok = spf.get("result") == "pass" and aligned(spf.get("domain", ""), domain, strict_spf)
    dkim_ok = any(r["result"] == "pass" and aligned(r["domain"], domain, strict_dkim) for r in dkim_results)

    provider = (ctx.state.get("authres") or {}).get("dmarc")
    if provider and provider["result"] in ("pass", "fail"):
        passed = provider["result"] == "pass"
        source = "Provider"
    else:
        passed = spf_ok or dkim_ok
        source = "eigene Auswertung"

    ctx.state["dmarc"] = {"result": "pass" if passed else "fail", "policy": policy}
    if passed:
        res.add(-2.0, f"DMARC pass für {domain} ({source})")
        return res

    if policy == "reject":
        res.add(8.0, f"DMARC fail, Policy p=reject für {domain} ({source})")
    elif policy == "quarantine":
        res.add(5.0, f"DMARC fail, Policy p=quarantine für {domain} ({source})")
    else:
        res.add(1.5, f"DMARC fail, Policy p=none für {domain} ({source})")
    return res
