"""Stage 1: local technical checks.

Every check module exposes ``NAME`` and ``check(msg, ctx) -> CheckResult``.
Points are positive for suspicious and negative for trustworthy signals.
Checks run in a fixed order because some depend on earlier results
(e.g. DMARC needs SPF and DKIM), which they exchange via ``ctx.state``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from mailguard.config import Config
    from mailguard.db import Database
    from mailguard.dnsutil import DNSClient
    from mailguard.message import ParsedMessage

log = logging.getLogger(__name__)

# Tags with special meaning for the decision engine
TAG_PHISHING = "phishing"        # signal typical for phishing
TAG_ALLOWLISTED = "allowlisted"  # decisive: ham, no LLM
TAG_BLOCKLISTED = "blocklisted"  # decisive: spam, no LLM


@dataclass
class CheckResult:
    name: str
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    tags: set[str] = field(default_factory=set)
    skipped: bool = False

    def add(self, points: float, reason: str, *tags: str) -> None:
        self.score += points
        sign = "+" if points >= 0 else ""
        self.reasons.append(f"{reason} ({sign}{points:g})")
        self.tags.update(tags)

    def info(self, reason: str) -> None:
        self.reasons.append(reason)


@dataclass
class CheckContext:
    config: "Config"
    dns: "DNSClient"
    db: "Database | None" = None
    state: dict[str, Any] = field(default_factory=dict)
    http_client: Any = None  # httpx.Client for RDAP lookups (optional)
    learner: Any = None      # mailguard.learning.Learner (created lazily)
    relay: bool = False      # relay mode: we are the receiving server, no provider headers to trust

    def get_learner(self):
        if self.learner is None and self.db is not None:
            from mailguard.learning import Learner
            self.learner = Learner(self.db, self.config.learning)
        return self.learner


# --- domain helpers -----------------------------------------------------------

_MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "co.at", "or.at", "gv.at", "co.jp", "ne.jp",
    "or.jp", "com.br", "com.tr", "co.nz", "co.za", "com.cn", "com.mx", "co.in",
    "com.pl", "com.es", "com.ar", "co.kr", "com.sg", "com.hk", "com.tw", "com.ua",
}


def org_domain(domain: str) -> str:
    """Approximate organisational (registrable) domain without a full PSL."""
    domain = (domain or "").lower().strip(".")
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
    if ".".join(parts[-2:]) in _MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def aligned(a: str, b: str, strict: bool = False) -> bool:
    if not a or not b:
        return False
    a, b = a.lower().strip("."), b.lower().strip(".")
    return a == b if strict else org_domain(a) == org_domain(b)


def domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[1].lower().strip(".>") if "@" in addr else ""


# --- registry -------------------------------------------------------------------

def _registry() -> list[tuple[str, Callable[["ParsedMessage", CheckContext], CheckResult]]]:
    from mailguard.checks import (
        arc, attachments, authres, bayes, dkim_check, dmarc, dnsbl, headers, lists, lookalike, reputation,
        spf_check, urls,
    )
    modules = [authres, spf_check, dkim_check, dmarc, arc, headers, lookalike, dnsbl, urls,
               attachments, reputation, bayes, lists]
    return [(m.NAME, m.check) for m in modules]


def run_checks(msg: "ParsedMessage", ctx: CheckContext) -> list[CheckResult]:
    results: list[CheckResult] = []
    weights = ctx.config.scoring.weights
    for name, fn in _registry():
        if not ctx.config.checks.enabled.get(name, True):
            continue
        try:
            res = fn(msg, ctx)
        except Exception as exc:  # a broken check must never block mail processing
            log.warning("Prüfung %s fehlgeschlagen: %s", name, exc, exc_info=log.isEnabledFor(logging.DEBUG))
            res = CheckResult(name, skipped=True, reasons=[f"Prüfung fehlgeschlagen: {exc}"])
        weight = weights.get(name, 1.0)
        if weight != 1.0:
            res.score *= weight
        results.append(res)
    return results
