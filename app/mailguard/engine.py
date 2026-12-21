"""Scoring and decision: combine stage 1 and (optionally) stage 2 into a verdict."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from mailguard.checks import (
    TAG_ALLOWLISTED, TAG_BLOCKLISTED, TAG_PHISHING, CheckContext, CheckResult, run_checks,
)
from mailguard.llm import LLMGate, LLMResult
from mailguard.message import ParsedMessage

log = logging.getLogger(__name__)

HAM, SUSPECT, SPAM, PHISHING = "ham", "suspect", "spam", "phishing"
VERDICT_LABELS = {HAM: "Ham", SUSPECT: "Verdacht", SPAM: "Spam", PHISHING: "Phishing"}

# How the LLM classification moves the score (multiplied by llm_weight * confidence)
_LLM_DIRECTION = {"ham": -1.0, "marketing": 0.15, "spam": 1.0, "scam": 1.0, "phishing": 1.0}


@dataclass
class Verdict:
    category: str
    score: float
    stage1_score: float
    checks: list[CheckResult] = field(default_factory=list)
    llm: LLMResult | None = None
    llm_used: bool = False
    llm_note: str = ""
    decisive: str = ""
    # llm_required is set and the LLM should have judged this mail but could not:
    # the caller must not deliver it now (relay: 451, mailbox: retry next cycle)
    llm_missing: bool = False

    @property
    def tags(self) -> set[str]:
        tags: set[str] = set()
        for c in self.checks:
            tags |= c.tags
        return tags

    def reasons(self) -> list[str]:
        out = []
        for c in self.checks:
            out.extend(f"{c.name}: {r}" for r in c.reasons)
        if self.llm:
            out.append(
                f"llm: {self.llm.classification} (confidence {self.llm.confidence:.2f}, "
                f"Sprache {self.llm.language_quality}) – {self.llm.summary}"
            )
            if self.llm.indicators:
                out.append("llm: Indikatoren: " + ", ".join(self.llm.indicators))
        elif self.llm_note:
            out.append(f"llm: {self.llm_note}")
        return out

    def scoring_reasons(self) -> list[str]:
        """Only reasons that carry points - compact summary for the LLM prompt."""
        out = []
        for c in self.checks:
            for r in c.reasons:
                if r.endswith(")") and ("(+" in r or "(-" in r):
                    out.append(r)
        return out


def _categorize(score: float, ham_below: float, spam_from: float) -> str:
    if score < ham_below:
        return HAM
    if score >= spam_from:
        return SPAM
    return SUSPECT


def wants_llm(category: str, scope: str) -> bool:
    """Whether a stage-1 result goes to the LLM under the configured llm_scope."""
    if scope == "all":
        return True
    if scope == "not_spam":
        return category != SPAM
    return category == SUSPECT


def evaluate(msg: ParsedMessage, ctx: CheckContext, llm: LLMGate | None = None,
             force_llm: bool = False, use_llm: bool = True) -> Verdict:
    cfg = ctx.config.scoring
    checks = run_checks(msg, ctx)
    stage1 = round(sum(c.score for c in checks), 2)
    verdict = Verdict(category=_categorize(stage1, cfg.ham_below, cfg.spam_from),
                      score=stage1, stage1_score=stage1, checks=checks)
    tags = verdict.tags

    if TAG_BLOCKLISTED in tags:
        verdict.category, verdict.decisive = SPAM, "Blocklist"
        return verdict
    if TAG_ALLOWLISTED in tags:
        verdict.category, verdict.decisive = HAM, "Allowlist"
        return verdict

    llm_on = llm is not None and llm.enabled
    wanted = llm_on and (force_llm or wants_llm(verdict.category, cfg.llm_scope))
    # a mail stage 1 already calls spam is never delivered as clean - no need to hold it back
    must_judge = wanted and cfg.llm_required and verdict.category != SPAM
    if wanted and use_llm:
        result, note = llm.classify(msg, verdict.scoring_reasons())
        verdict.llm_used = True
        verdict.llm_note = note
        if result is None and must_judge:
            verdict.llm_missing = True
        if result is not None:
            verdict.llm = result
            delta = _LLM_DIRECTION.get(result.classification, 0.0) * cfg.llm_weight * result.confidence
            delta *= cfg.weights.get("llm", 1.0)
            if result.language_quality == "schlecht" and result.classification != "ham":
                delta += 0.5
            verdict.score = round(stage1 + delta, 2)
            verdict.category = _categorize(verdict.score, cfg.ham_below, cfg.spam_from)
            if result.classification == PHISHING and result.confidence >= cfg.phishing_confidence:
                verdict.category = PHISHING
                verdict.decisive = "KI: Phishing mit hoher Confidence"
                return verdict
    elif wanted:
        verdict.llm_note = "KI-Analyse übersprungen"
        verdict.llm_missing = must_judge

    if verdict.category == SPAM and TAG_PHISHING in tags:
        verdict.category = PHISHING
    return verdict
