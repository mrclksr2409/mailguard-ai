"""Bayes filter trained from the user's corrections (see mailguard.learning)."""

from __future__ import annotations

from mailguard.checks import CheckContext, CheckResult

NAME = "bayes"

# (minimum probability, points) - evaluated top-down
_SPAM_STEPS = ((0.99, 4.0), (0.95, 2.5), (0.85, 1.0))
_HAM_STEPS = ((0.01, -3.0), (0.05, -1.5), (0.15, -0.5))


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    learner = ctx.get_learner()
    if learner is None:
        res.skipped = True
        return res
    from mailguard.learning import tokenize
    hashes = learner.hash_tokens(tokenize(msg))
    ctx.state["token_hashes"] = hashes
    prob = learner.spam_probability(hashes)
    if prob is None:
        nspam, nham = learner.counts()
        need = learner.cfg.bayes_min_messages if learner.cfg else 20
        res.skipped = True
        res.info(f"Bayes: lernt noch ({nspam} Spam / {nham} Ham, aktiv ab je {need})")
        return res
    for limit, points in _SPAM_STEPS:
        if prob >= limit:
            res.add(points, f"Bayes: {prob:.0%} Spam-Wahrscheinlichkeit (gelernt)")
            return res
    for limit, points in _HAM_STEPS:
        if prob <= limit:
            res.add(points, f"Bayes: {prob:.0%} Spam-Wahrscheinlichkeit (gelernt)")
            return res
    res.info(f"Bayes: {prob:.0%} Spam-Wahrscheinlichkeit – neutral")
    return res
