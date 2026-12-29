"""Soft sender reputation learned from corrections (instead of an instant allowlist).

Good reputation only counts if the sender authentication did not fail, so a
forged mail cannot borrow the reputation of a trusted address.
"""

from __future__ import annotations

from mailguard.checks import CheckContext, CheckResult

NAME = "reputation"


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    learner = ctx.get_learner()
    if learner is None or not msg.from_addr:
        res.skipped = True
        return res
    score, ham, spam = learner.reputation(msg.from_addr)
    if score == 0:
        return res
    if score < 0:
        from mailguard.checks.lists import authenticated
        if not authenticated(msg, ctx):
            res.info("Gute Absender-Reputation ignoriert – Authentifizierung fehlgeschlagen")
            return res
        res.add(score, f"Absender-Reputation gut ({ham}× als erwünscht korrigiert)")
    else:
        res.add(score, f"Absender-Reputation schlecht ({spam}× als Spam eingestuft)")
    return res
