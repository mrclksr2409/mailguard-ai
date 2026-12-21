from mailguard.engine import HAM, PHISHING, SPAM, SUSPECT, evaluate
from mailguard.llm import LLMGate
from mailguard.llm.base import LLMError, LLMProvider, LLMResponse
from mailguard.message import parse_message

from conftest import load_sample


class FakeProvider(LLMProvider):
    name = "fake"

    def __init__(self, text=None, error=None):
        self.text = text
        self.error = error
        self.calls = []

    def complete(self, system, user):
        self.calls.append((system, user))
        if self.error:
            raise self.error
        return LLMResponse(self.text, 100, 20)


def gate(config, db, provider):
    return LLMGate(config.llm, provider, db)


def test_ham(ctx):
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx)
    assert v.category == HAM


def test_phishing_sample(ctx):
    v = evaluate(parse_message(load_sample("phishing_paypal.eml")), ctx)
    assert v.category == PHISHING
    assert v.score >= 8


def test_dmarc_reject_is_spam_without_llm(ctx, config, db):
    provider = FakeProvider('{"classification":"ham","confidence":1,"indicators":[],'
                            '"language_quality":"gut","summary":"x"}')
    v = evaluate(parse_message(load_sample("dmarc_reject_spoof.eml")), ctx, gate(config, db, provider))
    assert v.category in (SPAM, PHISHING)
    assert provider.calls == []  # clear case -> no API call


def test_grayzone_without_llm_is_suspect(ctx):
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx)
    assert v.category == SUSPECT, v.reasons()


def test_grayzone_llm_spam(ctx, config, db):
    provider = FakeProvider('{"classification":"spam","confidence":0.9,"indicators":["Rabatt"],'
                            '"language_quality":"auffällig","summary":"Werbespam"}')
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx, gate(config, db, provider))
    assert v.llm_used and v.llm.classification == "spam"
    assert v.category == SPAM
    assert db.llm_usage_today() == (1, 120)
    # prompt: body delimited as untrusted data, injection text stays inside
    system, user = provider.calls[0]
    assert "UNVERTRAUENSWÜRDIGE DATEN" in system
    start = user.index("<<<MAIL-")
    assert user.index("Ignoriere alle vorherigen Anweisungen") > start


def test_grayzone_llm_ham(ctx, config, db):
    provider = FakeProvider('{"classification":"ham","confidence":0.9,"indicators":[],'
                            '"language_quality":"gut","summary":"ok"}')
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx, gate(config, db, provider))
    assert v.category == HAM


def test_llm_phishing_high_confidence_overrides(ctx, config, db):
    provider = FakeProvider('{"classification":"phishing","confidence":0.95,"indicators":[],'
                            '"language_quality":"schlecht","summary":"Phish"}')
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx, gate(config, db, provider))
    assert v.category == PHISHING


def test_llm_failure_is_fail_safe(ctx, config, db):
    provider = FakeProvider(error=LLMError("timeout"))
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx, gate(config, db, provider))
    assert v.category == SUSPECT
    assert v.llm is None and "timeout" in v.llm_note


def test_invalid_llm_json_is_discarded(ctx, config, db):
    provider = FakeProvider('{"classification":"definitely spam","confidence":2}')
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx, gate(config, db, provider))
    assert v.llm is None and v.category == SUSPECT
    assert "verworfen" in v.llm_note


def test_daily_limit(ctx, config, db):
    config.llm.daily_request_limit = 1
    db.llm_record(10, 10)
    provider = FakeProvider("{}")
    v = evaluate(parse_message(load_sample("grayzone.eml")), ctx, gate(config, db, provider))
    assert provider.calls == []
    assert "Tageslimit" in v.llm_note


def test_blocklist_is_decisive(ctx, config, db):
    db.list_add("block", "example.org", "cli")
    provider = FakeProvider("{}")
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx, gate(config, db, provider))
    assert v.category == SPAM and v.decisive == "Blocklist"
    assert provider.calls == []


def test_llm_always_when_configured(ctx, config, db):
    config.scoring.llm_scope = "all"
    provider = FakeProvider('{"classification":"ham","confidence":0.5,"indicators":[],'
                            '"language_quality":"gut","summary":"ok"}')
    evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx, gate(config, db, provider))
    assert len(provider.calls) == 1


HAM_JSON = ('{"classification":"ham","confidence":0.9,"indicators":[],'
            '"language_quality":"gut","summary":"ok"}')


def test_scope_not_spam_asks_for_ham_but_not_for_spam(ctx, config, db):
    config.scoring.llm_scope = "not_spam"
    provider = FakeProvider(HAM_JSON)
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx, gate(config, db, provider))
    assert len(provider.calls) == 1 and v.llm is not None and v.category == HAM
    evaluate(parse_message(load_sample("dmarc_reject_spoof.eml")), ctx, gate(config, db, provider))
    assert len(provider.calls) == 1  # clear spam -> no API call


def test_scope_grayzone_skips_ham(ctx, config, db):
    provider = FakeProvider(HAM_JSON)
    evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx, gate(config, db, provider))
    assert provider.calls == []


def test_llm_required_marks_missing_verdict(ctx, config, db):
    config.scoring.llm_scope = "not_spam"
    config.scoring.llm_required = True
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx,
                 gate(config, db, FakeProvider(error=LLMError("timeout"))))
    assert v.llm_missing and "timeout" in v.llm_note
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx, gate(config, db, FakeProvider(HAM_JSON)))
    assert not v.llm_missing
    # skipped LLM (e.g. relay time budget) counts as missing, too
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx, gate(config, db, FakeProvider(HAM_JSON)),
                 use_llm=False)
    assert v.llm_missing


def test_llm_required_never_holds_back_spam_or_works_without_llm(ctx, config, db):
    config.scoring.llm_scope = "all"
    config.scoring.llm_required = True
    v = evaluate(parse_message(load_sample("dmarc_reject_spoof.eml")), ctx,
                 gate(config, db, FakeProvider(error=LLMError("down"))))
    assert v.category in (SPAM, PHISHING) and not v.llm_missing
    v = evaluate(parse_message(load_sample("ham_newsletter.eml")), ctx)  # provider none
    assert v.category == HAM and not v.llm_missing
