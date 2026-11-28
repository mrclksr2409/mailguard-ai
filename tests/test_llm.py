import json

import httpx
import pytest

from mailguard.llm.base import LLMError, LLMInvalidResponse, parse_result
from mailguard.llm.openai_compat import OpenAICompatibleProvider
from mailguard.llm.prompt import build_messages, pseudonymize

VALID = {"classification": "spam", "confidence": 0.7, "indicators": ["a"],
         "language_quality": "gut", "summary": "s"}


def test_parse_result_valid_and_fenced():
    r = parse_result("```json\n" + json.dumps(VALID) + "\n```")
    assert r.classification == "spam" and r.confidence == 0.7


@pytest.mark.parametrize("bad", [
    "kein json",
    json.dumps(dict(VALID, classification="evil")),
    json.dumps(dict(VALID, confidence=1.5)),
    json.dumps(dict(VALID, indicators="x")),
    json.dumps(dict(VALID, language_quality="mittel")),
    "[1,2]",
])
def test_parse_result_rejects(bad):
    with pytest.raises(LLMInvalidResponse):
        parse_result(bad)


def test_pseudonymize():
    text = ("Schreib an max@firma.de oder max@firma.de, ruf +49 170 1234567 an. "
            "IBAN DE89 3704 0044 0532 0130 00 bitte. Termin am 12.11.2026.")
    out = pseudonymize(text)
    assert "max@firma.de" not in out and out.count("[EMAIL_1]") == 2
    assert "[TELEFON_1]" in out
    assert "[IBAN_1]" in out
    assert "12.11.2026" in out


def test_build_messages_truncates():
    system, user = build_messages(subject="Hi", from_name="A", from_domain="a.example",
                                  body="x" * 10000, stage1_summary=["SPF fail (+3)"],
                                  max_body_chars=500, do_pseudonymize=True)
    assert "(gekürzt)" in user
    assert user.count("x") <= 520
    assert "SPF fail" in user
    nonce = user.split("<<<MAIL-")[1].split(">>>")[0]
    assert f"<<<ENDE-{nonce}>>>" in user and nonce in system


def make_provider(handler, name="openai_compatible"):
    return OpenAICompatibleProvider(
        name=name, base_url="https://llm.test/v1", api_key="k", model="m", timeout=5,
        max_retries=2, max_output_tokens=100, temperature=0,
        transport=httpx.MockTransport(handler),
    )


def chat_response(content):
    return httpx.Response(200, json={
        "choices": [{"message": {"content": content}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 5},
    })


def test_openai_compatible_success():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        return chat_response(json.dumps(VALID))

    p = make_provider(handler)
    r = p.complete("sys", "user")
    assert r.input_tokens == 11 and json.loads(r.text)["classification"] == "spam"
    assert seen["auth"] == "Bearer k"
    assert seen["body"]["messages"][0]["role"] == "system"
    assert seen["body"]["response_format"] == {"type": "json_object"}


def test_json_mode_fallback():
    calls = []

    def handler(request):
        body = json.loads(request.content)
        calls.append("response_format" in body)
        if "response_format" in body:
            return httpx.Response(400, json={"error": "response_format not supported"})
        return chat_response(json.dumps(VALID))

    p = make_provider(handler)
    p.complete("s", "u")
    assert calls == [True, False]


def test_retry_on_429(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = []

    def handler(request):
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(429, headers={"retry-after": "1"})
        return chat_response(json.dumps(VALID))

    make_provider(handler).complete("s", "u")
    assert len(calls) == 3


def test_no_retry_on_401(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(401, json={"error": "bad key"})

    with pytest.raises(LLMError):
        make_provider(handler).complete("s", "u")
    assert len(calls) == 1


def test_openai_uses_max_completion_tokens():
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return chat_response(json.dumps(VALID))

    make_provider(handler, name="openai").complete("s", "u")
    assert "max_completion_tokens" in seen and "temperature" not in seen


def test_anthropic_provider_request_shape():
    from mailguard.llm.anthropic_provider import AnthropicProvider
    import httpx2

    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = json.loads(request.content)
        return httpx2.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": json.dumps(VALID)}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 50, "output_tokens": 30},
        })

    p = AnthropicProvider(api_key="k", model="claude-opus-5-5", timeout=5, max_retries=0,
                          max_output_tokens=100, effort="low",
                          http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))
    r = p.complete("sys", "user")
    assert r.input_tokens == 50 and parse_result(r.text).classification == "spam"
    body = seen["body"]
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["output_config"]["effort"] == "low"
    assert body["max_tokens"] >= 4000
    assert body["fallbacks"] == "default"
    assert "server-side-fallback" in seen["headers"].get("anthropic-beta", "")
    assert "temperature" not in body


def test_anthropic_refusal_is_invalid():
    from mailguard.llm.anthropic_provider import AnthropicProvider
    import httpx2

    def handler(request):
        return httpx2.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-haiku-5-5",
            "content": [], "stop_reason": "refusal", "stop_sequence": None,
            "usage": {"input_tokens": 5, "output_tokens": 0},
        })

    p = AnthropicProvider(api_key="k", model="claude-haiku-5-5", timeout=5, max_retries=0,
                          max_output_tokens=100,
                          http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))
    with pytest.raises(LLMInvalidResponse):
        p.complete("s", "u")
