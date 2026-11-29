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


# --- Ollama (native API) -------------------------------------------------------------

def make_ollama(handler, **kw):
    from mailguard.llm.ollama_provider import OllamaProvider
    return OllamaProvider(base_url=kw.pop("base_url", "http://127.0.0.1:11434"), model="qwen3.5:4b",
                          timeout=5, max_retries=kw.pop("max_retries", 0), max_output_tokens=400,
                          temperature=0, context_length=4096, transport=httpx.MockTransport(handler), **kw)


def ollama_response(content, thinking=None):
    msg = {"role": "assistant", "content": content}
    if thinking is not None:
        msg["thinking"] = thinking
    return httpx.Response(200, json={"model": "qwen3.5:4b", "message": msg, "done": True,
                                     "prompt_eval_count": 812, "eval_count": 64,
                                     "total_duration": 9_500_000_000})


def test_ollama_request_shape():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ollama_response(json.dumps(VALID))

    r = make_ollama(handler, base_url="http://127.0.0.1:11434/v1").complete("sys", "user")
    body = seen["body"]
    assert seen["path"] == "/api/chat"          # /v1 suffix tolerated
    assert body["think"] is False and body["stream"] is False
    assert body["format"]["required"][0] == "classification"
    assert body["options"]["num_ctx"] == 4096 and body["options"]["num_predict"] == 400
    assert r.input_tokens == 812 and parse_result(r.text).classification == "spam"


def test_ollama_falls_back_without_think():
    calls = []

    def handler(request):
        body = json.loads(request.content)
        calls.append("think" in body)
        if "think" in body:
            return httpx.Response(400, json={"error": '"llama3.2" does not support thinking'})
        return ollama_response(json.dumps(VALID))

    make_ollama(handler).complete("s", "u")
    assert calls == [True, False]


def test_ollama_text_around_json_still_parses():
    # qwen3.5 may ignore "format" when thinking is off and wrap the JSON in prose
    handler = lambda request: ollama_response("Hier meine Bewertung:\n```json\n" + json.dumps(VALID) + "\n```")
    assert parse_result(make_ollama(handler).complete("s", "u").text).classification == "spam"


def test_ollama_uses_thinking_channel_if_content_empty():
    handler = lambda request: ollama_response("", thinking=json.dumps(VALID))
    assert parse_result(make_ollama(handler).complete("s", "u").text).confidence == 0.7


def test_ollama_missing_model_message():
    handler = lambda request: httpx.Response(404, json={"error": "model 'qwen3.5:4b' not found"})
    with pytest.raises(LLMError, match="ollama pull qwen3.5:4b"):
        make_ollama(handler).complete("s", "u")


def test_ollama_unreachable_message():
    def handler(request):
        raise httpx.ConnectError("refused")
    with pytest.raises(LLMError, match="läuft der Dienst 'ollama'"):
        make_ollama(handler).complete("s", "u")


def test_local_llm_command_writes_valid_config(config_file, monkeypatch):
    from pathlib import Path

    import mailguard.cli as cli
    from mailguard.cli import main
    # the test process may run as root: never switch to the service user here
    monkeypatch.setattr(cli, "_drop_privileges", lambda args: None)
    from mailguard.config import load_config
    path = config_file()
    assert main(["--config", path, "--env-file", "/nonexistent", "local-llm", "--model", "qwen3.5:4b"]) == 0
    cfg = load_config(path)
    assert cfg.llm.provider == "ollama" and cfg.llm.model == "qwen3.5:4b"
    assert cfg.llm.think is False and cfg.llm.timeout_seconds == 300
    assert cfg.scoring.llm_weight == 4
    assert "[mailbox:test]" in Path(path).read_text(encoding="utf-8")
