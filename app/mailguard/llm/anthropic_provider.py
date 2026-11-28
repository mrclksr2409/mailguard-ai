"""Anthropic Messages API (Claude) via the official SDK."""

from __future__ import annotations

import logging

import anthropic

from mailguard.llm.base import RESULT_SCHEMA, LLMError, LLMInvalidResponse, LLMProvider, LLMResponse

log = logging.getLogger(__name__)

# Models that support the server-side refusal fallback ("default" routing)
_FALLBACK_MODELS = {"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5",
                    "claude-sonnet-5-5"}
FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Thinking is always on for current models and counts towards max_tokens
MIN_MAX_TOKENS = 4000


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(self, *, api_key: str, model: str, timeout: float, max_retries: int,
                 max_output_tokens: int, effort: str = "low", base_url: str = "",
                 http_client=None):
        kwargs = {"api_key": api_key, "timeout": timeout, "max_retries": max_retries}
        if base_url:
            kwargs["base_url"] = base_url
        if http_client is not None:
            kwargs["http_client"] = http_client
        self.client = anthropic.Anthropic(**kwargs)
        self.model = model
        self.max_tokens = max(max_output_tokens, MIN_MAX_TOKENS)
        self.effort = effort

    def complete(self, system: str, user: str) -> LLMResponse:
        output_config: dict = {"format": {"type": "json_schema", "schema": RESULT_SCHEMA}}
        if self.effort:
            output_config["effort"] = self.effort
        params = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config=output_config,
        )
        try:
            if self.model in _FALLBACK_MODELS:
                response = self.client.beta.messages.create(
                    betas=[FALLBACK_BETA], fallbacks="default", **params,
                )
            else:
                response = self.client.messages.create(**params)
        except anthropic.AuthenticationError:
            raise LLMError("Anthropic: API-Key ungültig") from None
        except anthropic.PermissionDeniedError:
            raise LLMError("Anthropic: keine Berechtigung für dieses Modell") from None
        except anthropic.NotFoundError:
            raise LLMError(f"Anthropic: Modell '{self.model}' nicht gefunden") from None
        except anthropic.BadRequestError as exc:
            raise LLMError(f"Anthropic: ungültige Anfrage: {exc.message}") from None
        except anthropic.RateLimitError:
            raise LLMError("Anthropic: Rate-Limit erreicht") from None
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Anthropic: HTTP {exc.status_code}") from None
        except anthropic.APIConnectionError as exc:
            raise LLMError(f"Anthropic: Verbindungsfehler ({exc.__class__.__name__})") from None

        usage = response.usage
        in_tok = int(getattr(usage, "input_tokens", 0) or 0)
        out_tok = int(getattr(usage, "output_tokens", 0) or 0)
        if response.stop_reason == "refusal":
            raise LLMInvalidResponse("Anthropic: Anfrage vom Modell abgelehnt (refusal)")
        if response.stop_reason == "max_tokens":
            raise LLMInvalidResponse("Anthropic: Antwort abgeschnitten (max_tokens)")
        text = "".join(b.text for b in response.content if getattr(b, "type", "") == "text")
        return LLMResponse(text=text, input_tokens=in_tok, output_tokens=out_tok)

    def close(self) -> None:
        self.client.close()
