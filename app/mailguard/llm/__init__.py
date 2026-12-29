"""Stage 2: LLM analysis with provider abstraction, limits and fail-safe behaviour."""

from __future__ import annotations

import json
import logging
import threading
import time

from mailguard.config import LLMConfig
from mailguard.llm.base import LLMError, LLMInvalidResponse, LLMProvider, LLMResult, parse_result
from mailguard.llm.prompt import build_messages

log = logging.getLogger(__name__)

__all__ = ["LLMGate", "LLMError", "LLMResult", "create_provider"]


def create_provider(cfg: LLMConfig, transport=None) -> LLMProvider | None:
    if cfg.provider == "none":
        return None
    if cfg.provider == "anthropic":
        from mailguard.llm.anthropic_provider import AnthropicProvider
        return AnthropicProvider(
            api_key=cfg.api_key, model=cfg.model, timeout=cfg.timeout_seconds,
            max_retries=cfg.max_retries, max_output_tokens=cfg.max_output_tokens,
            effort=cfg.effort, base_url=cfg.base_url,
        )
    if cfg.provider == "ollama":
        from mailguard.llm.ollama_provider import OllamaProvider
        return OllamaProvider(
            base_url=cfg.base_url, model=cfg.model, timeout=cfg.timeout_seconds,
            max_retries=cfg.max_retries, max_output_tokens=cfg.max_output_tokens,
            temperature=cfg.temperature, context_length=cfg.context_length,
            keep_alive=cfg.keep_alive, think=cfg.think, transport=transport,
        )
    from mailguard.llm.openai_compat import OpenAICompatibleProvider
    return OpenAICompatibleProvider(
        name=cfg.provider, base_url=cfg.base_url, api_key=cfg.api_key, model=cfg.model,
        timeout=cfg.timeout_seconds, max_retries=cfg.max_retries,
        max_output_tokens=cfg.max_output_tokens, temperature=cfg.temperature, transport=transport,
    )


class LLMGate:
    """Wraps a provider: enforces daily limits, records usage, validates output.

    ``classify`` never raises - on any problem it returns (None, reason) so the
    caller can fall back to the stage-1 result.
    """

    def __init__(self, cfg: LLMConfig, provider: LLMProvider | None, db=None):
        self.cfg = cfg
        self.provider = provider
        self.db = db
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.provider is not None

    def _limit_reached(self) -> str | None:
        if self.db is None:
            return None
        requests, tokens = self.db.llm_usage_today()
        if self.cfg.daily_request_limit and requests >= self.cfg.daily_request_limit:
            return f"Tageslimit von {self.cfg.daily_request_limit} KI-Anfragen erreicht"
        if self.cfg.daily_token_limit and tokens >= self.cfg.daily_token_limit:
            return f"Tageslimit von {self.cfg.daily_token_limit} Tokens erreicht"
        return None

    def classify(self, msg, stage1_reasons: list[str]) -> tuple[LLMResult | None, str]:
        """(result, "") or (None, reason); the outcome is remembered for the health check."""
        if self.provider is None:
            return None, "KI deaktiviert"
        result, note = self._classify(msg, stage1_reasons)
        if self.db is not None:
            try:
                self.db.kv_set("llm_last", json.dumps({"ts": time.time(), "error": note if result is None else ""}))
            except Exception as exc:  # noqa: BLE001 - only information
                log.debug("KI-Status nicht gespeichert: %s", exc)
        return result, note

    def _classify(self, msg, stage1_reasons: list[str]) -> tuple[LLMResult | None, str]:
        with self._lock:
            reason = self._limit_reached()
        if reason:
            return None, reason
        system, user = build_messages(
            subject=msg.subject, from_name=msg.from_name, from_domain=msg.from_domain,
            body=msg.body_text, stage1_summary=stage1_reasons,
            max_body_chars=self.cfg.max_body_chars, do_pseudonymize=self.cfg.pseudonymize,
        )
        log.debug("KI-Anfrage an %s:\n%s", self.provider.name, user)
        try:
            response = self.provider.complete(system, user)
        except LLMError as exc:
            if self.db is not None:
                self.db.llm_record(0, 0, error=True)
            log.warning("KI-Analyse fehlgeschlagen (%s): %s", self.provider.name, exc)
            return None, f"KI-Fehler: {exc}"
        except Exception as exc:  # fail-safe: never block mail processing
            if self.db is not None:
                self.db.llm_record(0, 0, error=True)
            log.exception("Unerwarteter Fehler im KI-Provider")
            return None, f"KI-Fehler: {exc.__class__.__name__}"

        try:
            result = parse_result(response.text)
        except LLMInvalidResponse as exc:
            if self.db is not None:
                self.db.llm_record(response.input_tokens, response.output_tokens, error=True)
            log.warning("KI-Antwort verworfen: %s", exc)
            log.debug("Verworfene KI-Antwort: %s", response.text[:500])
            return None, f"KI-Antwort verworfen: {exc}"
        result.input_tokens = response.input_tokens
        result.output_tokens = response.output_tokens
        if self.db is not None:
            self.db.llm_record(response.input_tokens, response.output_tokens)
        return result, ""

    def close(self) -> None:
        if self.provider is not None:
            self.provider.close()
