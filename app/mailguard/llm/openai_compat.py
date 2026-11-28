"""OpenAI Chat Completions and compatible endpoints (IONOS AI Model Hub, Ollama, vLLM, LM Studio)."""

from __future__ import annotations

import logging
import random
import time

import httpx

from mailguard import __version__
from mailguard.llm.base import LLMError, LLMProvider, LLMResponse

log = logging.getLogger(__name__)

OPENAI_BASE_URL = "https://api.openai.com/v1"


def _retry_delay(attempt: int, response: httpx.Response | None) -> float:
    if response is not None:
        ra = response.headers.get("retry-after")
        if ra:
            try:
                return min(float(ra), 60.0)
            except ValueError:
                pass
    return min(2 ** attempt + random.uniform(0, 1), 30.0)


class OpenAICompatibleProvider(LLMProvider):
    def __init__(self, *, name: str, base_url: str, api_key: str, model: str, timeout: float,
                 max_retries: int, max_output_tokens: int, temperature: float,
                 transport: httpx.BaseTransport | None = None):
        self.name = name
        self.model = model
        self.max_retries = max_retries
        self.max_output_tokens = max_output_tokens
        self.temperature = temperature
        # official OpenAI: JSON mode is supported; for others we try and fall back
        self.json_mode = True
        headers = {"User-Agent": f"mailguard-ai/{__version__}", "Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self.client = httpx.Client(
            base_url=(base_url or OPENAI_BASE_URL).rstrip("/"),
            headers=headers,
            timeout=timeout,
            transport=transport,
        )

    def _payload(self, system: str, user: str) -> dict:
        payload: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if self.name == "openai":
            # current OpenAI models reject max_tokens/custom temperature
            payload["max_completion_tokens"] = self.max_output_tokens
        else:
            payload["max_tokens"] = self.max_output_tokens
            payload["temperature"] = self.temperature
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def complete(self, system: str, user: str) -> LLMResponse:
        last_error = "unbekannter Fehler"
        attempt = 0
        while attempt <= self.max_retries:
            response = None
            try:
                response = self.client.post("/chat/completions", json=self._payload(system, user))
            except httpx.HTTPError as exc:
                last_error = f"Verbindungsfehler: {exc.__class__.__name__}"
            else:
                if response.status_code == 200:
                    return self._parse(response)
                if response.status_code == 400 and self.json_mode and self.name != "openai":
                    log.info("%s: Endpunkt lehnt response_format ab – ohne JSON-Modus erneut", self.name)
                    self.json_mode = False
                    continue  # does not count as retry
                last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                if response.status_code not in (408, 409, 429) and response.status_code < 500:
                    raise LLMError(last_error)
            if attempt < self.max_retries:
                delay = _retry_delay(attempt, response)
                log.debug("%s: %s – neuer Versuch in %.1fs", self.name, last_error, delay)
                time.sleep(delay)
            attempt += 1
        raise LLMError(last_error)

    def _parse(self, response: httpx.Response) -> LLMResponse:
        try:
            data = response.json()
            text = data["choices"][0]["message"]["content"] or ""
        except (ValueError, KeyError, IndexError, TypeError):
            raise LLMError("Unerwartetes Antwortformat") from None
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
        )

    def close(self) -> None:
        self.client.close()
