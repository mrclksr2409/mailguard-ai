"""Local models via the native Ollama API (/api/chat).

The native API is used instead of the OpenAI-compatible endpoint because it
allows switching off the "thinking" phase of reasoning models (``think``) -
on a CPU that phase would take minutes - and passing a JSON schema as
``format``. Some model templates ignore ``format`` when thinking is off, so
the answer is still validated tolerantly by ``parse_result``.
"""

from __future__ import annotations

import logging
import threading
import time

import httpx

from mailguard import __version__
from mailguard.llm.base import RESULT_SCHEMA, LLMError, LLMProvider, LLMResponse

log = logging.getLogger(__name__)

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


def _is_local(url: str) -> bool:
    import ipaddress
    from urllib.parse import urlsplit
    host = (urlsplit(url).hostname or "").lower()
    if host in ("localhost", "") or host.endswith(".local") or "." not in host:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, *, base_url: str, model: str, timeout: float, max_retries: int,
                 max_output_tokens: int, temperature: float, context_length: int = 8192,
                 keep_alive: str = "24h", think: bool = False,
                 transport: httpx.BaseTransport | None = None):
        url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        if url.endswith("/v1"):  # tolerate the OpenAI-compatible URL
            url = url[:-3]
        self.model = model
        self.max_retries = max_retries
        self.max_output_tokens = max_output_tokens
        self.temperature = temperature
        self.context_length = context_length
        self.keep_alive = keep_alive
        self.think: bool | None = think
        self.use_schema = True
        # CPU inference: one request at a time, so the timeout measures our own
        # request and not the time spent waiting behind other mailboxes
        self._lock = threading.Lock()
        self.client = httpx.Client(base_url=url, timeout=timeout, transport=transport,
                                   trust_env=not _is_local(url),  # never send local traffic via a proxy
                                   headers={"User-Agent": f"mailguard-ai/{__version__}"})

    def _payload(self, system: str, user: str) -> dict:
        payload: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": self.temperature,
                "num_ctx": self.context_length,
                "num_predict": self.max_output_tokens,
            },
        }
        if self.think is not None:
            payload["think"] = self.think
        payload["format"] = RESULT_SCHEMA if self.use_schema else "json"
        return payload

    def complete(self, system: str, user: str) -> LLMResponse:
        with self._lock:
            return self._complete(system, user)

    def _complete(self, system: str, user: str) -> LLMResponse:
        last_error = "unbekannter Fehler"
        attempt = 0
        while attempt <= self.max_retries:
            try:
                response = self.client.post("/api/chat", json=self._payload(system, user))
            except httpx.TimeoutException:
                last_error = (f"Zeitüberschreitung nach {self.client.timeout.read:.0f}s – "
                              "Modell zu langsam für diese Hardware? timeout_seconds erhöhen")
            except httpx.HTTPError as exc:
                last_error = f"Ollama nicht erreichbar ({exc.__class__.__name__}) – läuft der Dienst 'ollama'?"
            else:
                if response.status_code == 200:
                    return self._parse(response)
                body = response.text[:300]
                if response.status_code == 400 and "think" in body.lower() and self.think is not None:
                    log.info("Ollama: Modell %s unterstützt 'think' nicht – ohne erneut", self.model)
                    self.think = None
                    continue
                if response.status_code in (400, 500) and "format" in body.lower() and self.use_schema:
                    log.info("Ollama: JSON-Schema nicht unterstützt – nutze format=json")
                    self.use_schema = False
                    continue
                if response.status_code == 404:
                    raise LLMError(f"Modell '{self.model}' nicht vorhanden – ollama pull {self.model}")
                last_error = f"HTTP {response.status_code}: {body}"
                if response.status_code < 500:
                    raise LLMError(last_error)
            if attempt < self.max_retries:
                time.sleep(min(2 ** attempt, 10))
            attempt += 1
        raise LLMError(last_error)

    def _parse(self, response: httpx.Response) -> LLMResponse:
        try:
            data = response.json()
            text = (data.get("message") or {}).get("content") or ""
        except (ValueError, AttributeError):
            raise LLMError("Unerwartetes Antwortformat von Ollama") from None
        if not text.strip() and (data.get("message") or {}).get("thinking"):
            # the model put everything into the thinking channel
            text = data["message"]["thinking"]
        duration = data.get("total_duration")
        if duration:
            log.debug("Ollama: %.1fs (Prompt %s Tokens, Antwort %s Tokens)", duration / 1e9,
                      data.get("prompt_eval_count"), data.get("eval_count"))
        return LLMResponse(
            text=text,
            input_tokens=int(data.get("prompt_eval_count") or 0),
            output_tokens=int(data.get("eval_count") or 0),
        )

    def list_models(self) -> list[str]:
        r = self.client.get("/api/tags", timeout=10)
        r.raise_for_status()
        return [m.get("name", "") for m in r.json().get("models", [])]

    def close(self) -> None:
        self.client.close()

