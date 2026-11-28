"""Provider-neutral types for the LLM stage."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

CLASSIFICATIONS = ("ham", "spam", "phishing", "scam", "marketing")
LANGUAGE_QUALITY = ("gut", "auffällig", "schlecht")

RESULT_SCHEMA = {
    "type": "object",
    "properties": {
        "classification": {"type": "string", "enum": list(CLASSIFICATIONS)},
        "confidence": {"type": "number"},
        "indicators": {"type": "array", "items": {"type": "string"}},
        "language_quality": {"type": "string", "enum": list(LANGUAGE_QUALITY)},
        "summary": {"type": "string"},
    },
    "required": ["classification", "confidence", "indicators", "language_quality", "summary"],
    "additionalProperties": False,
}


class LLMError(Exception):
    """The provider call failed (network, HTTP, quota, ...)."""


class LLMInvalidResponse(LLMError):
    """The provider answered but not with the expected JSON schema."""


@dataclass
class LLMResponse:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass
class LLMResult:
    classification: str
    confidence: float
    indicators: list[str] = field(default_factory=list)
    language_quality: str = "gut"
    summary: str = ""
    input_tokens: int = 0
    output_tokens: int = 0


class LLMProvider:
    """Interface: send a system prompt + user message, return raw text."""

    name = "base"

    def complete(self, system: str, user: str) -> LLMResponse:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:
        pass


_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def parse_result(text: str) -> LLMResult:
    """Validate the model output strictly against RESULT_SCHEMA."""
    raw = _FENCE_RE.sub("", (text or "").strip())
    if not raw.startswith("{"):
        start, end = raw.find("{"), raw.rfind("}")
        if start == -1 or end <= start:
            raise LLMInvalidResponse("Antwort enthält kein JSON-Objekt")
        raw = raw[start:end + 1]
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LLMInvalidResponse(f"Ungültiges JSON: {exc}") from None
    if not isinstance(data, dict):
        raise LLMInvalidResponse("JSON ist kein Objekt")

    cls = str(data.get("classification", "")).lower().strip()
    if cls not in CLASSIFICATIONS:
        raise LLMInvalidResponse(f"Unbekannte classification '{cls}'")
    try:
        conf = float(data.get("confidence"))
    except (TypeError, ValueError):
        raise LLMInvalidResponse("confidence ist keine Zahl") from None
    if not 0.0 <= conf <= 1.0:
        raise LLMInvalidResponse("confidence außerhalb 0..1")
    indicators = data.get("indicators", [])
    if not isinstance(indicators, list) or not all(isinstance(i, str) for i in indicators):
        raise LLMInvalidResponse("indicators ist keine Liste von Strings")
    lq = str(data.get("language_quality", "gut")).lower().strip()
    if lq not in LANGUAGE_QUALITY:
        raise LLMInvalidResponse(f"Unbekannte language_quality '{lq}'")
    summary = data.get("summary", "")
    if not isinstance(summary, str):
        raise LLMInvalidResponse("summary ist kein String")
    return LLMResult(
        classification=cls,
        confidence=conf,
        indicators=[i[:80] for i in indicators[:10]],
        language_quality=lq,
        summary=summary[:300],
    )
