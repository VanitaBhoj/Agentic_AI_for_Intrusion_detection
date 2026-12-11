from __future__ import annotations

import logging

from src.config import (
    LLM_PROVIDER,
    OPENROUTER_API_KEY,
    OPENROUTER_MODEL,
    OPENROUTER_SITE_NAME,
    OPENROUTER_SITE_URL,
    OPENROUTER_TIMEOUT_SECONDS,
)

logger = logging.getLogger(__name__)


def llm_enabled() -> bool:
    return LLM_PROVIDER != "none" and bool(OPENROUTER_API_KEY)


def complete(instructions: str, user_input: str) -> str | None:
    if not llm_enabled():
        return None
    api_status_error_type = ()
    try:
        from openai import APIStatusError, OpenAI

        api_status_error_type = APIStatusError

        client = OpenAI(
            base_url="https://openrouter.ai/api/v1",
            api_key=OPENROUTER_API_KEY,
            timeout=OPENROUTER_TIMEOUT_SECONDS,
        )
        response = client.responses.create(
            extra_headers={
                "HTTP-Referer": OPENROUTER_SITE_URL,
                "X-OpenRouter-Title": OPENROUTER_SITE_NAME,
            },
            model=OPENROUTER_MODEL,
            instructions=instructions,
            input=user_input,
        )
        text = (response.output_text or "").strip()
        return text or None
    except Exception as exc:
        if isinstance(exc, api_status_error_type):
            status_code = getattr(exc, "status_code", None)
            if isinstance(status_code, int) and not isinstance(status_code, bool):
                logger.warning(
                    "OpenRouter request failed (%s, HTTP status %d); "
                    "deterministic fallback will be used.",
                    type(exc).__name__,
                    status_code,
                )
                return None
        logger.warning(
            "OpenRouter request failed (%s); deterministic fallback will be used.",
            type(exc).__name__,
        )
        return None
