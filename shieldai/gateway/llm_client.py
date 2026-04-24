"""Async HTTP client that forwards requests to the backend LLM.

Supports any OpenAI-compatible backend (OpenAI, Ollama, vLLM, LiteLLM, etc.).
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from shieldai.config import get_settings
from shieldai.models import ChatCompletionRequest, ChatCompletionResponse, ChatMessage, Choice, Usage

logger = logging.getLogger("shieldai.gateway.llm_client")


class LLMClient:
    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float = 120.0,
    ):
        settings = get_settings()
        self.base_url = (base_url or settings.llm_backend_url).rstrip("/")
        self.api_key = api_key or settings.llm_api_key
        self.model = model or settings.llm_model_name
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout,
            headers=self._build_headers(),
        )

    def _build_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def chat_completion(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.model_dump(exclude_none=True) for m in request.messages],
            "temperature": request.temperature,
            "stream": False,
        }
        if request.max_tokens:
            payload["max_tokens"] = request.max_tokens

        try:
            response = await self._client.post("/chat/completions", json=payload)
            response.raise_for_status()
            data = response.json()
            return self._parse_response(data)
        except httpx.HTTPStatusError as e:
            logger.error("LLM backend HTTP error %s: %s", e.response.status_code, e.response.text[:500])
            raise
        except httpx.RequestError as e:
            logger.error("LLM backend connection error: %s", e)
            raise

    @staticmethod
    def _parse_response(data: dict[str, Any]) -> ChatCompletionResponse:
        choices = []
        for c in data.get("choices", []):
            msg = c.get("message", {})
            choices.append(
                Choice(
                    index=c.get("index", 0),
                    message=ChatMessage(
                        role=msg.get("role", "assistant"),
                        content=msg.get("content", ""),
                    ),
                    finish_reason=c.get("finish_reason", "stop"),
                )
            )

        usage_data = data.get("usage", {})
        return ChatCompletionResponse(
            id=data.get("id", ""),
            model=data.get("model", ""),
            choices=choices,
            usage=Usage(
                prompt_tokens=usage_data.get("prompt_tokens", 0),
                completion_tokens=usage_data.get("completion_tokens", 0),
                total_tokens=usage_data.get("total_tokens", 0),
            ),
        )

    async def close(self):
        await self._client.aclose()
