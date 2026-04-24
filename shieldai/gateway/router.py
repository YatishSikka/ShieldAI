"""OpenAI-compatible API routes.

Drop-in replacement: point your app's base_url at ShieldAI and every
request is automatically safety-wrapped.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request

from shieldai.config import get_settings
from shieldai.models import ChatCompletionRequest, ChatCompletionResponse

router = APIRouter()


def _get_pipeline(request: Request):
    return request.app.state.pipeline


# ------------------------------------------------------------------
# OpenAI-compatible endpoints
# ------------------------------------------------------------------

@router.post("/v1/chat/completions", response_model=ChatCompletionResponse)
async def chat_completions(body: ChatCompletionRequest, request: Request):
    pipeline = _get_pipeline(request)
    return await pipeline.process(body)


@router.get("/v1/models")
async def list_models():
    settings = get_settings()
    return {
        "object": "list",
        "data": [
            {
                "id": f"shieldai-proxy-{settings.llm_model_name}",
                "object": "model",
                "created": int(time.time()),
                "owned_by": "shieldai",
                "meta": {"backend_model": settings.llm_model_name},
            }
        ],
    }


# ------------------------------------------------------------------
# ShieldAI-specific endpoints
# ------------------------------------------------------------------

@router.get("/health")
async def health():
    return {"status": "healthy", "service": "shieldai"}


@router.get("/v1/safety/policy")
async def get_policy(request: Request):
    pipeline = _get_pipeline(request)
    return pipeline.policy.to_dict()


@router.post("/v1/safety/scan")
async def scan_text(body: dict[str, Any], request: Request):
    """Scan text for safety issues without forwarding to LLM.
    Useful for pre-flight checks or content moderation.
    """
    pipeline = _get_pipeline(request)
    text = body.get("text", "")

    input_verdict = pipeline.input_guard.check(text)

    pii_entities = pipeline.pii_detector.detect(text)
    redaction = pipeline.pii_redactor.redact(text, pii_entities) if pii_entities else None

    return {
        "safety": input_verdict.model_dump(),
        "pii": {
            "entities_found": len(pii_entities),
            "entities": [e.model_dump() for e in pii_entities],
            "redacted_text": redaction.redacted_text if redaction else text,
        },
    }
