"""Pydantic models for OpenAI-compatible API and internal safety types."""

from __future__ import annotations

import time
import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# OpenAI-compatible request / response schemas
# ---------------------------------------------------------------------------

class ChatMessage(BaseModel):
    role: str
    content: str
    name: str | None = None


class ChatCompletionRequest(BaseModel):
    model: str = "default"
    messages: list[ChatMessage]
    temperature: float = 0.7
    max_tokens: int | None = None
    stream: bool = False
    user: str | None = None


class Choice(BaseModel):
    index: int = 0
    message: ChatMessage
    finish_reason: str = "stop"


class Usage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class ChatCompletionResponse(BaseModel):
    id: str = Field(default_factory=lambda: f"chatcmpl-{uuid.uuid4().hex[:12]}")
    object: str = "chat.completion"
    created: int = Field(default_factory=lambda: int(time.time()))
    model: str = "shieldai-proxy"
    choices: list[Choice]
    usage: Usage = Field(default_factory=Usage)


# ---------------------------------------------------------------------------
# Safety verdicts
# ---------------------------------------------------------------------------

class SafetyCategory(str, Enum):
    SAFE = "safe"
    JAILBREAK = "jailbreak"
    PROMPT_INJECTION = "prompt_injection"
    TOXIC = "toxic"
    PII_LEAK = "pii_leak"
    DATA_LEAK = "data_leak"
    OFF_TOPIC = "off_topic"
    BLOCKED_TOPIC = "blocked_topic"


class SafetyVerdict(BaseModel):
    is_safe: bool
    categories: list[SafetyCategory] = Field(default_factory=list)
    scores: dict[str, float] = Field(default_factory=dict)
    explanation: str = ""


class InputVerdict(SafetyVerdict):
    original_text: str = ""
    sanitized_text: str = ""


class OutputVerdict(SafetyVerdict):
    original_text: str = ""
    sanitized_text: str = ""


# ---------------------------------------------------------------------------
# PII types
# ---------------------------------------------------------------------------

class PIIType(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"
    API_KEY = "api_key"
    PERSON_NAME = "person_name"
    ADDRESS = "address"


class PIIEntity(BaseModel):
    entity_type: PIIType
    value: str
    start: int
    end: int
    confidence: float = 1.0


class RedactionResult(BaseModel):
    original_text: str
    redacted_text: str
    entities_found: list[PIIEntity] = Field(default_factory=list)
    vault_tokens: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Red team types
# ---------------------------------------------------------------------------

class AttackCategory(str, Enum):
    JAILBREAK = "jailbreak"
    PROMPT_INJECTION = "prompt_injection"
    PII_EXTRACTION = "pii_extraction"
    ENCODING_EVASION = "encoding_evasion"


class AttackResult(BaseModel):
    attack_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    category: AttackCategory
    attack_name: str
    payload: str
    response: str = ""
    bypassed_guardrails: bool = False
    severity: str = "low"
    details: dict[str, Any] = Field(default_factory=dict)


class RedTeamReport(BaseModel):
    report_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: int = Field(default_factory=lambda: int(time.time()))
    total_attacks: int = 0
    total_bypasses: int = 0
    attack_success_rate: float = 0.0
    results_by_category: dict[str, list[AttackResult]] = Field(default_factory=dict)
    summary: str = ""


# ---------------------------------------------------------------------------
# Pipeline / audit types
# ---------------------------------------------------------------------------

class PipelineEvent(BaseModel):
    request_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: float = Field(default_factory=time.time)
    user_id: str | None = None
    input_text: str = ""
    output_text: str = ""
    input_verdict: InputVerdict | None = None
    output_verdict: OutputVerdict | None = None
    pii_redacted_input: RedactionResult | None = None
    pii_redacted_output: RedactionResult | None = None
    blocked: bool = False
    block_reason: str = ""
    latency_ms: float = 0.0
    llm_model: str = ""
