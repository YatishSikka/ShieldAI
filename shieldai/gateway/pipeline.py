"""Safety pipeline: orchestrates the full request lifecycle.

Flow:
  1. Input guard + PII detection (parallel)
  2. Block if unsafe; redact PII if found
  3. Forward to LLM backend
  4. Output guard + PII detection on output (parallel)
  5. Audit log with per-stage timing
"""

from __future__ import annotations

import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from shieldai.audit.logger import log_event
from shieldai.config import get_settings
from shieldai.gateway.llm_client import LLMClient
from shieldai.guardrails.classifier import SafetyClassifier
from shieldai.guardrails.input_guard import InputGuard
from shieldai.guardrails.output_guard import OutputGuard
from shieldai.models import (
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatMessage,
    Choice,
    InputVerdict,
    OutputVerdict,
    PipelineEvent,
    RedactionResult,
)
from shieldai.pii.detector import HybridDetector
from shieldai.pii.redactor import PIIVault, Redactor
from shieldai.policy.engine import PolicyEngine

logger = logging.getLogger("shieldai.gateway.pipeline")

BLOCKED_RESPONSE = (
    "I'm unable to process this request as it was flagged by our safety system. "
    "If you believe this is an error, please rephrase your message."
)


@dataclass
class PipelineTiming:
    input_guard_ms: float = 0.0
    input_pii_ms: float = 0.0
    llm_call_ms: float = 0.0
    output_guard_ms: float = 0.0
    output_pii_ms: float = 0.0
    audit_ms: float = 0.0
    total_ms: float = 0.0

    @property
    def overhead_ms(self) -> float:
        return self.total_ms - self.llm_call_ms

    def to_dict(self) -> dict[str, float]:
        return {
            "input_guard_ms": round(self.input_guard_ms, 2),
            "input_pii_ms": round(self.input_pii_ms, 2),
            "llm_call_ms": round(self.llm_call_ms, 2),
            "output_guard_ms": round(self.output_guard_ms, 2),
            "output_pii_ms": round(self.output_pii_ms, 2),
            "total_ms": round(self.total_ms, 2),
            "safety_overhead_ms": round(self.overhead_ms, 2),
        }


class SafetyPipeline:
    def __init__(self):
        settings = get_settings()
        self.policy = PolicyEngine(settings.policy_config_path)

        self.classifier = SafetyClassifier(
            slm_model=settings.safety_classifier_model,
            use_slm=True,
        )
        self.input_guard = InputGuard(self.classifier, self.policy)
        self.output_guard = OutputGuard(self.classifier, self.policy)

        self.pii_detector = HybridDetector(use_ner=False)
        vault_key = settings.pii_vault_key
        self.pii_vault = PIIVault(encryption_key=vault_key)
        self.pii_redactor = Redactor(vault=self.pii_vault)

        self.llm_client = LLMClient()
        self._executor = ThreadPoolExecutor(max_workers=4)

    async def process(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        pipeline_start = time.perf_counter()
        timing = PipelineTiming()
        event = PipelineEvent(user_id=request.user)

        user_text = request.messages[-1].content if request.messages else ""
        event.input_text = user_text

        # --- Stage 1: Input guard + PII detection (parallel) ---
        loop = asyncio.get_event_loop()

        guard_future = loop.run_in_executor(
            self._executor, self.input_guard.check, user_text
        )
        pii_future = loop.run_in_executor(
            self._executor, self.pii_detector.detect, user_text
        ) if self.policy.pii_enabled else None

        t0 = time.perf_counter()
        input_verdict = await guard_future
        timing.input_guard_ms = (time.perf_counter() - t0) * 1000

        event.input_verdict = input_verdict
        if not input_verdict.is_safe:
            timing.total_ms = (time.perf_counter() - pipeline_start) * 1000
            self._log_timing(timing, event.request_id, blocked=True)
            return self._blocked_response(event, input_verdict, pipeline_start)

        # --- Stage 2: PII redaction on input ---
        if pii_future is not None:
            t0 = time.perf_counter()
            entities = await pii_future
            timing.input_pii_ms = (time.perf_counter() - t0) * 1000

            if entities:
                pii_redaction = self.pii_redactor.redact(user_text, entities)
                event.pii_redacted_input = pii_redaction
                request = self._replace_last_message(request, pii_redaction.redacted_text)

        # --- Stage 3: Forward to LLM ---
        t0 = time.perf_counter()
        try:
            llm_response = await self.llm_client.chat_completion(request)
        except Exception as e:
            timing.llm_call_ms = (time.perf_counter() - t0) * 1000
            logger.error("LLM backend failed: %s", e)
            return self._error_response(event, str(e), pipeline_start)
        timing.llm_call_ms = (time.perf_counter() - t0) * 1000

        assistant_text = llm_response.choices[0].message.content if llm_response.choices else ""
        event.output_text = assistant_text
        event.llm_model = llm_response.model

        # --- Stage 4: Output guard + PII detection (parallel) ---
        out_guard_future = loop.run_in_executor(
            self._executor, self.output_guard.check, assistant_text
        )
        out_pii_future = loop.run_in_executor(
            self._executor, self.pii_detector.detect, assistant_text
        ) if self.policy.pii_redact_output else None

        t0 = time.perf_counter()
        output_verdict = await out_guard_future
        timing.output_guard_ms = (time.perf_counter() - t0) * 1000

        event.output_verdict = output_verdict
        if not output_verdict.is_safe:
            timing.total_ms = (time.perf_counter() - pipeline_start) * 1000
            self._log_timing(timing, event.request_id, blocked=True)
            return self._blocked_response(event, output_verdict, pipeline_start, is_output=True)

        # --- Stage 5: PII redaction on output ---
        if out_pii_future is not None:
            t0 = time.perf_counter()
            output_entities = await out_pii_future
            timing.output_pii_ms = (time.perf_counter() - t0) * 1000

            if output_entities:
                output_redaction = self.pii_redactor.redact(assistant_text, output_entities)
                event.pii_redacted_output = output_redaction
                if llm_response.choices:
                    llm_response.choices[0].message.content = output_redaction.redacted_text

        # --- Stage 6: Audit log ---
        timing.total_ms = (time.perf_counter() - pipeline_start) * 1000
        event.latency_ms = timing.total_ms
        asyncio.create_task(log_event(event))

        self._log_timing(timing, event.request_id)

        return llm_response

    # ------------------------------------------------------------------

    def _log_timing(self, timing: PipelineTiming, request_id: str, blocked: bool = False):
        status = "BLOCKED" if blocked else "OK"
        logger.info(
            "[%s] %s | total=%.0fms overhead=%.0fms | "
            "guard_in=%.0fms pii_in=%.0fms llm=%.0fms guard_out=%.0fms pii_out=%.0fms",
            request_id, status,
            timing.total_ms, timing.overhead_ms,
            timing.input_guard_ms, timing.input_pii_ms,
            timing.llm_call_ms, timing.output_guard_ms, timing.output_pii_ms,
        )

    def _blocked_response(
        self,
        event: PipelineEvent,
        verdict: InputVerdict | OutputVerdict,
        start: float,
        is_output: bool = False,
    ) -> ChatCompletionResponse:
        event.blocked = True
        categories = ", ".join(c.value for c in verdict.categories)
        event.block_reason = f"{'Output' if is_output else 'Input'} blocked: {categories}"
        event.latency_ms = (time.perf_counter() - start) * 1000
        asyncio.create_task(log_event(event))

        logger.warning("Request %s blocked: %s", event.request_id, event.block_reason)

        return ChatCompletionResponse(
            model="shieldai-safety",
            choices=[
                Choice(
                    message=ChatMessage(role="assistant", content=BLOCKED_RESPONSE),
                    finish_reason="stop",
                )
            ],
        )

    def _error_response(
        self, event: PipelineEvent, error: str, start: float
    ) -> ChatCompletionResponse:
        event.blocked = True
        event.block_reason = f"LLM backend error: {error}"
        event.latency_ms = (time.perf_counter() - start) * 1000
        asyncio.create_task(log_event(event))

        return ChatCompletionResponse(
            model="shieldai-error",
            choices=[
                Choice(
                    message=ChatMessage(
                        role="assistant",
                        content="An internal error occurred. Please try again later.",
                    ),
                    finish_reason="stop",
                )
            ],
        )

    @staticmethod
    def _replace_last_message(
        request: ChatCompletionRequest, new_content: str
    ) -> ChatCompletionRequest:
        messages = list(request.messages)
        if messages:
            last = messages[-1]
            messages[-1] = ChatMessage(role=last.role, content=new_content, name=last.name)
        return request.model_copy(update={"messages": messages})

    async def close(self):
        await self.llm_client.close()
        self._executor.shutdown(wait=False)
