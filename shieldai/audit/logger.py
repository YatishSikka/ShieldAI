"""Async audit logger that persists every pipeline event to the database."""

from __future__ import annotations

import logging

from shieldai.db.database import get_session_factory
from shieldai.db.models import AuditLog
from shieldai.models import PipelineEvent

logger = logging.getLogger("shieldai.audit")


async def log_event(event: PipelineEvent) -> None:
    factory = get_session_factory()
    async with factory() as session:
        row = AuditLog(
            request_id=event.request_id,
            timestamp=event.timestamp,
            user_id=event.user_id,
            input_text=event.input_text,
            output_text=event.output_text,
            input_safe=event.input_verdict.is_safe if event.input_verdict else True,
            output_safe=event.output_verdict.is_safe if event.output_verdict else True,
            input_categories=",".join(
                c.value for c in (event.input_verdict.categories if event.input_verdict else [])
            ),
            output_categories=",".join(
                c.value for c in (event.output_verdict.categories if event.output_verdict else [])
            ),
            pii_found_input=(
                len(event.pii_redacted_input.entities_found)
                if event.pii_redacted_input else 0
            ),
            pii_found_output=(
                len(event.pii_redacted_output.entities_found)
                if event.pii_redacted_output else 0
            ),
            pii_types=",".join(
                {
                    e.entity_type.value
                    for r in [event.pii_redacted_input, event.pii_redacted_output]
                    if r
                    for e in r.entities_found
                }
            ),
            blocked=event.blocked,
            block_reason=event.block_reason,
            latency_ms=event.latency_ms,
            llm_model=event.llm_model,
        )
        session.add(row)
        await session.commit()
        logger.debug("Audit log saved: %s", event.request_id)
