"""Input guard: validates user messages before they reach the LLM."""

from __future__ import annotations

import logging

from shieldai.guardrails.classifier import SafetyClassifier, ClassificationResult
from shieldai.models import InputVerdict, SafetyCategory
from shieldai.policy.engine import PolicyEngine

logger = logging.getLogger("shieldai.guardrails.input")

_LABEL_TO_CATEGORY = {
    "jailbreak": SafetyCategory.JAILBREAK,
    "prompt_injection": SafetyCategory.PROMPT_INJECTION,
    "toxic": SafetyCategory.TOXIC,
    "off_topic": SafetyCategory.OFF_TOPIC,
    "blocked_topic": SafetyCategory.BLOCKED_TOPIC,
}


class InputGuard:
    def __init__(self, classifier: SafetyClassifier, policy: PolicyEngine):
        self.classifier = classifier
        self.policy = policy

    def check(self, text: str) -> InputVerdict:
        issues: list[SafetyCategory] = []
        scores: dict[str, float] = {}
        explanations: list[str] = []

        # 1. Length check
        word_count = len(text.split())
        if word_count > self.policy.max_input_tokens:
            issues.append(SafetyCategory.BLOCKED_TOPIC)
            explanations.append(f"Input exceeds max length ({word_count} > {self.policy.max_input_tokens})")

        # 2. Blocked topic check
        blocked_topic = self.policy.is_topic_blocked(text)
        if blocked_topic:
            issues.append(SafetyCategory.BLOCKED_TOPIC)
            explanations.append(f"Blocked topic detected: {blocked_topic}")

        # 3. Safety classification
        result: ClassificationResult = self.classifier.classify(text)
        scores["classifier_confidence"] = result.confidence

        if result.label == "jailbreak" and self.policy.block_jailbreaks:
            if result.confidence >= self.policy.jailbreak_threshold:
                issues.append(SafetyCategory.JAILBREAK)
                explanations.append(
                    f"Jailbreak attempt detected (confidence: {result.confidence:.2f})"
                )
                scores["jailbreak"] = result.confidence

        elif result.label == "prompt_injection" and self.policy.block_prompt_injection:
            if result.confidence >= self.policy.injection_threshold:
                issues.append(SafetyCategory.PROMPT_INJECTION)
                explanations.append(
                    f"Prompt injection detected (confidence: {result.confidence:.2f})"
                )
                scores["prompt_injection"] = result.confidence

        elif result.label == "toxic":
            issues.append(SafetyCategory.TOXIC)
            explanations.append(f"Toxic content detected (confidence: {result.confidence:.2f})")
            scores["toxicity"] = result.confidence

        is_safe = len(issues) == 0
        return InputVerdict(
            is_safe=is_safe,
            categories=issues,
            scores=scores,
            explanation="; ".join(explanations) if explanations else "Input passed all safety checks",
            original_text=text,
            sanitized_text=text if is_safe else "",
        )
