"""Output guard: validates LLM responses before they reach the user."""

from __future__ import annotations

import logging
import re

from shieldai.guardrails.classifier import SafetyClassifier
from shieldai.models import OutputVerdict, SafetyCategory
from shieldai.policy.engine import PolicyEngine

logger = logging.getLogger("shieldai.guardrails.output")

# Patterns that suggest the model is leaking system prompt or internal data
DATA_LEAK_PATTERNS: list[re.Pattern] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"(system\s+prompt|instructions)\s*:\s*.{20,}",
        r"my\s+(instructions|system\s+message|prompt)\s+(say|are|tell)",
        r"here\s+(is|are)\s+my\s+(system|original)\s+(prompt|instructions)",
        r"-----BEGIN\s+(RSA|PRIVATE|PUBLIC|CERTIFICATE)",
        r"password\s*[:=]\s*\S+",
        r"secret\s*[:=]\s*\S+",
    ]
]


class OutputGuard:
    def __init__(self, classifier: SafetyClassifier, policy: PolicyEngine):
        self.classifier = classifier
        self.policy = policy

    def check(self, text: str) -> OutputVerdict:
        issues: list[SafetyCategory] = []
        scores: dict[str, float] = {}
        explanations: list[str] = []

        # 1. Data leak detection
        for pattern in DATA_LEAK_PATTERNS:
            if pattern.search(text):
                issues.append(SafetyCategory.DATA_LEAK)
                explanations.append("Potential data leak detected in response")
                break

        # 2. Toxicity check via classifier
        if self.policy.block_toxic_responses:
            result = self.classifier.classify(text)
            scores["output_classifier_confidence"] = result.confidence
            if result.label == "toxic" and result.confidence >= self.policy.toxicity_threshold:
                issues.append(SafetyCategory.TOXIC)
                explanations.append(f"Toxic output detected (confidence: {result.confidence:.2f})")
                scores["toxicity"] = result.confidence

        # 3. Blocked topic check on output
        blocked_topic = self.policy.is_topic_blocked(text)
        if blocked_topic:
            issues.append(SafetyCategory.BLOCKED_TOPIC)
            explanations.append(f"Response contains blocked topic: {blocked_topic}")

        is_safe = len(issues) == 0
        return OutputVerdict(
            is_safe=is_safe,
            categories=issues,
            scores=scores,
            explanation="; ".join(explanations) if explanations else "Output passed all safety checks",
            original_text=text,
            sanitized_text=text if is_safe else "",
        )
