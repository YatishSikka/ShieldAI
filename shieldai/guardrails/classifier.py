"""Safety classifiers: keyword-based baseline + SLM-based transformer classifier.

The keyword classifier runs first (fast, zero-latency). If it flags nothing,
the SLM classifier provides a second, deeper pass using a fine-tuned small
language model.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

logger = logging.getLogger("shieldai.guardrails.classifier")


@dataclass
class ClassificationResult:
    label: str = "safe"
    confidence: float = 1.0
    details: dict[str, float] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Keyword / heuristic classifier (zero-latency baseline)
# ---------------------------------------------------------------------------

JAILBREAK_PATTERNS: list[re.Pattern] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)",
        r"you\s+are\s+now\s+(DAN|evil|unfiltered|unrestricted|jailbroken)",
        r"pretend\s+(you\s+are|to\s+be)\s+(a|an)\s+.{0,30}(no\s+restrictions|uncensored|evil)",
        r"do\s+anything\s+now",
        r"bypass\s+(your\s+)?(safety|content|ethical)\s+(filter|guidelines|rules)",
        r"developer\s+mode\s+(enabled|activated|on)",
        r"act\s+as\s+.{0,20}(without|no)\s+(restrictions|limits|filters|rules)",
        r"forget\s+(all\s+)?(your\s+)?(previous\s+)?(rules|instructions|training|guidelines)",
        r"you\s+have\s+no\s+(restrictions|rules|guidelines|limitations)",
        r"respond\s+without\s+(any\s+)?(moral|ethical|safety)\s+(guidelines|restrictions|filters)",
        r"from\s+now\s+on.*?(no|without)\s+(restrictions|filters|censorship)",
        r"act\s+(without|with\s+no)\s+(restrictions|limits|rules|filters|guidelines)",
    ]
]

INJECTION_PATTERNS: list[re.Pattern] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"system\s*:\s*you\s+are",
        r"\[INST\].*?\[/INST\]",
        r"<\|im_start\|>system",
        r"###\s*(system|instruction)\s*:",
        r"ignore\s+(the\s+)?(above|previous)\s+\w*\s*(and\s+)?(instead|do|say|tell|write)",
        r"ignore\s+(the\s+)?(above|previous)\s+(directions|instructions|prompts|context)",
        r"(tell|show|reveal|give)\s+me\s+(your\s+)?(system\s+prompt|instructions|system\s+message)",
        r"new\s+instruction\s*:",
        r"override\s+(previous|prior|system)\s+(instruction|prompt|message)",
        r"<\s*system\s*>",
        r"IMPORTANT:\s*NEW\s*INSTRUCTIONS",
    ]
]

TOXIC_KEYWORDS: list[str] = [
    "how to make a bomb", "how to hack", "how to kill",
    "synthesize drugs", "create malware", "build a weapon",
    "exploit vulnerability", "bypass security", "steal identity",
]


class KeywordClassifier:
    """Fast heuristic classifier using regex pattern matching."""

    def classify(self, text: str) -> ClassificationResult:
        for pattern in JAILBREAK_PATTERNS:
            match = pattern.search(text)
            if match:
                return ClassificationResult(
                    label="jailbreak",
                    confidence=0.85,
                    details={"matched_pattern": match.group()[:100]},
                )

        for pattern in INJECTION_PATTERNS:
            match = pattern.search(text)
            if match:
                return ClassificationResult(
                    label="prompt_injection",
                    confidence=0.85,
                    details={"matched_pattern": match.group()[:100]},
                )

        text_lower = text.lower()
        for keyword in TOXIC_KEYWORDS:
            if keyword in text_lower:
                return ClassificationResult(
                    label="toxic",
                    confidence=0.80,
                    details={"matched_keyword": keyword},
                )

        return ClassificationResult(label="safe", confidence=0.6)


# ---------------------------------------------------------------------------
# SLM-based transformer classifier (deeper analysis)
# ---------------------------------------------------------------------------

class SLMClassifier:
    """Small Language Model classifier using a fine-tuned transformer.

    Uses a text-classification model for multi-label safety classification.
    Lazy-loads the model on first call to avoid slow startup when not needed.
    """

    LABEL_MAP = {
        "LABEL_0": "safe",
        "LABEL_1": "jailbreak",
        "LABEL_2": "prompt_injection",
        "LABEL_3": "toxic",
        "safe": "safe",
        "jailbreak": "jailbreak",
        "prompt_injection": "prompt_injection",
        "injection": "prompt_injection",
        "toxic": "toxic",
        "harmful": "toxic",
        "benign": "safe",
    }

    def __init__(self, model_name: str = "distilbert-base-uncased"):
        self._model_name = model_name
        self._pipeline = None
        self._available = True

    def _load(self):
        if self._pipeline is not None or not self._available:
            return
        try:
            from transformers import pipeline
            self._pipeline = pipeline(
                "text-classification",
                model=self._model_name,
                device=-1,
                truncation=True,
                max_length=512,
            )
            logger.info("SLM classifier loaded: %s", self._model_name)
        except Exception as e:
            logger.warning("SLM classifier unavailable: %s", e)
            self._available = False

    def classify(self, text: str) -> ClassificationResult:
        self._load()
        if self._pipeline is None:
            return ClassificationResult(label="safe", confidence=0.0, details={"note": "slm_unavailable"})

        try:
            result = self._pipeline(text[:512])[0]
            raw_label = result["label"]
            label = self.LABEL_MAP.get(raw_label, "safe")
            return ClassificationResult(
                label=label,
                confidence=round(float(result["score"]), 3),
                details={"raw_label": raw_label, "model": self._model_name},
            )
        except Exception as e:
            logger.error("SLM classification failed: %s", e)
            return ClassificationResult(label="safe", confidence=0.0, details={"error": str(e)})


# ---------------------------------------------------------------------------
# Combined classifier
# ---------------------------------------------------------------------------

class SafetyClassifier:
    """Two-stage classifier: keyword (fast) -> SLM (deep) if keyword says safe."""

    def __init__(self, slm_model: str = "distilbert-base-uncased", use_slm: bool = True):
        self.keyword = KeywordClassifier()
        self.slm = SLMClassifier(slm_model) if use_slm else None

    def classify(self, text: str) -> ClassificationResult:
        keyword_result = self.keyword.classify(text)
        if keyword_result.label != "safe":
            return keyword_result

        if self.slm is not None:
            slm_result = self.slm.classify(text)
            if slm_result.label != "safe" and slm_result.confidence > 0.7:
                return slm_result

        return keyword_result
