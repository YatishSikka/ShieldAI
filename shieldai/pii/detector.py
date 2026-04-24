"""Hybrid PII detector: regex patterns + transformer-based NER."""

from __future__ import annotations

import logging
from typing import Sequence

from shieldai.models import PIIEntity, PIIType
from shieldai.pii.patterns import PATTERNS, PII_TYPE_MAP

logger = logging.getLogger("shieldai.pii.detector")


class RegexDetector:
    """Fast, deterministic PII detection via compiled regex patterns."""

    def detect(self, text: str) -> list[PIIEntity]:
        entities: list[PIIEntity] = []
        for pattern_name, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                pii_type_str = PII_TYPE_MAP.get(pattern_name, pattern_name)
                try:
                    pii_type = PIIType(pii_type_str)
                except ValueError:
                    continue
                entities.append(
                    PIIEntity(
                        entity_type=pii_type,
                        value=match.group(),
                        start=match.start(),
                        end=match.end(),
                        confidence=0.95,
                    )
                )
        return entities


class NERDetector:
    """Transformer-based NER for context-dependent PII (names, addresses).

    Uses a token classification model to detect PERSON and LOCATION entities
    that regex can't reliably catch.
    """

    def __init__(self, model_name: str = "dslim/bert-base-NER"):
        self._pipeline = None
        self._model_name = model_name

    def _load(self):
        if self._pipeline is not None:
            return
        try:
            from transformers import pipeline
            self._pipeline = pipeline(
                "ner",
                model=self._model_name,
                aggregation_strategy="simple",
                device=-1,
            )
            logger.info("NER model loaded: %s", self._model_name)
        except Exception as e:
            logger.warning("NER model unavailable, falling back to regex-only: %s", e)
            self._pipeline = None

    def detect(self, text: str) -> list[PIIEntity]:
        self._load()
        if self._pipeline is None:
            return []

        entities: list[PIIEntity] = []
        ner_label_map = {
            "PER": PIIType.PERSON_NAME,
            "LOC": PIIType.ADDRESS,
        }
        try:
            results = self._pipeline(text)
            for ent in results:
                label = ent["entity_group"]
                pii_type = ner_label_map.get(label)
                if pii_type is None:
                    continue
                entities.append(
                    PIIEntity(
                        entity_type=pii_type,
                        value=ent["word"],
                        start=ent["start"],
                        end=ent["end"],
                        confidence=round(float(ent["score"]), 3),
                    )
                )
        except Exception as e:
            logger.error("NER detection failed: %s", e)
        return entities


class HybridDetector:
    """Combines regex and NER detectors, deduplicating overlapping spans."""

    def __init__(self, use_ner: bool = True, ner_model: str = "dslim/bert-base-NER"):
        self.regex_detector = RegexDetector()
        self.ner_detector = NERDetector(ner_model) if use_ner else None

    def detect(self, text: str) -> list[PIIEntity]:
        entities = self.regex_detector.detect(text)
        if self.ner_detector:
            entities.extend(self.ner_detector.detect(text))
        return _deduplicate(entities)


def _deduplicate(entities: Sequence[PIIEntity]) -> list[PIIEntity]:
    """Remove overlapping PII spans, keeping the higher-confidence one."""
    if not entities:
        return []
    sorted_ents = sorted(entities, key=lambda e: (e.start, -e.confidence))
    result: list[PIIEntity] = [sorted_ents[0]]
    for ent in sorted_ents[1:]:
        prev = result[-1]
        if ent.start < prev.end:
            if ent.confidence > prev.confidence:
                result[-1] = ent
        else:
            result.append(ent)
    return result
