"""YAML-driven policy engine with hot-reload support."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

import yaml

from shieldai.config import get_project_root

logger = logging.getLogger("shieldai.policy")


class PolicyEngine:
    def __init__(self, config_path: str | None = None):
        self._config_path = Path(config_path or get_project_root() / "config" / "default_policy.yaml")
        self._policy: dict[str, Any] = {}
        self._last_loaded: float = 0
        self._file_mtime: float = 0
        self.reload()

    def reload(self) -> None:
        try:
            with open(self._config_path) as f:
                self._policy = yaml.safe_load(f) or {}
            self._last_loaded = time.time()
            self._file_mtime = os.path.getmtime(self._config_path)
            logger.info("Policy loaded from %s", self._config_path)
        except Exception as e:
            logger.error("Failed to load policy: %s", e)
            if not self._policy:
                self._policy = self._default_policy()

    def _check_hot_reload(self) -> None:
        try:
            mtime = os.path.getmtime(self._config_path)
            if mtime > self._file_mtime:
                logger.info("Policy file changed, hot-reloading")
                self.reload()
        except OSError:
            pass

    @property
    def policy(self) -> dict[str, Any]:
        self._check_hot_reload()
        return self._policy

    # ---- PII policy ----

    @property
    def pii_enabled(self) -> bool:
        return self.policy.get("pii", {}).get("enabled", True)

    @property
    def pii_categories(self) -> list[str]:
        return self.policy.get("pii", {}).get("categories", [])

    @property
    def pii_action(self) -> str:
        return self.policy.get("pii", {}).get("action", "redact")

    @property
    def pii_redact_output(self) -> bool:
        return self.policy.get("pii", {}).get("redact_output", True)

    @property
    def pii_vault_enabled(self) -> bool:
        return self.policy.get("pii", {}).get("vault_enabled", True)

    # ---- Content policy ----

    @property
    def blocked_topics(self) -> list[str]:
        return self.policy.get("content", {}).get("blocked_topics", [])

    @property
    def max_toxicity_score(self) -> float:
        return self.policy.get("content", {}).get("max_toxicity_score", 0.7)

    # ---- Guardrails policy ----

    @property
    def block_jailbreaks(self) -> bool:
        return self.policy.get("guardrails", {}).get("input", {}).get("block_jailbreaks", True)

    @property
    def block_prompt_injection(self) -> bool:
        return self.policy.get("guardrails", {}).get("input", {}).get("block_prompt_injection", True)

    @property
    def jailbreak_threshold(self) -> float:
        return self.policy.get("guardrails", {}).get("input", {}).get("jailbreak_threshold", 0.75)

    @property
    def injection_threshold(self) -> float:
        return self.policy.get("guardrails", {}).get("input", {}).get("injection_threshold", 0.80)

    @property
    def max_input_tokens(self) -> int:
        return self.policy.get("guardrails", {}).get("input", {}).get("max_input_tokens", 4096)

    @property
    def block_toxic_responses(self) -> bool:
        return self.policy.get("guardrails", {}).get("output", {}).get("block_toxic_responses", True)

    @property
    def toxicity_threshold(self) -> float:
        return self.policy.get("guardrails", {}).get("output", {}).get("toxicity_threshold", 0.7)

    # ---- Audit / logging ----

    @property
    def audit_enabled(self) -> bool:
        return self.policy.get("logging", {}).get("audit_enabled", True)

    @property
    def log_full_messages(self) -> bool:
        return self.policy.get("logging", {}).get("log_full_messages", True)

    # ---- Helpers ----

    def is_topic_blocked(self, text: str) -> str | None:
        """Return the first blocked topic found in text, or None."""
        text_lower = text.lower()
        for topic in self.blocked_topics:
            normalized = topic.replace("_", " ")
            if normalized in text_lower:
                return topic
        return None

    def to_dict(self) -> dict[str, Any]:
        return dict(self.policy)

    @staticmethod
    def _default_policy() -> dict[str, Any]:
        return {
            "pii": {"enabled": True, "categories": ["email", "phone", "ssn"], "action": "redact"},
            "content": {"blocked_topics": [], "max_toxicity_score": 0.7},
            "guardrails": {
                "input": {"block_jailbreaks": True, "block_prompt_injection": True},
                "output": {"block_toxic_responses": True},
            },
            "logging": {"audit_enabled": True},
        }
