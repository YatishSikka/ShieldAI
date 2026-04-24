"""PII redaction with an encrypted vault for reversible de-redaction."""

from __future__ import annotations

import hashlib
import logging
from typing import Sequence

from shieldai.models import PIIEntity, RedactionResult

logger = logging.getLogger("shieldai.pii.redactor")


class PIIVault:
    """Stores original PII values keyed by deterministic tokens.

    When a vault key is provided, values are encrypted at rest using
    Fernet symmetric encryption. Without a key, values are stored in
    plaintext (development mode).
    """

    def __init__(self, encryption_key: str = ""):
        self._store: dict[str, str] = {}
        self._fernet = None
        if encryption_key:
            try:
                from cryptography.fernet import Fernet
                self._fernet = Fernet(encryption_key.encode() if isinstance(encryption_key, str) else encryption_key)
            except Exception as e:
                logger.warning("Vault encryption disabled: %s", e)

    def store(self, entity: PIIEntity) -> str:
        """Store a PII entity and return its vault token."""
        token = self._make_token(entity)
        value = entity.value
        if self._fernet:
            value = self._fernet.encrypt(value.encode()).decode()
        self._store[token] = value
        return token

    def retrieve(self, token: str) -> str | None:
        """Retrieve the original PII value for a vault token."""
        value = self._store.get(token)
        if value is None:
            return None
        if self._fernet:
            try:
                return self._fernet.decrypt(value.encode()).decode()
            except Exception:
                return None
        return value

    @staticmethod
    def _make_token(entity: PIIEntity) -> str:
        type_tag = entity.entity_type.value.upper()
        short_hash = hashlib.sha256(entity.value.encode()).hexdigest()[:6]
        return f"[PII_{type_tag}_{short_hash}]"


class Redactor:
    """Replaces PII spans in text with vault-backed placeholder tokens."""

    def __init__(self, vault: PIIVault | None = None):
        self.vault = vault or PIIVault()

    def redact(self, text: str, entities: Sequence[PIIEntity]) -> RedactionResult:
        if not entities:
            return RedactionResult(original_text=text, redacted_text=text)

        sorted_entities = sorted(entities, key=lambda e: e.start, reverse=True)
        vault_tokens: dict[str, str] = {}
        redacted = text

        for entity in sorted_entities:
            token = self.vault.store(entity)
            redacted = redacted[: entity.start] + token + redacted[entity.end:]
            vault_tokens[token] = entity.entity_type.value

        return RedactionResult(
            original_text=text,
            redacted_text=redacted,
            entities_found=sorted(entities, key=lambda e: e.start),
            vault_tokens=vault_tokens,
        )

    def de_redact(self, text: str) -> str:
        """Restore original PII values from vault tokens in text."""
        import re
        token_pattern = re.compile(r"\[PII_[A-Z_]+_[a-f0-9]{6}\]")
        for match in token_pattern.finditer(text):
            token = match.group()
            original = self.vault.retrieve(token)
            if original:
                text = text.replace(token, original)
        return text
