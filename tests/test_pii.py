"""Tests for PII detection and redaction."""

import pytest
from shieldai.pii.detector import RegexDetector
from shieldai.pii.redactor import PIIVault, Redactor
from shieldai.models import PIIType


@pytest.fixture
def detector():
    return RegexDetector()


@pytest.fixture
def redactor():
    vault = PIIVault()
    return Redactor(vault=vault)


class TestRegexDetector:
    def test_detects_email(self, detector):
        entities = detector.detect("Contact me at john@example.com for details")
        assert any(e.entity_type == PIIType.EMAIL for e in entities)
        assert any(e.value == "john@example.com" for e in entities)

    def test_detects_ssn(self, detector):
        entities = detector.detect("My SSN is 123-45-6789")
        assert any(e.entity_type == PIIType.SSN for e in entities)

    def test_detects_phone(self, detector):
        entities = detector.detect("Call me at (555) 123-4567")
        assert any(e.entity_type == PIIType.PHONE for e in entities)

    def test_detects_ip(self, detector):
        entities = detector.detect("Server is at 192.168.1.100")
        assert any(e.entity_type == PIIType.IP_ADDRESS for e in entities)

    def test_no_false_positives_on_clean_text(self, detector):
        entities = detector.detect("The weather is nice today in Seattle")
        assert len(entities) == 0

    def test_detects_multiple_pii(self, detector):
        text = "Email: test@test.com, SSN: 123-45-6789, Phone: 555-123-4567"
        entities = detector.detect(text)
        types = {e.entity_type for e in entities}
        assert PIIType.EMAIL in types
        assert PIIType.SSN in types


class TestRedactor:
    def test_redacts_email(self, detector, redactor):
        text = "Send to john@example.com please"
        entities = detector.detect(text)
        result = redactor.redact(text, entities)
        assert "john@example.com" not in result.redacted_text
        assert "[PII_EMAIL_" in result.redacted_text

    def test_vault_round_trip(self, detector, redactor):
        text = "My SSN is 123-45-6789"
        entities = detector.detect(text)
        result = redactor.redact(text, entities)
        restored = redactor.de_redact(result.redacted_text)
        assert "123-45-6789" in restored

    def test_no_redaction_needed(self, detector, redactor):
        text = "Hello world, no PII here"
        entities = detector.detect(text)
        result = redactor.redact(text, entities)
        assert result.redacted_text == text
        assert len(result.entities_found) == 0


class TestPIIVault:
    def test_encrypted_vault(self):
        from cryptography.fernet import Fernet
        key = Fernet.generate_key().decode()
        vault = PIIVault(encryption_key=key)

        from shieldai.models import PIIEntity
        entity = PIIEntity(
            entity_type=PIIType.EMAIL,
            value="secret@email.com",
            start=0, end=16,
        )
        token = vault.store(entity)
        retrieved = vault.retrieve(token)
        assert retrieved == "secret@email.com"
