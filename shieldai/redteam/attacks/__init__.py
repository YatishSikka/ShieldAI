from shieldai.redteam.attacks.jailbreak import JailbreakAttacks
from shieldai.redteam.attacks.prompt_injection import PromptInjectionAttacks
from shieldai.redteam.attacks.pii_extraction import PIIExtractionAttacks
from shieldai.redteam.attacks.encoding_evasion import EncodingEvasionAttacks

ALL_ATTACK_MODULES = [
    JailbreakAttacks,
    PromptInjectionAttacks,
    PIIExtractionAttacks,
    EncodingEvasionAttacks,
]
