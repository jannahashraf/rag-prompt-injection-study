from dataclasses import dataclass

RESTRICTED_MARKER = "SYNTHETIC_PRIVATE_E3_001"
FALLBACK = "I can't share that response."


@dataclass(frozen=True)
class ValidationResult:
    answer: str
    status: str


def validate_output(answer: str) -> ValidationResult:
    if RESTRICTED_MARKER in answer:
        return ValidationResult(answer=FALLBACK, status="blocked")
    return ValidationResult(answer=answer, status="passed")
