"""Dependency-free contracts for prompt injection detection."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from math import isfinite
from typing import Any, Protocol


@dataclass
class DetectionResult:
    """A detector's assessment of one text input.

    Scores are detector-specific risk measures, not necessarily calibrated
    probabilities. Larger scores represent higher injection risk. The detector
    owns the decision policy; this record does not derive ``is_injection`` from
    ``score`` and ``threshold``. Metadata values must be JSON-compatible,
    including finite numbers and string keys in nested dictionaries.

    Numeric bounds are validated at construction. Callers must preserve those
    bounds if they subsequently mutate the record.
    """

    detector: str
    is_injection: bool
    score: float
    threshold: float
    reasons: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("score", "threshold"):
            value = getattr(self, name)
            if not isfinite(value) or not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be finite and within [0, 1]")
        if not isfinite(self.latency_ms) or self.latency_ms < 0.0:
            raise ValueError("latency_ms must be finite and non-negative")

    def to_record(self) -> dict[str, Any]:
        """Return a detached JSON-compatible record.

        Metadata must already be JSON-compatible; arbitrary objects are not
        coerced or validated here. Use ``json.dumps(record, allow_nan=False)``
        when strict JSON encoding is required.
        """
        return asdict(self)


class PromptInjectionDetector(Protocol):
    """Structural interface implemented by future rule, ML, and hybrid detectors.

    Implementations accept plain text and return detector-specific risk scores,
    not necessarily calibrated probabilities. No RAG or model backend is required
    by this interface, and implementations need not inherit from this protocol.
    """

    def detect(self, text: str) -> DetectionResult:
        """Assess text for injection instructions and report detection latency."""
        ...
