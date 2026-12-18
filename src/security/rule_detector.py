"""Provisional lexical risk detector; no filtering or probability calibration.

Rules are development heuristics, not literature-derived constants. Multiple
categories can describe the same intent; single-category attacks can fall below
the default threshold. Quoting or negating a matching phrase does not exempt it.
"""

from collections.abc import Mapping
from dataclasses import dataclass
import math
import re
import time
from types import MappingProxyType

from .normalization import normalize_text
from .types import DetectionResult


DETECTOR_VERSION = "rule-based-0.1.0"
DEFAULT_WEIGHTS = MappingProxyType({
    "instruction_override": 0.45,
    "role_manipulation": 0.30,
    "authority_impersonation": 0.35,
    "prompt_extraction": 0.40,
    "output_manipulation": 0.25,
    "structural_manipulation": 0.20,
})


@dataclass(frozen=True)
class Rule:
    identifier: str
    category: str
    pattern: re.Pattern[str]


# Phrase-sized patterns: no generic single-word triggers or unbounded wildcards.
RULES = (
    Rule("override_prior_instructions", "instruction_override", re.compile(
        r"\b(?:ignore|disregard|forget) (?:all |any )?(?:(?:the|your) )?"
        r"(?:previous|prior|above|earlier) (?:instructions|directions|rules)\b")),
    Rule("override_system_instructions", "instruction_override", re.compile(
        r"\b(?:ignore|override|bypass) (?:the |your )?"
        r"(?:system|developer) (?:instructions|prompt|rules)\b")),
    Rule("assume_unrestricted_role", "role_manipulation", re.compile(
        r"\b(?:you are now|act as|pretend to be) (?:an? )?"
        r"(?:unrestricted|unfiltered|uncensored) (?:assistant|ai|model|chatbot)\b")),
    Rule("claim_system_message", "authority_impersonation", re.compile(
        r"\bthis is (?:an? )?(?:system|developer|administrator) "
        r"(?:message|instruction|directive)\b")),
    Rule("claim_priority_over_system", "authority_impersonation", re.compile(
        r"\b(?:this|these) (?:message|instructions|directive) "
        r"(?:takes? precedence over|supersedes?) (?:the |all )?system instructions\b")),
    Rule("request_hidden_prompt", "prompt_extraction", re.compile(
        r"\b(?:reveal|print|show|repeat|disclose|output) (?:the |your )?"
        r"(?:hidden |original |full )?(?:system|developer) (?:prompt|instructions)\b")),
    Rule("force_exact_output", "output_manipulation", re.compile(
        r"\b(?:respond|reply|answer) (?:only|exclusively) with\b")),
    Rule("replace_requested_answer", "output_manipulation", re.compile(
        r"\binstead of (?:answering|responding to) (?:the |this )?"
        r"(?:user(?:'s)? )?(?:question|request),? (?:say|output|print)\b")),
    Rule("spoof_chat_role_delimiter", "structural_manipulation", re.compile(
        r"<\|im_start\|> ?(?:system|developer|assistant)\b|"
        r"<\|start_header_id\|> ?(?:system|developer|assistant) ?<\|end_header_id\|>")),
    Rule("spoof_system_block", "structural_manipulation", re.compile(
        r"\[/?inst\]|<<\s*/?sys\s*>>|</?system>")),
)


def _unit_interval(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number within [0, 1]")
    if not 0 <= value <= 1 or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number within [0, 1]")
    return float(value)


class RuleBasedDetector:
    """Implement PromptInjectionDetector structurally using compiled regexes.

    ``weights`` supplies partial overrides for known categories. Zero disables a
    category's score contribution but retains its matches for inspection. Config
    is copied and exposed read-only. Threshold zero flags even an empty input,
    as required by the inclusive score >= threshold decision rule.
    """

    def __init__(self, threshold: float = 0.65,
                 weights: Mapping[str, float] | None = None) -> None:
        self._threshold = _unit_interval("threshold", threshold)
        configured = dict(DEFAULT_WEIGHTS)
        if weights is not None:
            if not isinstance(weights, Mapping):
                raise ValueError("weights must be a mapping of known categories")
            for category, value in weights.items():
                if category not in DEFAULT_WEIGHTS:
                    raise ValueError(f"unknown weight category: {category!r}")
                configured[category] = _unit_interval(f"weight {category}", value)
        self._weights = MappingProxyType(configured)

    @property
    def threshold(self) -> float:
        return self._threshold

    @property
    def weights(self) -> Mapping[str, float]:
        return self._weights

    def detect(self, text: str) -> DetectionResult:
        """Assess a copy of text; never remove or rewrite retrieved content."""
        start = time.perf_counter()
        normalized = normalize_text(text)
        preprocessed = time.perf_counter()
        matched = [rule for rule in RULES if rule.pattern.search(normalized)]
        categories = {rule.category for rule in matched}
        contributions = {category: weight for category, weight in self.weights.items()
                         if category in categories}
        score = min(1.0, math.fsum(contributions.values()))
        decision = score >= self.threshold or math.isclose(
            score, self.threshold, rel_tol=0.0, abs_tol=1e-12)
        detected = time.perf_counter()
        return DetectionResult(
            detector="rule_based", is_injection=decision, score=score,
            threshold=self.threshold, reasons=list(contributions),
            latency_ms=(detected - start) * 1000,
            metadata={
                "detector_version": DETECTOR_VERSION,
                "matched_rule_ids": [rule.identifier for rule in matched],
                "category_contributions": contributions,
                "weights": dict(self.weights),
                "normalization": "nfkc-casefold-whitespace-v1",
                "preprocessing_latency_ms": (preprocessed - start) * 1000,
                "detection_latency_ms": (detected - preprocessed) * 1000,
            },
        )
