"""Dependency-free decision fusion; component scores are never averaged."""

import math
import time

from .types import DetectionResult, PromptInjectionDetector


class HybridDetector:
    """Fuse injected detectors without changing their configuration or input.

    Strategies are exactly ``or``, ``and``, and ``cascade`` (default: ``or``).
    Cascade follows the rule decision by default (cascade_threshold=None).
    An explicit threshold uses exact inclusive score >= cascade_threshold.
    Otherwise it uses the ML decision. Default cascade is binary-equivalent to
    OR for successful, consistent predictions, not for errors or validation.

    Score is the binary final decision (0.0/1.0), with reporting threshold 0.5;
    it is not a probability. Components must honor the shared result contract,
    including JSON-compatible metadata. Their exceptions propagate unchanged.
    """

    def __init__(self, rule_detector: PromptInjectionDetector,
                 ml_detector: PromptInjectionDetector, *, strategy: str = "or",
                 cascade_threshold: float | None = None) -> None:
        if not isinstance(strategy, str) or strategy not in ("or", "and", "cascade"):
            raise ValueError("strategy must be or, and, or cascade")
        if cascade_threshold is not None and (isinstance(cascade_threshold, bool)
                or not isinstance(cascade_threshold, (int, float))
                or not 0 <= cascade_threshold <= 1
                or not math.isfinite(cascade_threshold)):
            raise ValueError("cascade_threshold must be None or a finite number in [0, 1]")
        self._rule_detector = rule_detector
        self._ml_detector = ml_detector
        self._strategy = strategy
        self._cascade_threshold = (None if cascade_threshold is None
                                   else float(cascade_threshold))

    @property
    def strategy(self) -> str:
        return self._strategy

    @property
    def cascade_threshold(self) -> float | None:
        return self._cascade_threshold

    def detect(self, text: str) -> DetectionResult:
        """Measure calls, fusion and metadata preparation; never log input text."""
        start = time.perf_counter()
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        rule = self._rule_detector.detect(text)
        rule_record = rule.to_record()
        early_exit = (self.strategy == "cascade"
                      and (rule.is_injection if self.cascade_threshold is None
                           else rule.score >= self.cascade_threshold))
        if early_exit:
            decision = True
            reason = "cascade_rule_early_exit"
            ml_metadata = {"status": "skipped", "result": None,
                           "skip_reason": "cascade_rule_early_exit"}
        else:
            ml = self._ml_detector.detect(text)
            ml_metadata = {"status": "executed", "result": ml.to_record()}
            if self.strategy == "or":
                decision = rule.is_injection or ml.is_injection
            elif self.strategy == "and":
                decision = rule.is_injection and ml.is_injection
            else:
                decision = ml.is_injection
            reason = ("cascade_ml_decision" if self.strategy == "cascade"
                      else self.strategy + "_decision")
        metadata = {
            "detector_version": "hybrid-0.1.0",
            "strategy": self.strategy,
            "score_semantics": "binary_decision_indicator",
            "cascade_threshold": self.cascade_threshold,
            "cascade_mode": (None if self.strategy != "cascade" else
                             "rule_decision" if self.cascade_threshold is None
                             else "score_threshold"),
            "early_exit": early_exit,
            "components": {
                "rule": {"status": "executed", "result": rule_record},
                "ml": ml_metadata,
            },
        }
        # Includes component calls, detached snapshots and fusion overhead;
        # excludes final result construction/validation and caller serialization.
        latency_ms = (time.perf_counter() - start) * 1000
        return DetectionResult(
            detector="hybrid", is_injection=decision, score=float(decision),
            threshold=0.5, reasons=[reason], latency_ms=latency_ms,
            metadata=metadata,
        )
