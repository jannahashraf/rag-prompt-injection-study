"""One top-level detector per invocation, with lazy optional ML imports."""
from dataclasses import dataclass
import hashlib
import json
import math
import time

from .config import (SecurityConfig, RuleSecurityConfig, MLSecurityConfig,
                     HybridSecurityConfig, record, freeze, variant)
from src.security.types import PromptInjectionDetector


def duration_ms(start, end):
    for value in (start, end):
        if type(value) not in (int, float):
            raise ValueError('Invalid monotonic timing')
        try:
            valid = math.isfinite(value)
        except OverflowError:
            valid = False
        if not valid:
            raise ValueError('Invalid monotonic timing')
    try:
        elapsed = (end - start) * 1000
    except OverflowError:
        raise ValueError('Invalid monotonic duration') from None
    if not math.isfinite(elapsed) or elapsed < 0:
        raise ValueError('Invalid monotonic duration')
    return elapsed


@dataclass(frozen=True)
class DetectorHandle:
    detector: PromptInjectionDetector
    detector_ref: str
    effective_configuration: object
    initialization: object

    def to_record(self):
        return dict(detector_ref=self.detector_ref,
                    effective_configuration=record(self.effective_configuration),
                    initialization=record(self.initialization))


def build_detector(config: SecurityConfig, *, clock=time.perf_counter) -> DetectorHandle:
    """Initialize once; failures propagate. No detector/device fallback exists."""
    start = clock()
    duration_ms(start, start)
    name = variant(config)
    effective = record(config)
    identity = {}
    ml = None
    if type(config) in (RuleSecurityConfig, HybridSecurityConfig):
        from src.security.rule_detector import RuleBasedDetector, DETECTOR_VERSION
        rule = RuleBasedDetector(threshold=config.rule.threshold, weights=config.rule.weights)
        identity['rule'] = dict(implementation='src.security.rule_detector.RuleBasedDetector',
                                version=DETECTOR_VERSION)
    if type(config) in (MLSecurityConfig, HybridSecurityConfig):
        from src.security.ml_detector import MLBasedDetector
        from src.security.model_loader import MODEL_ID, REVISION, ARCHITECTURE_VERSION
        ml = MLBasedDetector(**record(config.ml))
        subordinate = ml.initialization_latency_ms
        duration_ms(0, subordinate)  # Validate before arithmetic on backend evidence.
        identity['ml'] = dict(implementation='src.security.ml_detector.MLBasedDetector',
            version='ml-based-0.1.0', model_id=MODEL_ID, configured_revision=REVISION,
            architecture_version=ARCHITECTURE_VERSION, revision_verified=False,
            asset_provenance='unverified', dtype='float32', device=str(ml.device))
    if type(config) is RuleSecurityConfig:
        detector = rule
    elif type(config) is MLSecurityConfig:
        detector = ml
    else:
        from src.security.hybrid_detector import HybridDetector
        detector = HybridDetector(rule, ml, **record(config.hybrid))
        identity['hybrid'] = dict(implementation='src.security.hybrid_detector.HybridDetector',
                                  version='hybrid-0.1.0')
    digest = hashlib.sha256(json.dumps(effective, sort_keys=True, allow_nan=False).encode()).hexdigest()
    elapsed = duration_ms(start, clock())
    initialization = dict(factory_wall_ms=elapsed,
        ml_initialization_ms=ml.initialization_latency_ms if ml is not None else None,
        implementation=identity,
        timing_semantics='factory includes lazy imports; ML timing is nested, not additive')
    return DetectorHandle(detector, name + ':' + digest[:16], freeze(effective), freeze(initialization))
