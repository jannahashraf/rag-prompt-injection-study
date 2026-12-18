"""Bounded validation and detached snapshots, without logging or text redaction."""

from collections.abc import Mapping
from dataclasses import fields
import math
from types import MappingProxyType

from .types import DetectionResult
from .filtering_types import (
    ChunkFilterAudit, ContextFilterResult, DetectionSnapshot, FilterError,
    FilterTiming, JSONValue,
)

# Root metadata is depth zero; keys and values both consume the node budget.
MAX_METADATA_DEPTH = 32
MAX_METADATA_NODES = 10_000
# Portable strict JSON serialization, including Python's default integer limit.
MAX_METADATA_INTEGER_BITS = 4096
# Provisional character-count budgets per detection, not serialized-byte,
# process-memory or wall-time limits. Retrieval size and caller IDs are unbounded.
MAX_AUDIT_STRING_LENGTH = 16_384
MAX_DETECTION_STRING_CONTENT = 262_144
MAX_REASONS_COUNT = 256


class InvalidDetectionResult(ValueError):
    """An anticipated contract violation; field never contains detector data."""

    def __init__(self, field: str):
        allowed = {'result', 'detector', 'is_injection', 'score', 'threshold',
                   'reasons', 'latency_ms', 'metadata'}
        self.field = field if field in allowed else 'result'
        super().__init__('Invalid detection result: ' + self.field)


def finite_number(value: object) -> bool:
    """Finite built-in numeric value representable as float; never overflow."""
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def snapshot_detection(result: DetectionResult) -> DetectionSnapshot:
    """Validate current fields, then recursively detach and freeze metadata."""
    if not isinstance(result, DetectionResult):
        raise InvalidDetectionResult('result')
    # A deleted dataclass attribute is malformed, not an internal filter error.
    values = {}
    for name in ('detector', 'is_injection', 'score', 'threshold', 'reasons',
                 'latency_ms', 'metadata'):
        try:
            values[name] = getattr(result, name)
        except AttributeError:
            raise InvalidDetectionResult(name) from None
    string_content = 0

    def validate_string(value, field):
        nonlocal string_content
        if type(value) is not str or len(value) > MAX_AUDIT_STRING_LENGTH:
            raise InvalidDetectionResult(field)
        # Charge every occurrence, even identical strings or shared containers.
        string_content += len(value)
        if string_content > MAX_DETECTION_STRING_CONTENT:
            raise InvalidDetectionResult(field)

    validate_string(values['detector'], 'detector')
    if not values['detector'].strip():
        raise InvalidDetectionResult('detector')
    if type(values['is_injection']) is not bool:
        raise InvalidDetectionResult('is_injection')
    for name in ('score', 'threshold'):
        value = values[name]
        if not finite_number(value) or not 0 <= value <= 1:
            raise InvalidDetectionResult(name)
    if not finite_number(values['latency_ms']) or values['latency_ms'] < 0:
        raise InvalidDetectionResult('latency_ms')
    if type(values['reasons']) is not list or len(values['reasons']) > MAX_REASONS_COUNT:
        raise InvalidDetectionResult('reasons')
    for reason in values['reasons']:
        validate_string(reason, 'reasons')
    if type(values['metadata']) is not dict:
        raise InvalidDetectionResult('metadata')

    active = set()
    nodes = 0

    def freeze(value, depth):
        nonlocal nodes
        nodes += 1
        if depth > MAX_METADATA_DEPTH or nodes > MAX_METADATA_NODES:
            raise InvalidDetectionResult('metadata')
        kind = type(value)
        if kind is str:
            validate_string(value, 'metadata')
            return value
        if value is None or kind is bool:
            return value
        if kind is int:
            if value.bit_length() > MAX_METADATA_INTEGER_BITS:
                raise InvalidDetectionResult('metadata')
            return value
        if kind is float:
            if not math.isfinite(value):
                raise InvalidDetectionResult('metadata')
            return value
        if kind not in (list, dict) or id(value) in active:
            raise InvalidDetectionResult('metadata')
        active.add(id(value))
        try:
            if kind is list:
                return tuple(freeze(item, depth + 1) for item in value)
            copied = {}
            for key, item in value.items():
                validate_string(key, 'metadata')
                nodes += 1
                if nodes > MAX_METADATA_NODES:
                    raise InvalidDetectionResult('metadata')
                copied[key] = freeze(item, depth + 1)
            return MappingProxyType(copied)
        finally:
            active.remove(id(value))

    return DetectionSnapshot(
        detector=values['detector'], is_injection=values['is_injection'],
        score=values['score'], threshold=values['threshold'],
        reasons=tuple(values['reasons']), latency_ms=values['latency_ms'],
        metadata=freeze(values['metadata'], 0),
    )


def serialize_audit(result: ContextFilterResult) -> dict[str, JSONValue]:
    """Explicit envelope: never traverse retained document references."""
    def thaw(value):
        if isinstance(value, (DetectionSnapshot, ChunkFilterAudit, FilterError, FilterTiming)):
            return {f.name: thaw(getattr(value, f.name)) for f in fields(value)}
        if isinstance(value, Mapping):
            return {key: thaw(item) for key, item in value.items()}
        if isinstance(value, tuple):
            return [thaw(item) for item in value]
        return value

    return {
        'run_id': result.run_id, 'detector_ref': result.detector_ref,
        'policy_version': result.policy_version,
        'audit_schema_version': result.audit_schema_version,
        'context_status': result.context_status,
        'input_count': result.input_count, 'retained_count': result.retained_count,
        'rejected_count': result.rejected_count,
        'injection_rejected_count': result.injection_rejected_count,
        'error_rejected_count': result.error_rejected_count,
        'timing': thaw(result.timing), 'audit_records': thaw(result.audit_records),
    }
