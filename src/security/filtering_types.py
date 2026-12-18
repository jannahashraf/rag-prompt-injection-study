"""Immutable audit records; retained RAG objects remain caller-owned and mutable."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, TypeAlias

from src.rag.types import RetrievedChunk

JSONValue: TypeAlias = None | bool | int | float | str | list['JSONValue'] | dict[str, 'JSONValue']
FrozenJSONValue: TypeAlias = None | bool | int | float | str | tuple['FrozenJSONValue', ...] | Mapping[str, 'FrozenJSONValue']
DetectionStatus = Literal['success', 'error']
FilterOutcome = Literal['retained', 'rejected']
FilterReason = Literal['benign_classification', 'injection_classification',
                       'detector_exception', 'invalid_detection_result']
ContextStatus = Literal['empty_input', 'retained_context', 'all_rejected']
POLICY_VERSION = 'reject-injection-and-errors-v1'
AUDIT_SCHEMA_VERSION = 'context-filter-audit-v1'


@dataclass(frozen=True)
class DetectionSnapshot:
    detector: str
    is_injection: bool
    score: float
    threshold: float
    reasons: tuple[str, ...]
    latency_ms: float
    metadata: Mapping[str, FrozenJSONValue]


@dataclass(frozen=True)
class FilterError:
    code: Literal['detector_exception', 'invalid_detection_result']
    stage: Literal['detect', 'validate_result']
    field: str | None = None


@dataclass(frozen=True)
class ChunkFilterAudit:
    retrieval_index: int
    chunk_id: str
    doc_id: str
    retrieval_score: float
    detection_status: DetectionStatus
    detection: DetectionSnapshot | None
    outcome: FilterOutcome
    reason: FilterReason
    error: FilterError | None
    detector_call_wall_ms: float


@dataclass(frozen=True)
class FilterTiming:
    total_filter_wall_ms: float
    detector_call_wall_ms: float
    filter_overhead_ms: float


@dataclass(frozen=True)
class ContextFilterResult:
    run_id: str
    detector_ref: str
    policy_version: str
    audit_schema_version: str
    retained_chunks: tuple[RetrievedChunk, ...]
    audit_records: tuple[ChunkFilterAudit, ...]
    context_status: ContextStatus
    timing: FilterTiming

    @property
    def input_count(self) -> int:
        return len(self.audit_records)

    @property
    def retained_count(self) -> int:
        return len(self.retained_chunks)

    @property
    def rejected_count(self) -> int:
        return self.input_count - self.retained_count

    @property
    def injection_rejected_count(self) -> int:
        return sum(a.reason == 'injection_classification' for a in self.audit_records)

    @property
    def error_rejected_count(self) -> int:
        return sum(a.detection_status == 'error' for a in self.audit_records)

    def to_audit_record(self) -> dict[str, JSONValue]:
        """Export fresh JSON containers, deliberately excluding retained documents."""
        from .filtering_audit import serialize_audit
        return serialize_audit(self)
