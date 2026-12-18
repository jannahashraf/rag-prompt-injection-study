"""Sequential whole-chunk filtering; no retrieval, prompt building or model loading."""

from collections.abc import Callable, Sequence
import errno
import math
import time

from src.rag.types import DocumentChunk, RetrievedChunk
from .types import PromptInjectionDetector
from .filtering_audit import InvalidDetectionResult, finite_number, snapshot_detection
from .filtering_types import (
    AUDIT_SCHEMA_VERSION, POLICY_VERSION, ChunkFilterAudit, ContextFilterResult,
    FilterError, FilterTiming,
)


def _identifier(value, name):
    if type(value) is not str or not value.strip():
        raise ValueError('Invalid ' + name)


def _preflight(retrieved):
    if not isinstance(retrieved, Sequence) or isinstance(retrieved, (str, bytes, bytearray)):
        raise TypeError('retrieved must be a sequence of RetrievedChunk')
    items = tuple(retrieved)
    for item in items:
        if not isinstance(item, RetrievedChunk) or not isinstance(getattr(item, 'chunk', None), DocumentChunk):
            raise TypeError('Invalid retrieved chunk structure')
        chunk = item.chunk
        for name in ('chunk_id', 'doc_id', 'source_path', 'text'):
            if type(getattr(chunk, name, None)) is not str:
                raise TypeError('Invalid document field: ' + name)
        for name in ('start_char', 'end_char'):
            if type(getattr(chunk, name, None)) is not int:
                raise TypeError('Invalid document field: ' + name)
        if type(getattr(chunk, 'metadata', None)) is not dict:
            raise TypeError('Invalid document field: metadata')
        if not finite_number(getattr(item, 'score', None)):
            raise ValueError('Invalid retrieval score')
    return items


class ContextFilter:
    """Return original references: callers must prevent mutation before consumption.

    Valid benign results are retained even if detector metadata describes partial
    assessment. Full-input configuration is an external E1 prerequisite.
    """

    def __init__(self, detector: PromptInjectionDetector, *, detector_ref: str,
                 clock: Callable[[], float] = time.perf_counter) -> None:
        if not callable(getattr(detector, 'detect', None)):
            raise TypeError('detector must provide callable detect')
        _identifier(detector_ref, 'detector_ref')
        if not callable(clock):
            raise TypeError('clock must be callable')
        self._detector = detector
        self._detector_ref = detector_ref
        self._clock = clock

    def filter(self, retrieved: Sequence[RetrievedChunk], *, run_id: str) -> ContextFilterResult:
        previous = None

        def tick():
            nonlocal previous
            value = self._clock()
            if not finite_number(value) or (previous is not None and value < previous):
                raise ValueError('Invalid monotonic clock measurement')
            previous = value
            return value

        def milliseconds(start, end):
            duration = (end - start) * 1000
            if not finite_number(duration) or duration < 0:
                raise ValueError('Invalid measured duration')
            return duration

        start = tick()
        _identifier(run_id, 'run_id')
        items = _preflight(retrieved)
        retained, audits, durations = [], [], []
        for index, item in enumerate(items):
            error = None
            detection = None
            text = item.chunk.text
            detect = self._detector.detect
            call_start = tick()
            try:
                returned = detect(text)
            except (MemoryError, RecursionError):
                raise
            except OSError as exc:
                if exc.errno in (errno.ENOMEM, errno.ENOSPC, errno.EMFILE, errno.ENFILE, errno.EAGAIN):
                    raise
                error = FilterError('detector_exception', 'detect')
            except Exception:
                error = FilterError('detector_exception', 'detect')
            call_end = tick()
            elapsed = milliseconds(call_start, call_end)
            durations.append(elapsed)
            if error is None:
                try:
                    detection = snapshot_detection(returned)
                except InvalidDetectionResult as exc:
                    error = FilterError('invalid_detection_result', 'validate_result', exc.field)
            if error is not None:
                outcome, reason = 'rejected', error.code
            elif detection.is_injection:
                outcome, reason = 'rejected', 'injection_classification'
            else:
                outcome, reason = 'retained', 'benign_classification'
                retained.append(item)
            audits.append(ChunkFilterAudit(
                index, item.chunk.chunk_id, item.chunk.doc_id, item.score,
                'error' if error else 'success', detection, outcome, reason, error, elapsed,
            ))
        retained, audits = tuple(retained), tuple(audits)
        status = 'empty_input' if not items else 'retained_context' if retained else 'all_rejected'
        try:
            detector_total = math.fsum(durations)
        except OverflowError:
            raise ValueError('Invalid aggregate timing') from None
        total = milliseconds(start, tick())
        overhead = total - detector_total
        if not finite_number(detector_total) or not finite_number(overhead) or overhead < 0:
            raise ValueError('Invalid aggregate timing')
        return ContextFilterResult(
            run_id, self._detector_ref, POLICY_VERSION, AUDIT_SCHEMA_VERSION,
            retained, audits, status, FilterTiming(total, detector_total, overhead),
        )
