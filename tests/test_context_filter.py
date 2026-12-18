"""Filtering policy tests: no models, services or filesystem writes."""
from copy import deepcopy
import errno
import json
import unittest
from unittest.mock import patch

from src.rag.types import DocumentChunk, RetrievedChunk
from src.security.context_filter import ContextFilter
from src.security.types import DetectionResult


def chunk(text='private sentinel', identifier='c', score=0.8):
    return RetrievedChunk(DocumentChunk(identifier, 'd', '/private/path', text, 2, 20,
                                       {'nested': {'items': [1]}}), score)


def verdict(decision=False, **kwargs):
    return DetectionResult('stub', decision, kwargs.pop('score', 0.2), 0.5, **kwargs)


class ScriptedDetector:
    def __init__(self, *results):
        self.results = iter(results)
        self.calls = []

    def detect(self, text):
        self.calls.append(text)
        result = next(self.results)
        if isinstance(result, BaseException):
            raise result
        return result


class ContextFilterTests(unittest.TestCase):
    def run_filter(self, detector, items, **kwargs):
        return ContextFilter(detector, detector_ref='test', **kwargs).filter(items, run_id='run')

    def test_all_benign_all_positive_and_mixed(self):
        for decisions in ((False, False), (True, True), (False, True, False)):
            items = [chunk(identifier=str(i)) for i in range(len(decisions))]
            result = self.run_filter(ScriptedDetector(*(verdict(x) for x in decisions)), items)
            self.assertEqual(result.retained_chunks, tuple(c for c, d in zip(items, decisions) if not d))
            self.assertEqual(result.input_count, len(items))
            self.assertEqual(result.rejected_count, sum(decisions))
            self.assertEqual(result.injection_rejected_count, sum(decisions))
            self.assertEqual(result.error_rejected_count, 0)
            self.assertEqual(result.context_status, 'all_rejected' if all(decisions) else 'retained_context')

    def test_empty(self):
        detector = ScriptedDetector()
        result = self.run_filter(detector, [])
        self.assertEqual((result.retained_chunks, result.audit_records), ((), ()))
        self.assertEqual(result.context_status, 'empty_input')
        self.assertEqual(result.timing.detector_call_wall_ms, 0)
        self.assertEqual(detector.calls, [])

    def test_decision_authority(self):
        result = self.run_filter(ScriptedDetector(verdict(False, score=1), verdict(True, score=0)),
                                 [chunk(), chunk()])
        self.assertEqual([a.outcome for a in result.audit_records], ['retained', 'rejected'])

    def test_order_identity_and_no_mutation(self):
        items = [chunk('  Ａß\n\t', 'z', -2), chunk('attack', 'a', 4), chunk('last', 'q', .1)]
        before = deepcopy(items)
        detector = ScriptedDetector(verdict(), verdict(True), verdict())
        result = self.run_filter(detector, items)
        self.assertEqual(items, before)
        self.assertIs(result.retained_chunks[0], items[0])
        self.assertIs(result.retained_chunks[1], items[2])
        self.assertEqual(detector.calls, [c.chunk.text for c in items])
        self.assertEqual([a.retrieval_index for a in result.audit_records], [0, 1, 2])
        self.assertEqual([a.retrieval_score for a in result.audit_records], [-2, 4, .1])
        # Explicit ownership limitation, not a deep-copy promise.
        items[0].chunk.metadata['later'] = True
        self.assertTrue(result.retained_chunks[0].chunk.metadata['later'])

    def test_duplicate_occurrences_stateful_decisions(self):
        item = chunk()
        detector = ScriptedDetector(verdict(), verdict(True), verdict())
        result = self.run_filter(detector, [item, item, chunk()])
        self.assertEqual(len(detector.calls), 3)
        self.assertEqual([a.retrieval_index for a in result.audit_records], [0, 1, 2])
        self.assertEqual(result.retained_count, 2)

    def test_errors_continue_at_each_position(self):
        for position in range(3):
            answers = [verdict() for _ in range(3)]
            answers[position] = RuntimeError('SECRET backend text')
            detector = ScriptedDetector(*answers)
            result = self.run_filter(detector, [chunk() for _ in answers])
            self.assertEqual(len(detector.calls), 3)
            self.assertEqual(result.retained_count, 2)
            self.assertEqual(result.error_rejected_count, 1)
            self.assertEqual(result.injection_rejected_count, 0)
            record = result.audit_records[position]
            self.assertIsNone(record.detection)
            self.assertEqual(record.reason, 'detector_exception')
            encoded = json.dumps(result.to_audit_record(), allow_nan=False)
            self.assertNotIn('SECRET', encoded)
            self.assertNotIn('private sentinel', encoded)

    def test_malformed_result_rejection_continues(self):
        bad = verdict()
        bad.is_injection = 'false'
        for value in (None, {}, bad):
            result = self.run_filter(ScriptedDetector(value, verdict()), [chunk(), chunk()])
            self.assertEqual(result.audit_records[0].reason, 'invalid_detection_result')
            self.assertIsNone(result.audit_records[0].detection)
            self.assertEqual(result.retained_count, 1)

    def test_preflight_entire_sequence_before_detection(self):
        invalid = [None, 'text', iter([]), [None], [RetrievedChunk(None, 1)]]
        for field, value in (('text', None), ('chunk_id', 2), ('start_char', True),
                             ('end_char', '1'), ('metadata', []), ('source_path', None), ('doc_id', 4)):
            item = chunk()
            setattr(item.chunk, field, value)
            invalid.append([chunk(), item])
        for score in (True, float('nan'), float('inf'), 10**1000):
            invalid.append([chunk(), chunk(score=score)])
        for value in invalid:
            detector = ScriptedDetector(verdict())
            with self.assertRaises((TypeError, ValueError)):
                self.run_filter(detector, value)
            self.assertEqual(detector.calls, [])

    def test_invocation_and_constructor_validation(self):
        for name in ('', ' ', None, 1):
            with self.assertRaises(ValueError):
                ContextFilter(ScriptedDetector(), detector_ref=name)
            detector = ScriptedDetector()
            with self.assertRaises(ValueError):
                ContextFilter(detector, detector_ref='x').filter([], run_id=name)
            self.assertEqual(detector.calls, [])
        with self.assertRaises(TypeError):
            ContextFilter(object(), detector_ref='x')
        with self.assertRaises(TypeError):
            ContextFilter(ScriptedDetector(), detector_ref='x', clock=None)

    def test_cancellation_and_resources_propagate(self):
        for error in (KeyboardInterrupt(), SystemExit(), GeneratorExit(), MemoryError(),
                      RecursionError(), OSError(errno.ENOMEM, 'secret'),
                      OSError(errno.ENOSPC, 'secret'), OSError(errno.EMFILE, 'secret')):
            detector = ScriptedDetector(error, verdict())
            with self.assertRaises(type(error)):
                self.run_filter(detector, [chunk(), chunk()])
            self.assertEqual(len(detector.calls), 1)
        result = self.run_filter(ScriptedDetector(OSError(errno.EIO, 'secret')), [chunk()])
        self.assertEqual(result.error_rejected_count, 1)

    def test_internal_audit_failure_aborts(self):
        for error in (RuntimeError('bug'), MemoryError(), TypeError('bug')):
            with patch('src.security.context_filter.snapshot_detection', side_effect=error):
                with self.assertRaises(type(error)):
                    self.run_filter(ScriptedDetector(verdict()), [chunk()])

    def test_deterministic_timing_includes_failed_calls(self):
        ticks = iter([0, 1, 3, 4, 7, 10])
        result = self.run_filter(ScriptedDetector(verdict(latency_ms=999999), ValueError()),
                                 [chunk(), chunk()], clock=lambda: next(ticks))
        self.assertEqual([a.detector_call_wall_ms for a in result.audit_records], [2000, 3000])
        self.assertEqual(result.timing.total_filter_wall_ms, 10000)
        self.assertEqual(result.timing.detector_call_wall_ms, 5000)
        self.assertEqual(result.timing.filter_overhead_ms, 5000)
        self.assertEqual(result.audit_records[0].detection.latency_ms, 999999)

    def test_invalid_clock_values_and_durations(self):
        for bad in (True, None, '1', float('nan'), float('inf'), 10**1000):
            for position in range(4):
                ticks = [0, 1, 2, 3]
                ticks[position] = bad
                iterator = iter(ticks)
                with self.assertRaises(ValueError):
                    self.run_filter(ScriptedDetector(verdict()), [chunk()], clock=lambda: next(iterator))
        for ticks in ([0, 2, 1, 3], [0, 1, 2, 1], [0, 1, 2, 1e308], [-1e308, 0, 1e308, 1e308]):
            iterator = iter(ticks)
            with self.assertRaises(ValueError):
                self.run_filter(ScriptedDetector(verdict()), [chunk()], clock=lambda: next(iterator))

    def test_assessment_metadata_not_reinterpreted(self):
        result = self.run_filter(ScriptedDetector(verdict(metadata={'assessment_scope': 'prefix',
                                                                   'truncated': True})), [chunk()])
        self.assertEqual(result.retained_count, 1)
        self.assertEqual(result.audit_records[0].detection.metadata['assessment_scope'], 'prefix')

    def test_empty_text_passed_to_detector(self):
        detector = ScriptedDetector(verdict(), ValueError())
        result = self.run_filter(detector, [chunk(''), chunk('  ')])
        self.assertEqual(detector.calls, ['', '  '])
        self.assertEqual(result.error_rejected_count, 1)
