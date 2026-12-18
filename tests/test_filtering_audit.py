"""Strict audit validation, immutable snapshots and fresh JSON exports."""
from dataclasses import FrozenInstanceError
import json
import unittest

from src.security.filtering_audit import (
    InvalidDetectionResult, MAX_METADATA_DEPTH, MAX_METADATA_NODES,
    MAX_METADATA_INTEGER_BITS, MAX_AUDIT_STRING_LENGTH,
    MAX_DETECTION_STRING_CONTENT, MAX_REASONS_COUNT, snapshot_detection,
)
from src.security.filtering_types import AUDIT_SCHEMA_VERSION, POLICY_VERSION
from test_context_filter import ContextFilterTests, ScriptedDetector, chunk, verdict
from src.security.context_filter import ContextFilter

# Import helpers only; do not expose another TestCase to unittest discovery.
del ContextFilterTests


class FilteringAuditTests(unittest.TestCase):
    def assert_invalid_field(self, result, field):
        with self.assertRaises(InvalidDetectionResult) as caught:
            snapshot_detection(result)
        self.assertEqual(caught.exception.field, field)
        self.assertEqual(str(caught.exception), 'Invalid detection result: ' + field)

    def string_record(self, location, text):
        result = verdict()
        if location == 'detector':
            result.detector = text
        elif location == 'reasons':
            result.reasons = [text]
        elif location == 'key':
            result.metadata = {text: None}
        else:
            result.metadata = {'value': [text]}
        return result

    def test_individual_string_boundaries_all_locations(self):
        for location in ('detector', 'reasons', 'key', 'value'):
            for size in (MAX_AUDIT_STRING_LENGTH - 1, MAX_AUDIT_STRING_LENGTH,
                         MAX_AUDIT_STRING_LENGTH + 1):
                with self.subTest(location=location, size=size):
                    # Non-ASCII confirms characters, not encoded bytes, are counted.
                    result = self.string_record(location, '界' * size)
                    if size <= MAX_AUDIT_STRING_LENGTH:
                        snapshot_detection(result)
                    else:
                        field = location if location in ('detector', 'reasons') else 'metadata'
                        self.assert_invalid_field(result, field)

    def aggregate_record(self, location, delta=0):
        repeated = 'x' * MAX_AUDIT_STRING_LENGTH
        result = verdict()
        result.detector = repeated
        # Identity plus fourteen reasons leaves exactly one individual budget.
        result.reasons = [repeated] * 14
        remaining = MAX_DETECTION_STRING_CONTENT - 15 * len(repeated)
        if location == 'reasons':
            result.reasons.extend(['y' * (remaining - 1), 'z' * (1 + delta)])
        elif location == 'key':
            result.metadata = {'y' * (remaining - 1): 'z' * (1 + delta)}
        else:
            result.metadata = {'k': ['y' * (remaining - 2), 'z' * (1 + delta)]}
        return result

    def test_aggregate_boundaries_include_all_string_locations(self):
        for location in ('reasons', 'key', 'value'):
            for delta in (-1, 0, 1):
                with self.subTest(location=location, delta=delta):
                    result = self.aggregate_record(location, delta)
                    if delta <= 0:
                        snapshot_detection(result)
                    else:
                        self.assert_invalid_field(result, 'reasons' if location == 'reasons' else 'metadata')
        # Exceed the aggregate on a key itself, rather than its following value.
        result = self.aggregate_record('reasons')
        result.metadata = {'extra': None}
        self.assert_invalid_field(result, 'metadata')

    def test_repeated_shared_metadata_strings_count_independently(self):
        repeated = 'x' * MAX_AUDIT_STRING_LENGTH
        shared = [repeated]
        result = verdict(metadata={'k': [shared] * 15})
        result.reasons = ['y' * (MAX_AUDIT_STRING_LENGTH - len(result.detector) - 1)]
        snapshot_detection(result)
        result.metadata['k'].append(shared)
        self.assert_invalid_field(result, 'metadata')

    def test_reasons_count_boundaries(self):
        for size in (MAX_REASONS_COUNT - 1, MAX_REASONS_COUNT):
            snapshot = snapshot_detection(verdict(reasons=[''] * size))
            self.assertEqual(len(snapshot.reasons), size)
        self.assert_invalid_field(verdict(reasons=[''] * (MAX_REASONS_COUNT + 1)), 'reasons')

    def test_reasons_count_checked_before_traversal_or_copy(self):
        # A line trace detects entry into the reasons loop or snapshot construction.
        import sys
        import inspect
        source, start = inspect.getsourcelines(snapshot_detection)
        forbidden = {start + i for i, line in enumerate(source)
                     if 'for reason in' in line or 'reasons=tuple(' in line}
        def trace(frame, event, arg):
            if (frame.f_code is snapshot_detection.__code__ and event == 'line'
                    and frame.f_lineno in forbidden):
                self.fail('Oversized reasons were traversed or copied')
            return trace
        previous = sys.gettrace()
        try:
            sys.settrace(trace)
            self.assert_invalid_field(verdict(reasons=[''] * (MAX_REASONS_COUNT + 1)), 'reasons')
        finally:
            sys.settrace(previous)

    def test_oversized_results_reject_and_continue(self):
        bad_records = [(self.string_record(location, 'x' * (MAX_AUDIT_STRING_LENGTH + 1)),
                        location if location in ('detector', 'reasons') else 'metadata')
                       for location in ('detector', 'reasons', 'key', 'value')]
        bad_records.extend([(self.aggregate_record('reasons', 1), 'reasons'),
                            (self.aggregate_record('value', 1), 'metadata'),
                            (verdict(reasons=[''] * (MAX_REASONS_COUNT + 1)), 'reasons')])
        for bad, field in bad_records:
            for decision in (False, True):
                with self.subTest(field=field, decision=decision):
                    bad.is_injection = decision
                    detector = ScriptedDetector(bad, verdict())
                    items = [chunk('first'), chunk('second')]
                    result = ContextFilter(detector, detector_ref='x').filter(items, run_id='r')
                    self.assertEqual(detector.calls, ['first', 'second'])
                    self.assertEqual(result.retained_chunks, (items[1],))
                    self.assertEqual(result.error_rejected_count, 1)
                    self.assertEqual(result.injection_rejected_count, 0)
                    record = result.audit_records[0]
                    self.assertEqual(record.reason, 'invalid_detection_result')
                    self.assertEqual(record.error.field, field)
                    self.assertIsNone(record.detection)
                    self.assertIsNone(result.to_audit_record()['audit_records'][0]['detection'])

    def test_mutated_fields_revalidated(self):
        cases = {
            'detector': ['', ' ', None, 3], 'is_injection': [0, 1, 'false', None],
            'score': [True, -1, 2, float('nan'), float('inf'), 10**1000],
            'threshold': [False, -1, 2, float('-inf'), 10**1000],
            'latency_ms': [True, -1, float('nan'), float('inf'), 10**1000],
            'reasons': [None, (), [1]], 'metadata': [None, []],
        }
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field, value_type=type(value).__name__):
                    result = verdict()
                    setattr(result, field, value)
                    with self.assertRaises(InvalidDetectionResult) as caught:
                        snapshot_detection(result)
                    self.assertEqual(caught.exception.field, field)

    def test_deleted_required_field(self):
        result = verdict()
        del result.is_injection
        with self.assertRaises(InvalidDetectionResult):
            snapshot_detection(result)

    def test_metadata_invalid_types_and_numbers(self):
        for value in ({1: 'x'}, {'x': object()}, {'x': (1,)}, {'x': {1, 2}},
                      {'x': float('nan')}, {'x': [float('inf')]}, {'x': b'bytes'},
                      {'x': 1 << MAX_METADATA_INTEGER_BITS}):
            with self.assertRaises(InvalidDetectionResult) as caught:
                snapshot_detection(verdict(metadata=value))
            self.assertEqual(str(caught.exception), 'Invalid detection result: metadata')

    def test_cycles_and_shared_noncyclic_values(self):
        mapping = {}
        mapping['self'] = mapping
        sequence = []
        sequence.append(sequence)
        for value in (mapping, {'list': sequence}):
            with self.assertRaises(InvalidDetectionResult):
                snapshot_detection(verdict(metadata=value))
        shared = [1]
        snapshot = snapshot_detection(verdict(metadata={'a': shared, 'b': shared}))
        self.assertEqual(snapshot.metadata['a'], (1,))
        self.assertEqual(snapshot.metadata['b'], (1,))

    def test_depth_limit_boundary(self):
        value = 1
        for _ in range(MAX_METADATA_DEPTH):
            value = {'child': value}
        snapshot_detection(verdict(metadata=value))
        with self.assertRaises(InvalidDetectionResult):
            snapshot_detection(verdict(metadata={'child': value}))

    def test_node_limit_boundary_counts_keys(self):
        # Root + key + list + N scalar entries.
        snapshot_detection(verdict(metadata={'x': [None] * (MAX_METADATA_NODES - 3)}))
        with self.assertRaises(InvalidDetectionResult):
            snapshot_detection(verdict(metadata={'x': [None] * (MAX_METADATA_NODES - 2)}))

    def test_large_supported_integer_json(self):
        value = (1 << MAX_METADATA_INTEGER_BITS) - 1
        detector = ScriptedDetector(verdict(metadata={'big': value}))
        result = ContextFilter(detector, detector_ref='x').filter([chunk()], run_id='r')
        encoded = json.dumps(result.to_audit_record(), allow_nan=False)
        self.assertEqual(json.loads(encoded)['audit_records'][0]['detection']['metadata']['big'], value)

    def test_recursive_immutability_and_detachment(self):
        original = verdict(reasons=['reason'], metadata={'nested': [{'value': 1}]})
        snapshot = snapshot_detection(original)
        original.metadata['nested'][0]['value'] = 8
        original.reasons.append('later')
        self.assertEqual(snapshot.reasons, ('reason',))
        self.assertEqual(snapshot.metadata['nested'][0]['value'], 1)
        with self.assertRaises(FrozenInstanceError):
            snapshot.score = 1
        with self.assertRaises(TypeError):
            snapshot.metadata['nested'][0]['value'] = 2
        with self.assertRaises(TypeError):
            snapshot.metadata['new'] = 3

    def test_serialization_fresh_and_no_documents(self):
        detector = ScriptedDetector(verdict(metadata={'nested': [1, {'ok': True}]}), RuntimeError('secret'))
        result = ContextFilter(detector, detector_ref='x').filter([chunk(), chunk()], run_id='r')
        first, second = result.to_audit_record(), result.to_audit_record()
        self.assertEqual(first, json.loads(json.dumps(first, allow_nan=False)))
        self.assertEqual(first['policy_version'], POLICY_VERSION)
        self.assertEqual(first['audit_schema_version'], AUDIT_SCHEMA_VERSION)
        first['audit_records'][0]['detection']['metadata']['nested'][1]['ok'] = False
        self.assertTrue(second['audit_records'][0]['detection']['metadata']['nested'][1]['ok'])
        self.assertEqual(second, result.to_audit_record())
        encoded = json.dumps(second)
        for text in ('private sentinel', '/private/path', 'retained_chunks', 'secret'):
            self.assertNotIn(text, encoded)

    def test_detector_reusing_result_is_snapshotted_per_call(self):
        class Reusing:
            result = verdict(metadata={'calls': []})
            def detect(self, text):
                self.result.metadata['calls'].append(text)
                return self.result
        result = ContextFilter(Reusing(), detector_ref='x').filter([chunk('a'), chunk('b')], run_id='r')
        self.assertEqual(result.audit_records[0].detection.metadata['calls'], ('a',))
        self.assertEqual(result.audit_records[1].detection.metadata['calls'], ('a', 'b'))

    def test_arbitrary_sensitive_metadata_is_not_claimed_redacted(self):
        snapshot = snapshot_detection(verdict(reasons=['sensitive'], metadata={'text': 'sensitive'}))
        self.assertEqual(snapshot.metadata['text'], 'sensitive')
