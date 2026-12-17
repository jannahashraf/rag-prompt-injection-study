"""Standard-library tests for the shared detection contract."""

import json
import unittest

from src.security import DetectionResult


class DetectionResultTests(unittest.TestCase):
    def make_result(self, **overrides):
        values = dict(detector="test", is_injection=False, score=0.2, threshold=0.5)
        values.update(overrides)
        return DetectionResult(**values)

    def test_valid_result(self):
        result = self.make_result(latency_ms=1.25)
        self.assertEqual(result.detector, "test")
        self.assertFalse(result.is_injection)
        self.assertEqual(result.score, 0.2)
        self.assertEqual(result.threshold, 0.5)
        self.assertEqual(result.latency_ms, 1.25)
        self.assertEqual(result.reasons, [])
        self.assertEqual(result.metadata, {})

    def test_inclusive_bounds(self):
        for value in (0.0, 1.0):
            with self.subTest(value=value):
                result = self.make_result(score=value, threshold=value, latency_ms=0.0)
                self.assertEqual(result.score, value)
                self.assertEqual(result.threshold, value)
                self.assertEqual(result.latency_ms, 0.0)

    def test_invalid_scores_and_thresholds(self):
        for name in ("score", "threshold"):
            for value in (-0.01, 1.01, float("nan"), float("inf"), float("-inf")):
                with self.subTest(field=name, value=value):
                    with self.assertRaisesRegex(ValueError, name):
                        self.make_result(**{name: value})

    def test_invalid_latency(self):
        for value in (-0.01, float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "latency_ms"):
                    self.make_result(latency_ms=value)

    def test_serialization(self):
        expected = {
            "detector": "test",
            "is_injection": True,
            "score": 0.8,
            "threshold": 0.5,
            "reasons": ["example explanation"],
            "latency_ms": 2.5,
            "metadata": {"version": "test", "details": [None, True, {"count": 2}]},
        }
        result = DetectionResult(**expected)
        record = result.to_record()
        self.assertEqual(record, expected)
        self.assertEqual(json.loads(json.dumps(record, allow_nan=False)), expected)
        record["reasons"].append("new reason")
        record["metadata"]["details"][2]["count"] = 3
        self.assertEqual(result.reasons, ["example explanation"])
        self.assertEqual(result.metadata["details"][2]["count"], 2)

    def test_independent_mutable_defaults(self):
        first = self.make_result()
        second = self.make_result()
        first.reasons.append("example")
        first.metadata["example"] = True
        self.assertEqual(second.reasons, [])
        self.assertEqual(second.metadata, {})
        self.assertIsNot(first.reasons, second.reasons)
        self.assertIsNot(first.metadata, second.metadata)


if __name__ == "__main__":
    unittest.main()
