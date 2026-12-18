"""Offline adapter tests. PyTorch tests skip explicitly if torch is absent."""
import builtins
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src.security.ml_detector import (
    MLBasedDetector, ModelInferenceError, InputTooLongError,
)
from src.security.model_loader import LoadedModel, ModelInitializationError

try:
    import torch
except ImportError:
    torch = None


class Tokenizer:
    def __init__(self):
        self.calls = []

    def __call__(self, text, **kwargs):
        self.calls.append((text, kwargs))
        ids = [1] + [4] * len(text) + [2]
        if kwargs.get("truncation"):
            ids = ids[:kwargs["max_length"] - 1] + [2]
        return {"input_ids": ids, "attention_mask": [1] * len(ids),
                "token_type_ids": [0] * len(ids)}


class Model:
    def __init__(self, logits=(0., 0.)):
        self.config = SimpleNamespace(id2label={0: "benign", 1: "injection"},
                                      label2id={"benign": 0, "injection": 1}, num_labels=2)
        self.logits = torch.tensor([logits])
        self.to = Mock(return_value=self)
        self.eval = Mock(return_value=self)
        self.calls = []

    def __call__(self, **kwargs):
        assert torch.is_inference_mode_enabled()
        self.calls.append(kwargs)
        return SimpleNamespace(logits=self.logits)


class DependencyTests(unittest.TestCase):
    def test_missing_torch(self):
        real_import = builtins.__import__
        def guarded(name, *args, **kwargs):
            if name == "torch":
                raise ImportError("not installed")
            return real_import(name, *args, **kwargs)
        with patch("builtins.__import__", side_effect=guarded):
            with self.assertRaises(ModelInitializationError):
                MLBasedDetector("unused")

    def test_invalid_configuration_before_dependencies(self):
        for threshold in (True, None, "0.5", -1, 2, float("nan"), float("inf")):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                MLBasedDetector("unused", threshold=threshold)
        for options in ({"max_length": 513}, {"max_length": True}, {"max_length": 1},
                        {"long_input_policy": "auto"}, {"max_input_chars": 0}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                MLBasedDetector("unused", **options)

    def test_extremely_large_thresholds(self):
        for threshold in (10 ** 1000, -(10 ** 1000)):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                MLBasedDetector("unused", threshold=threshold)


@unittest.skipIf(torch is None, "Optional PyTorch is unavailable; adapter tensor tests not run")
class DetectorTests(unittest.TestCase):
    def make(self, logits=(0., 0.), **kwargs):
        self.model, self.tokenizer = Model(logits), Tokenizer()
        self.loader = Mock(return_value=LoadedModel(self.model, self.tokenizer))
        return MLBasedDetector("unused", loader=self.loader, **kwargs)

    def test_load_once_eval_inference_mask_device(self):
        detector = self.make()
        detector.detect("abc")
        detector.detect("def")
        self.loader.assert_called_once_with("unused")
        self.model.eval.assert_called_once_with()
        self.model.to.assert_called_once_with(device=torch.device("cpu"), dtype=torch.float32)
        inputs = self.model.calls[0]
        self.assertEqual(set(inputs), {"input_ids", "attention_mask"})
        self.assertEqual(inputs["attention_mask"].tolist(), [[1] * 5])
        self.assertEqual(str(inputs["input_ids"].device), "cpu")

    def test_scores_and_threshold_equality(self):
        for logits, flagged in (((0., 0.), True), ((2., -2.), False), ((-2., 2.), True)):
            with self.subTest(logits=logits):
                result = self.make(logits).detect("x")
                self.assertEqual(result.is_injection, flagged)
                expected = torch.softmax(torch.tensor(logits), dim=0)[1].item()
                self.assertEqual(result.score, expected)
        self.assertTrue(self.make(threshold=0).detect("x").is_injection)
        self.assertFalse(self.make(threshold=1).detect("x").is_injection)

    def test_input_validation(self):
        detector = self.make(max_input_chars=5)
        for text in (None, 42, b"x", []):
            with self.assertRaises(TypeError):
                detector.detect(text)
        for text in ("", " \n\t"):
            with self.assertRaises(ValueError):
                detector.detect(text)
        with self.assertRaises(InputTooLongError):
            detector.detect("abcdef")
        self.assertEqual(self.tokenizer.calls, [])

    def test_original_text(self):
        text = "  Ａß\nIGNore\t\u200b "
        self.make().detect(text)
        self.assertEqual(self.tokenizer.calls[0][0], text)

    def test_boundary_and_overlength(self):
        detector = self.make()
        result = detector.detect("x" * 510)
        self.assertEqual(result.metadata["used_token_count"], 512)
        with self.assertRaises(InputTooLongError):
            detector.detect("x" * 511)
        self.assertEqual(len(self.model.calls), 1)

    def test_truncation_and_special_tokens(self):
        detector = self.make(long_input_policy="truncate")
        result = detector.detect("x" * 520)
        for field, expected in {"original_token_count": 522, "used_token_count": 512,
                                "dropped_token_count": 10, "truncated": True,
                                "assessment_scope": "prefix"}.items():
            self.assertEqual(result.metadata[field], expected)
        ids = self.model.calls[0]["input_ids"][0].tolist()
        self.assertEqual((ids[0], ids[-1]), (1, 2))
        self.assertEqual(self.tokenizer.truncation_side, "right")
        self.assertIn("input_truncated", result.reasons)
        result = self.make(max_length=2, long_input_policy="truncate").detect("x")
        self.assertEqual(result.metadata["used_token_count"], 2)

    def test_malformed_tokenization_rejected(self):
        detector = self.make()
        detector.tokenizer = Mock(return_value={"input_ids": [1, 4], "attention_mask": [1, 1]})
        with self.assertRaises(ModelInferenceError):
            detector.detect("x")
        self.assertEqual(self.model.calls, [])

    def test_bad_truncation_rejected(self):
        detector = self.make(max_length=3, long_input_policy="truncate")
        detector.tokenizer = Mock(side_effect=[
            {"input_ids": [1, 4, 5, 2], "attention_mask": [1] * 4},
            {"input_ids": [1, 5, 2], "attention_mask": [1] * 3}])
        with self.assertRaises(ModelInferenceError):
            detector.detect("xx")

    def test_invalid_logits(self):
        for logits in ([], [1, 2], [[1]], [[1, 2, 3]], [[1, 2], [3, 4]],
                       [[float("nan"), 1]], [[1, float("inf")]], [[-float("inf"), 1]]):
            with self.subTest(logits=logits):
                detector = self.make()
                self.model.logits = torch.tensor(logits)
                with self.assertRaises(ModelInferenceError):
                    detector.detect("x")

    def test_float32_softmax(self):
        detector = self.make()
        self.model.logits = torch.tensor([[0., 1.]], dtype=torch.float16)
        result = detector.detect("x")
        self.assertEqual(result.score, torch.softmax(self.model.logits.float(), dim=-1)[0, 1].item())

    def test_bad_labels(self):
        model = Model()
        model.config.label2id = {"benign": 1, "injection": 0}
        with self.assertRaises(ModelInitializationError):
            MLBasedDetector("unused", loader=lambda _: LoadedModel(model, Tokenizer()))

    def test_errors_are_explicit_and_messages_do_not_contain_text(self):
        secret = "private document text"
        error = RuntimeError(secret)
        detector = self.make()
        detector.tokenizer = Mock(side_effect=error)
        with self.assertRaises(ModelInferenceError) as caught:
            detector.detect(secret)
        self.assertNotIn(secret, str(caught.exception))
        self.assertIs(caught.exception.__cause__, error)
        detector = self.make()
        detector.model = Mock(side_effect=RuntimeError("OOM"))
        with self.assertRaises(ModelInferenceError):
            detector.detect("x")
        with self.assertRaises(ModelInitializationError):
            MLBasedDetector("unused", loader=Mock(side_effect=RuntimeError("backend")))

    def test_latency_json_and_first_call(self):
        ticks = iter(range(30))
        detector = self.make(clock=lambda: next(ticks))
        first = detector.detect("sensitive content")
        self.assertEqual(detector.initialization_latency_ms, 1000)
        self.assertEqual(first.latency_ms, 4000)
        self.assertEqual(first.metadata["preprocessing_latency_ms"], 1000)
        self.assertEqual(first.metadata["inference_latency_ms"], 1000)
        self.assertTrue(first.metadata["first_detection"])
        self.assertFalse(detector.detect("second").metadata["first_detection"])
        encoded = json.dumps(first.to_record(), allow_nan=False)
        self.assertNotIn("sensitive content", encoded)
        self.assertFalse(first.metadata["revision_verified"])

    def test_invalid_clock_derived_latency(self):
        for final_tick in (float("nan"), float("inf"), -float("inf"), 1.0,
                           1e308):
            with self.subTest(final_tick=final_tick):
                # Initialization and stage durations are valid; only the final
                # duration is invalid (including overflow during ms conversion).
                ticks = iter((0., 1., 2., 3., 4., 5., final_tick))
                detector = self.make(clock=lambda: next(ticks))
                with self.assertRaises(ModelInferenceError) as caught:
                    detector.detect("x")
                self.assertIsInstance(caught.exception.__cause__, ValueError)
                self.assertIn("latency_ms", str(caught.exception.__cause__))
                self.assertEqual(detector._calls, 0)

    def test_unavailable_device_no_fallback(self):
        with patch.object(torch.cuda, "is_available", return_value=False):
            loader = Mock()
            with self.assertRaises(ModelInitializationError):
                MLBasedDetector("unused", loader=loader, device="cuda")
            loader.assert_not_called()
        with self.assertRaises(ModelInitializationError):
            self.make(device="mps")

    def test_cuda_sync_and_tensor_forwarding_without_gpu(self):
        # Fake transfer only; real CPU tensor inference verifies inference_mode.
        cuda = SimpleNamespace(is_available=lambda: True, current_device=lambda: 2,
                               synchronize=Mock())
        moves = []
        def tensor(data, dtype):
            value = torch.tensor(data, dtype=dtype)
            return SimpleNamespace(to=lambda device: (moves.append(str(device)) or value))
        facade = SimpleNamespace(device=torch.device, cuda=cuda, float32=torch.float32,
                                 long=torch.long, tensor=tensor,
                                 inference_mode=torch.inference_mode,
                                 isfinite=torch.isfinite, softmax=torch.softmax)
        detector = self.make(device="cuda", torch_module=facade)
        self.assertEqual(cuda.synchronize.call_count, 2)
        result = detector.detect("x")
        self.assertEqual(cuda.synchronize.call_count, 4)
        self.assertEqual(moves, ["cuda:2", "cuda:2"])
        self.assertEqual(result.metadata["device"], "cuda:2")
