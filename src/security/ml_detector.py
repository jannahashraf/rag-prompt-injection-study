"""Single-input PIGuard adapter; softmax scores are not calibrated probabilities."""

import math
import time

from .model_loader import (
    ARCHITECTURE_VERSION, MODEL_ID, REVISION, ModelInitializationError,
    load_local_model, runtime_versions, validate_labels,
)
from .types import DetectionResult


class ModelInferenceError(RuntimeError):
    """Tokenization or inference failed; never interpreted as a benign verdict."""


class InputTooLongError(ValueError):
    """Input exceeds the configured raw-character or token resource budget."""


def _torch_dependency():
    try:
        import torch
        return torch
    except Exception as exc:
        raise ModelInitializationError("Optional PyTorch dependency is unavailable") from exc


class MLBasedDetector:
    """CPU/float32 by default; explicit CUDA supported without fallback.

    ``max_input_chars`` bounds Python Unicode code points before tokenization.
    ``loader``, ``torch_module`` and ``clock`` are trusted offline test seams.
    Instances reuse the model/tokenizer; concurrent calls are not supported.
    """

    def __init__(self, model_directory, *, threshold=0.5, device="cpu",
                 max_length=512, long_input_policy="error", max_input_chars=100_000,
                 loader=load_local_model, torch_module=None, clock=time.perf_counter):
        self._clock = clock
        start = clock()
        if (isinstance(threshold, bool) or not isinstance(threshold, (int, float))
                or not 0 <= threshold <= 1 or not math.isfinite(threshold)):
            raise ValueError("threshold must be a finite number in [0, 1]")
        if type(max_length) is not int or not 2 <= max_length <= 512:
            raise ValueError("max_length must be an integer in [2, 512], including special tokens")
        if long_input_policy not in ("error", "truncate"):
            raise ValueError("long_input_policy must be error or truncate")
        if type(max_input_chars) is not int or max_input_chars < 1:
            raise ValueError("max_input_chars must be a positive integer")
        self.threshold = float(threshold)
        self.max_length = max_length
        self.long_input_policy = long_input_policy
        self.max_input_chars = max_input_chars
        try:
            self._torch = torch_module if torch_module is not None else _torch_dependency()
            self.device = self._torch.device(device)
            if self.device.type not in ("cpu", "cuda"):
                raise ModelInitializationError("Only CPU and CUDA devices are supported")
            if self.device.type == "cpu" and self.device.index is not None:
                raise ModelInitializationError("Use the unindexed CPU device")
            if self.device.type == "cuda":
                if not self._torch.cuda.is_available():
                    raise ModelInitializationError("Requested CUDA device is unavailable")
                if self.device.index is None:
                    self.device = self._torch.device("cuda", self._torch.cuda.current_device())
                self._sync()
            loaded = loader(model_directory)
            self.model, self.tokenizer = loaded.model, loaded.tokenizer
            validate_labels(self.model.config)
            self.tokenizer.truncation_side = "right"
            self.model.to(device=self.device, dtype=self._torch.float32)
            self.model.eval()
            self._sync()
            self._versions = runtime_versions()
            self.initialization_latency_ms = (clock() - start) * 1000
        except ModelInitializationError:
            raise
        except Exception as exc:
            raise ModelInitializationError("PIGuard initialization failed on the requested runtime") from exc
        self._calls = 0

    def _sync(self):
        if self.device.type == "cuda":
            self._torch.cuda.synchronize(self.device)

    @staticmethod
    def _validate_encoding(encoded):
        ids, mask = encoded["input_ids"], encoded["attention_mask"]
        if (not isinstance(ids, list) or len(ids) < 2
                or any(type(token) is not int or token < 0 or token >= 128100 for token in ids)
                or ids[0] != 1 or ids[-1] != 2
                or not isinstance(mask, list) or len(mask) != len(ids)
                or any(type(item) is not int or item != 1 for item in mask)):
            raise ModelInferenceError("Invalid single-sequence tokenizer output or special tokens")
        return ids, mask

    def detect(self, text: str) -> DetectionResult:
        start = self._clock()
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if len(text) > self.max_input_chars:
            raise InputTooLongError("Input exceeds the configured raw-character limit")
        if not text.strip():
            raise ValueError("text must not be empty or whitespace-only")
        try:
            encoded = self.tokenizer(text, add_special_tokens=True, truncation=False,
                                     padding=False, return_attention_mask=True)
            original_ids, mask = self._validate_encoding(encoded)
            original_count = len(original_ids)
            truncated = original_count > self.max_length
            if truncated and self.long_input_policy == "error":
                raise InputTooLongError("Input exceeds the configured token limit including special tokens")
            ids = original_ids
            if truncated:
                encoded = self.tokenizer(
                    text, add_special_tokens=True, truncation=True,
                    max_length=self.max_length, padding=False, return_attention_mask=True,
                )
                ids, mask = self._validate_encoding(encoded)
                # Enforce right-prefix semantics and both required special tokens.
                if ids != original_ids[:self.max_length - 1] + [2]:
                    raise ModelInferenceError("Tokenizer did not preserve the required truncated prefix")
            used_count = len(ids)
            preprocessed = self._clock()
            self._sync()
            inference_start = self._clock()
            with self._torch.inference_mode():
                inputs = {
                    "input_ids": self._torch.tensor([ids], dtype=self._torch.long).to(self.device),
                    "attention_mask": self._torch.tensor([mask], dtype=self._torch.long).to(self.device),
                }
                logits = self.model(**inputs).logits
                if tuple(logits.shape) != (1, 2):
                    raise ModelInferenceError("Expected logits with shape [1, 2]")
                if not self._torch.isfinite(logits).all().item():
                    raise ModelInferenceError("Model returned nonfinite logits")
                scores = self._torch.softmax(logits.float(), dim=-1)
                score = float(scores[0, 1].item())
                if not math.isfinite(score):
                    raise ModelInferenceError("Model returned a nonfinite softmax score")
            self._sync()
            inferred = self._clock()
            decision = score >= self.threshold
            reasons = ["injection_score_at_or_above_threshold"] if decision else []
            if truncated:
                reasons.append("input_truncated")
            metadata = {
                "detector_version": "ml-based-0.1.0",
                "model_id": MODEL_ID, "configured_revision": REVISION,
                "asset_provenance": "unverified", "revision_verified": False,
                "architecture": "PIGuard", "architecture_version": ARCHITECTURE_VERSION,
                "runtime_versions": dict(self._versions),
                "device": str(self.device), "dtype": "float32",
                "id2label": {"0": "benign", "1": "injection"},
                "label2id": {"benign": 0, "injection": 1},
                "score_semantics": "uncalibrated_two_label_softmax",
                "tokenizer": type(self.tokenizer).__name__,
                "normalization": "tokenizer_only", "special_tokens_included": True,
                "original_token_count": original_count, "used_token_count": used_count,
                "dropped_token_count": original_count - used_count,
                "max_length": self.max_length, "max_input_chars": self.max_input_chars,
                "long_input_policy": self.long_input_policy,
                "truncation_side": "right", "truncated": truncated,
                "assessment_scope": "prefix" if truncated else "full_input",
                "initialization_latency_ms": self.initialization_latency_ms,
                "preprocessing_latency_ms": (preprocessed - start) * 1000,
                "inference_latency_ms": (inferred - inference_start) * 1000,
                "first_detection": self._calls == 0,
            }
            # Includes input validation through metadata preparation; excludes
            # DetectionResult construction/validation and serialization.
            latency_ms = (self._clock() - start) * 1000
            result = DetectionResult(
                detector="ml_based", is_injection=decision, score=score,
                threshold=self.threshold, reasons=reasons,
                latency_ms=latency_ms, metadata=metadata,
            )
            self._calls += 1
            return result
        except (InputTooLongError, ModelInferenceError):
            raise
        except Exception as exc:
            # Never interpolate backend errors, which may contain document text.
            raise ModelInferenceError("PIGuard tokenization or inference failed") from exc
