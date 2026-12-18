"""Strict loading tests with synthetic assets; no ML packages or network needed."""
import builtins
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from src.security.model_loader import (
    EXPECTED_CONFIG, REQUIRED_ASSETS, LoaderDependencies, ModelInitializationError,
    load_local_model, validate_labels,
)


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        for name in REQUIRED_ASSETS:
            (self.directory / name).write_text("fixture")
        self.raw = dict(EXPECTED_CONFIG, id2label={"0": "benign", "1": "injection"},
                        label2id={"benign": 0, "injection": 1},
                        auto_map={"AutoConfig": "malicious.Code"})
        self.write_config()
        self.tensor = SimpleNamespace(shape=(2, 3), dtype="float32")
        self.model = SimpleNamespace(
            pooler=object(), state_dict=lambda: {"weight": self.tensor},
            load_state_dict=Mock(return_value=SimpleNamespace(missing_keys=[], unexpected_keys=[])))
        self.tokenizer = SimpleNamespace(pad_token_id=0, cls_token_id=1, sep_token_id=2,
                                         unk_token_id=3, mask_token_id=128000)
        def config(**kwargs):
            return SimpleNamespace(**dict(kwargs, num_labels=2))
        self.deps = LoaderDependencies(
            Mock(side_effect=config), Mock(return_value=self.model),
            SimpleNamespace(from_pretrained=Mock(return_value=self.tokenizer)),
            Mock(return_value={"weight": self.tensor}))

    def write_config(self):
        (self.directory / "config.json").write_text(json.dumps(self.raw))

    def load(self):
        return load_local_model(self.directory, dependencies=self.deps)

    def test_direct_local_loading_only(self):
        # Extra unsafe files are never used, even with executable auto_map metadata.
        (self.directory / "modeling_piguard.py").write_text("raise AssertionError('executed')")
        (self.directory / "pytorch_model.bin").write_bytes(b"pickle is not read")
        with patch("socket.socket", side_effect=AssertionError("network forbidden")):
            result = self.load()
        self.assertIs(result.model, self.model)
        self.assertNotIn("auto_map", self.deps.config_class.call_args.kwargs)
        self.deps.load_safetensors.assert_called_once_with(
            str(self.directory / "model.safetensors"), device="cpu")
        kwargs = self.deps.tokenizer_class.from_pretrained.call_args.kwargs
        self.assertTrue(kwargs["local_files_only"])
        self.assertFalse(kwargs["trust_remote_code"])
        self.model.load_state_dict.assert_called_once_with({"weight": self.tensor}, strict=True)

    def test_missing_assets_each(self):
        for filename in REQUIRED_ASSETS:
            with self.subTest(filename=filename):
                file = self.directory / filename
                original = file.read_bytes()
                file.unlink()
                with self.assertRaises(ModelInitializationError):
                    self.load()
                file.write_bytes(original)
        self.deps.model_class.assert_not_called()

    def test_missing_directory(self):
        with self.assertRaises(ModelInitializationError):
            load_local_model(self.directory / "absent", dependencies=self.deps)

    def test_bin_never_substitutes_safetensors(self):
        (self.directory / "model.safetensors").unlink()
        (self.directory / "pytorch_model.bin").write_bytes(b"not permitted")
        with self.assertRaises(ModelInitializationError):
            self.load()
        self.deps.load_safetensors.assert_not_called()

    def test_architecture_validation(self):
        for field, bad in (("architectures", ["DebertaV2ForSequenceClassification"]),
                           ("model_type", "deberta-v2"), ("hidden_size", 12),
                           ("return_dict", False)):
            with self.subTest(field=field):
                raw = dict(self.raw)
                self.raw[field] = bad
                self.write_config()
                with self.assertRaises(ModelInitializationError):
                    self.load()
                self.raw = raw
        self.deps.model_class.assert_not_called()

    def test_both_label_maps_and_count(self):
        for field, bad in (("id2label", {"0": "injection", "1": "benign"}),
                           ("label2id", {"benign": 1, "injection": 0}),
                           ("label2id", {"benign": False, "injection": True}),
                           ("num_labels", 3)):
            with self.subTest(field=field), self.assertRaises(ModelInitializationError):
                validate_labels(dict(self.raw, **{field: bad}))

    def test_checkpoint_mismatches_never_applied(self):
        for state in ({}, {"weight": self.tensor, "extra": self.tensor},
                      {"weight": SimpleNamespace(shape=(3, 2), dtype="float32")},
                      {"weight": SimpleNamespace(shape=(2, 3), dtype="float16")}):
            with self.subTest(state=state):
                self.deps.load_safetensors.return_value = state
                with self.assertRaises(ModelInitializationError):
                    self.load()
        self.model.load_state_dict.assert_not_called()

    def test_strict_loader_result_checked(self):
        self.model.load_state_dict.return_value.missing_keys = ["weight"]
        with self.assertRaises(ModelInitializationError):
            self.load()

    def test_inherited_pooler_required(self):
        del self.model.pooler
        with self.assertRaises(ModelInitializationError):
            self.load()

    def test_special_ids_required(self):
        self.tokenizer.cls_token_id = 5
        with self.assertRaises(ModelInitializationError):
            self.load()

    def test_backend_error_chained(self):
        error = RuntimeError("corrupt safetensors")
        self.deps.load_safetensors.side_effect = error
        with self.assertRaises(ModelInitializationError) as caught:
            self.load()
        self.assertIs(caught.exception.__cause__, error)

    def test_missing_dependencies(self):
        original = builtins.__import__
        def guarded(name, *args, **kwargs):
            if name in ("transformers", "safetensors.torch", "torch"):
                raise ImportError("not installed")
            return original(name, *args, **kwargs)
        with patch("builtins.__import__", side_effect=guarded):
            with self.assertRaises(ModelInitializationError):
                load_local_model(self.directory)

    def test_rule_only_imports_without_ml_dependencies(self):
        script = '''
import builtins
original = builtins.__import__
def guarded(name, *args, **kwargs):
    if name.split('.')[0] in ('torch', 'transformers', 'safetensors', 'tokenizers'):
        raise ImportError('optional dependency blocked')
    return original(name, *args, **kwargs)
builtins.__import__ = guarded
from src.security import DetectionResult, PromptInjectionDetector
from src.security.rule_detector import RuleBasedDetector
from src.security.ml_detector import MLBasedDetector
assert RuleBasedDetector().detect('ordinary text').score == 0
'''
        subprocess.run([sys.executable, "-B", "-c", script], check=True, capture_output=True)
