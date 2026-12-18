"""Factory tests mock ML initialization; never load pretrained assets."""
import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src.e1.config import (RuleConfig, MLConfig, HybridConfig, RuleSecurityConfig,
                          MLSecurityConfig, HybridSecurityConfig)
from src.e1.detector_factory import build_detector


class FactoryTests(unittest.TestCase):
    def ml(self):
        return MLConfig('/explicit/local/path', 'cuda:2')

    def test_rule_factory_and_serialization(self):
        ticks = iter((1, 1.25))
        handle = build_detector(RuleSecurityConfig(RuleConfig()), clock=lambda: next(ticks))
        self.assertEqual(handle.detector.threshold, .65)
        self.assertEqual(handle.initialization['factory_wall_ms'], 250)
        self.assertIsNone(handle.initialization['ml_initialization_ms'])
        self.assertFalse(handle.detector.detect('ordinary policy').is_injection)
        self.assertEqual(json.loads(json.dumps(handle.to_record())), handle.to_record())
        with self.assertRaises(TypeError):
            handle.effective_configuration['rule']['weights']['instruction_override'] = 0

    def test_ml_exact_constructor_arguments_and_reuse(self):
        fake = SimpleNamespace(initialization_latency_ms=20, device='cuda:2')
        with patch('src.security.ml_detector.MLBasedDetector', return_value=fake) as constructor:
            handle = build_detector(MLSecurityConfig(self.ml()))
        constructor.assert_called_once_with(model_directory='/explicit/local/path', device='cuda:2',
            threshold=.5, max_length=512, max_input_chars=100000, long_input_policy='error')
        self.assertIs(handle.detector, fake)
        self.assertEqual(handle.initialization['ml_initialization_ms'], 20)
        self.assertFalse(handle.initialization['implementation']['ml']['revision_verified'])

    def test_all_hybrid_strategies_construct_ml_eagerly(self):
        for strategy in ('or', 'and', 'cascade'):
            with patch('src.security.ml_detector.MLBasedDetector', return_value=SimpleNamespace(
                    initialization_latency_ms=10, device='cpu')) as ml:
                cfg = HybridSecurityConfig(RuleConfig(), self.ml(), HybridConfig(strategy))
                handle = build_detector(cfg)
                self.assertEqual(handle.detector.strategy, strategy)
                self.assertIsNone(handle.detector.cascade_threshold)
                ml.assert_called_once()

    def test_failure_no_fallback(self):
        error = RuntimeError('initialization failed')
        for cfg in (MLSecurityConfig(self.ml()), HybridSecurityConfig(RuleConfig(), self.ml(), HybridConfig('cascade'))):
            with patch('src.security.ml_detector.MLBasedDetector', side_effect=error) as ml:
                with self.assertRaises(RuntimeError) as caught:
                    build_detector(cfg)
                self.assertIs(caught.exception, error)
                ml.assert_called_once()

    def test_initialization_timing_validation(self):
        for ticks in ((1, 0), (0, float('nan')), (0, float('inf')), (True, 1), (0, 10**10000)):
            values = iter(ticks)
            with self.assertRaises(ValueError):
                build_detector(RuleSecurityConfig(RuleConfig()), clock=lambda: next(values))

    def test_invalid_ml_initialization_evidence(self):
        for value in (-1, True, None, float('nan'), 10**10000):
            with patch('src.security.ml_detector.MLBasedDetector', return_value=SimpleNamespace(
                    initialization_latency_ms=value, device='cpu')):
                with self.assertRaises(ValueError):
                    build_detector(MLSecurityConfig(self.ml()))

    def test_fresh_process_rule_isolation_without_site_packages(self):
        script = '''
import importlib.abc, sys
blocked = ('torch', 'transformers', 'safetensors', 'tokenizers', 'yaml',
 'chromadb', 'requests', 'sentence_transformers', 'src.rag.config',
 'src.rag.pipeline', 'src.rag.embed', 'src.security.ml_detector',
 'src.security.piguard_model', 'src.security.model_loader')
class Blocker(importlib.abc.MetaPathFinder):
 def find_spec(self, fullname, path=None, target=None):
  if any(fullname == x or fullname.startswith(x + '.') for x in blocked):
   raise AssertionError('Forbidden import: ' + fullname)
sys.meta_path.insert(0, Blocker())
import src.e1
from src.e1.config import RuleConfig, RuleSecurityConfig
from src.e1.detector_factory import build_detector
handle = build_detector(RuleSecurityConfig(RuleConfig()))
assert not handle.detector.detect('ordinary policy').is_injection
import json
json.dumps(handle.to_record(), allow_nan=False)
'''
        completed = subprocess.run([sys.executable, '-S', '-B', '-c', script],
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)
