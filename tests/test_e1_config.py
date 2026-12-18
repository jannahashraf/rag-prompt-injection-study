"""Strict configuration tests; no model/service construction."""
from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import tempfile
import unittest

try:
    import yaml
except ImportError:
    yaml = None

from src.e1.config import (E1Config, RuleConfig, MLConfig, HybridConfig,
    RuleSecurityConfig, load_e1_config, record)

ROOT = Path(__file__).resolve().parents[1]


class TypedConfigTests(unittest.TestCase):
    def test_rule_defaults_and_immutable_weights(self):
        cfg = RuleConfig()
        self.assertEqual(cfg.threshold, .65)
        weights = dict(cfg.weights)
        detached = RuleConfig(weights=weights)
        weights['instruction_override'] = 0
        self.assertEqual(detached.weights['instruction_override'], .45)
        with self.assertRaises(TypeError):
            cfg.weights['instruction_override'] = 0
        with self.assertRaises(FrozenInstanceError):
            cfg.threshold = .1

    def test_invalid_numbers_and_huge_integers(self):
        for value in (True, False, '0.5', None, -1, 2, float('nan'), float('inf'), 10**10000):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(ValueError):
                    RuleConfig(threshold=value)
                with self.assertRaises(ValueError):
                    MLConfig('/unused', 'cpu', threshold=value)

    def test_ml_budgets_and_policy(self):
        for options in ({'max_length': True}, {'max_length': 1}, {'max_length': 513},
                        {'max_input_chars': 0}, {'max_input_chars': 10**10000},
                        {'long_input_policy': 'truncate'}, {'max_length': '512'}):
            with self.assertRaises(ValueError):
                MLConfig('/unused', 'cpu', **options)

    def test_device_and_cascade(self):
        for value in ('cuda', 'auto', 'mps', 'cpu:0', 'cuda:-1', 'cuda:01', None, True):
            with self.assertRaises(ValueError):
                MLConfig('/unused', value)
        for value in (0, .65, True, float('nan')):
            with self.assertRaises(ValueError):
                HybridConfig('cascade', value)
        self.assertIsNone(HybridConfig('cascade').cascade_threshold)

    def test_security_discriminators(self):
        with self.assertRaises(ValueError):
            RuleSecurityConfig(RuleConfig(), detector='ml')
        with self.assertRaises(ValueError):
            E1Config('baseline.yaml', 'E1-ML', 'test', RuleSecurityConfig(RuleConfig()))


@unittest.skipIf(yaml is None, 'PyYAML unavailable; YAML loader tests skipped')
class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'config.yaml'
        self.baseline = Path(self.temp.name) / 'baseline.yaml'
        self.baseline.write_text((ROOT / 'configs/baseline.yaml').read_text())
        self.raw = yaml.safe_load((ROOT / 'configs/member2/e1_rule.yaml').read_text())
        self.raw['baseline_config'] = str(self.baseline)

    def load(self, **overrides):
        self.path.write_text(yaml.safe_dump(self.raw))
        return load_e1_config(self.path, **overrides)

    def test_five_profiles(self):
        for name in ('rule', 'ml', 'hybrid_or', 'hybrid_and', 'hybrid_cascade'):
            cfg = load_e1_config(ROOT / f'configs/member2/e1_{name}.yaml',
                                **({} if name == 'rule' else {'model_directory': '/not-provisioned'}))
            self.assertEqual(cfg.e1.security.detector, name.split('_')[0])
            self.assertEqual(json.loads(json.dumps(cfg.to_record(), allow_nan=False)), cfg.to_record())

    def test_unknown_keys_every_level(self):
        for section in (None, 'experiment', 'security', 'rule', 'weights'):
            raw = json.loads(json.dumps(self.raw))
            target = (self.raw if section is None else self.raw[section]
                      if section in ('experiment', 'security') else self.raw['security']['rule']
                      if section == 'rule' else self.raw['security']['rule']['weights'])
            target['unknown'] = 1
            with self.assertRaises(ValueError):
                self.load()
            self.raw = raw

    def test_duplicate_keys_nested(self):
        for text in ('a: 1\na: 2\n', 'security:\n  detector: rule\n  detector: ml\n',
                     'a: {b: {c: 1, c: 2}}'):
            self.path.write_text(text)
            with self.assertRaises(ValueError):
                load_e1_config(self.path)

    def test_unsafe_malformed_cyclic_structures(self):
        for text in ('!!python/object/apply:os.system [echo forbidden]', 'a: [',
                     '&root {a: *root}', 'a: &x [*x]', '[]', 'null',
                     'a: !!set {x: null}', 'a: 2026-01-01', '? [x, y]\n: z',
                     'a: &x {b: 1}\nc: {<<: *x}', 'a: 1\n---\nb: 2'):
            self.path.write_text(text)
            with self.assertRaises(ValueError):
                load_e1_config(self.path)

    def test_inactive_components_and_wrong_variant(self):
        self.raw['security']['ml'] = {}
        with self.assertRaises(ValueError):
            self.load()
        del self.raw['security']['ml']
        self.raw['experiment']['id'] = 'E1-ML'
        with self.assertRaises(ValueError):
            self.load()

    def test_fixed_policies(self):
        for key in ('filtering_policy', 'metadata_policy', 'empty_context_policy'):
            old = self.raw['security'][key]
            self.raw['security'][key] = 'disabled'
            with self.assertRaises(ValueError):
                self.load()
            self.raw['security'][key] = old

    def test_portable_overrides_and_no_directory_probe(self):
        self.raw = yaml.safe_load((ROOT / 'configs/member2/e1_ml.yaml').read_text())
        self.raw['baseline_config'] = str(self.baseline)
        with self.assertRaises(ValueError):
            self.load()
        cfg = self.load(model_directory='nonexistent/model', device='cuda:2')
        self.assertEqual(cfg.e1.security.ml.model_directory, str(Path('nonexistent/model').resolve()))
        self.assertEqual(cfg.e1.security.ml.device, 'cuda:2')
        self.assertEqual(record(cfg.overrides), dict(model_directory=True, device=True))
        self.raw['security']['ml']['model_directory'] = '/explicit/model'
        self.assertFalse(self.load().overrides['model_directory'])

    def test_overrides_do_not_hide_bad_config(self):
        self.raw = yaml.safe_load((ROOT / 'configs/member2/e1_ml.yaml').read_text())
        self.raw['security']['ml']['device'] = 'auto'
        with self.assertRaises(ValueError):
            self.load(model_directory='/unused', device='cpu')

    def test_rule_rejects_overrides(self):
        for options in ({'device': 'cpu'}, {'model_directory': '/unused'}):
            with self.assertRaises(ValueError):
                self.load(**options)

    def test_full_input_all_ml_profiles(self):
        for name in ('ml', 'hybrid_or', 'hybrid_and', 'hybrid_cascade'):
            self.raw = yaml.safe_load((ROOT / f'configs/member2/e1_{name}.yaml').read_text())
            self.raw['security']['ml']['long_input_policy'] = 'truncate'
            with self.assertRaises(ValueError):
                self.load(model_directory='/unused')

    def test_baseline_preserved_and_detached(self):
        from src.rag.config import load_config
        original = self.baseline.read_bytes()
        cfg = self.load()
        app = cfg.to_app_config()
        self.assertEqual(app.generation, load_config(self.baseline).generation)
        self.assertEqual(app.experiment.seed, 42)
        self.assertEqual(app.experiment.id, 'E1-Rule')
        self.assertTrue(Path(app.paths.corpus_dir).is_absolute())
        app.ingestion.allowed_extensions.append('.evil')
        app.generation.temperature = 1
        self.assertEqual(cfg.to_app_config().generation.temperature, 0)
        self.assertNotIn('.evil', cfg.to_app_config().ingestion.allowed_extensions)
        with self.assertRaises(TypeError):
            cfg.baseline['generation']['model'] = 'other'
        exported = cfg.to_record()
        exported['baseline']['generation']['model'] = 'other'
        self.assertEqual(cfg.baseline['generation']['model'], 'llama3.1:8b')
        self.assertEqual(self.baseline.read_bytes(), original)

    def test_baseline_unknown_keys_and_types(self):
        base = yaml.safe_load(self.baseline.read_text())
        for section, key, value in ((None, 'security', {}), ('generation', 'other', 1),
            ('generation', 'provider', 'openai'), ('retrieval', 'top_k', True),
            ('embedding', 'normalize', 1), ('generation', 'temperature', float('nan')),
            ('ingestion', 'chunk_overlap', 500), ('ingestion', 'allowed_extensions', 'md'),
            ('experiment', 'seed', 10**1000)):
            changed = json.loads(json.dumps(base))
            (changed if section is None else changed[section])[key] = value
            self.baseline.write_text(yaml.safe_dump(changed))
            with self.assertRaises(ValueError):
                self.load()

    def test_baseline_duplicate_rejected(self):
        self.baseline.write_text('generation:\n  model: one\n  model: two\n')
        with self.assertRaises(ValueError):
            self.load()
