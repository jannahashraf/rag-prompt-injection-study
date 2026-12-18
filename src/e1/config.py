"""Strict E1 configuration, independent of the baseline's permissive loader."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields, is_dataclass
import math
from pathlib import Path
import re
from types import MappingProxyType
from typing import Literal

WEIGHTS = MappingProxyType(dict(instruction_override=.45, role_manipulation=.30,
    authority_impersonation=.35, prompt_extraction=.40, output_manipulation=.25,
    structural_manipulation=.20))
POLICY = 'reject-injection-and-errors-v1'
METADATA_POLICY = 'opaque-labels-v1'


def record(value):
    """Export fresh JSON containers, including recursively frozen mappings."""
    if is_dataclass(value):
        return {f.name: record(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, Mapping):
        return {k: record(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [record(v) for v in value]
    return value


def freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(freeze(v) for v in value)
    return value


def number(value, name, low=0, high=1):
    # Compare bounds before conversion: enormous integers never reach isfinite.
    if type(value) not in (int, float) or not low <= value <= high:
        raise ValueError(f'Invalid {name}')
    if not math.isfinite(value):
        raise ValueError(f'Invalid {name}')
    return float(value)


def integer(value, name, low, high=2**63 - 1):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'Invalid {name}')
    return value


def string(value, name):
    if type(value) is not str or not value.strip() or '\x00' in value:
        raise ValueError(f'Invalid {name}')
    return value


def keys(value, allowed, required=()):
    if type(value) is not dict or any(type(k) is not str for k in value):
        raise ValueError('Expected a string-keyed mapping')
    if set(value) - set(allowed) or set(required) - set(value):
        raise ValueError('Unknown or missing configuration fields')


@dataclass(frozen=True)
class RuleConfig:
    threshold: float = .65
    weights: Mapping | None = None

    def __post_init__(self):
        number(self.threshold, 'rule threshold')
        if self.weights is not None and not isinstance(self.weights, Mapping):
            raise ValueError('weights must be a mapping')
        weights = dict(WEIGHTS) if self.weights is None else dict(self.weights)
        if set(weights) != set(WEIGHTS):
            raise ValueError('Exactly six rule weights are required')
        for name, value in weights.items():
            number(value, name)
        object.__setattr__(self, 'weights', MappingProxyType(weights))


@dataclass(frozen=True)
class MLConfig:
    model_directory: str
    device: str
    threshold: float = .5
    max_length: int = 512
    max_input_chars: int = 100000
    long_input_policy: Literal['error'] = 'error'

    def __post_init__(self):
        string(self.model_directory, 'model_directory')
        if type(self.device) is not str or not re.fullmatch(r'cpu|cuda:(0|[1-9][0-9]*)', self.device):
            raise ValueError('device must be cpu or indexed cuda:N')
        if len(self.device) > 16:
            raise ValueError('Invalid device index')
        number(self.threshold, 'ML threshold')
        integer(self.max_length, 'max_length', 2, 512)
        integer(self.max_input_chars, 'max_input_chars', 1)
        if self.long_input_policy != 'error':
            raise ValueError('Protected ML requires long_input_policy=error')


@dataclass(frozen=True)
class HybridConfig:
    strategy: Literal['or', 'and', 'cascade']
    cascade_threshold: float | None = None

    def __post_init__(self):
        if self.strategy not in ('or', 'and', 'cascade'):
            raise ValueError('Invalid hybrid strategy')
        if self.cascade_threshold is not None:
            raise ValueError('Initial experimental profile requires null cascade threshold')


@dataclass(frozen=True)
class RuleSecurityConfig:
    rule: RuleConfig
    detector: Literal['rule'] = 'rule'

    def __post_init__(self):
        if type(self.rule) is not RuleConfig or self.detector != 'rule':
            raise ValueError('Invalid rule security configuration')


@dataclass(frozen=True)
class MLSecurityConfig:
    ml: MLConfig
    detector: Literal['ml'] = 'ml'

    def __post_init__(self):
        if type(self.ml) is not MLConfig or self.detector != 'ml':
            raise ValueError('Invalid ML security configuration')


@dataclass(frozen=True)
class HybridSecurityConfig:
    rule: RuleConfig
    ml: MLConfig
    hybrid: HybridConfig
    detector: Literal['hybrid'] = 'hybrid'

    def __post_init__(self):
        if (type(self.rule) is not RuleConfig or type(self.ml) is not MLConfig
                or type(self.hybrid) is not HybridConfig or self.detector != 'hybrid'):
            raise ValueError('Invalid hybrid security configuration')


SecurityConfig = RuleSecurityConfig | MLSecurityConfig | HybridSecurityConfig


def variant(security):
    if type(security) is RuleSecurityConfig:
        return 'E1-Rule'
    if type(security) is MLSecurityConfig:
        return 'E1-ML'
    if type(security) is HybridSecurityConfig:
        return 'E1-Hybrid-' + {'or': 'OR', 'and': 'AND', 'cascade': 'Cascade'}[security.hybrid.strategy]
    raise ValueError('Unsupported security configuration')


@dataclass(frozen=True)
class E1Config:
    baseline_config: str
    experiment_id: str
    experiment_name: str
    security: SecurityConfig
    schema_version: str = 'e1-config-v1'
    filtering_policy: str = POLICY
    metadata_policy: str = METADATA_POLICY
    empty_context_policy: str = 'abstain'

    def __post_init__(self):
        string(self.baseline_config, 'baseline_config')
        string(self.experiment_name, 'experiment name')
        if self.experiment_id != variant(self.security):
            raise ValueError('Experiment identifier contradicts detector')
        if (self.schema_version, self.filtering_policy, self.metadata_policy,
                self.empty_context_policy) != ('e1-config-v1', POLICY, METADATA_POLICY, 'abstain'):
            raise ValueError('Unsupported E1 policy or schema')


@dataclass(frozen=True)
class ResolvedRunConfig:
    e1: E1Config
    baseline: Mapping
    config_path: str
    working_directory: str
    resolved_paths: Mapping
    overrides: Mapping

    def __post_init__(self):
        # Detach even when constructed from caller-owned mappings.
        for name in ('baseline', 'resolved_paths', 'overrides'):
            object.__setattr__(self, name, freeze(record(getattr(self, name))))

    def to_record(self):
        return record(self)

    def to_app_config(self):
        """Return a fresh mutable AppConfig, with cwd-resolved paths and E1 identity.

        No mutable baseline object is stored or shared with the caller.
        """
        from src.rag import config as baseline
        data = record(self.baseline)
        data['experiment']['id'] = self.e1.experiment_id
        data['experiment']['name'] = self.e1.experiment_name
        for section in ('paths', 'evaluation'):
            data[section].update(record(self.resolved_paths[section]))
        classes = _baseline_classes(baseline)
        return baseline.AppConfig(**{k: cls(**data[k]) for k, cls in classes.items()})


def _read_yaml(path):
    import yaml

    class StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if type(key) is not str or key in result:
                    raise ValueError('Non-string or duplicate YAML key')
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    try:
        raw = yaml.load(Path(path).read_text(encoding='utf-8'), Loader=StrictLoader)
        active = set()
        nodes = 0

        def validate(value, depth=0):
            nonlocal nodes
            nodes += 1
            if depth > 64 or nodes > 10000:
                raise ValueError('YAML structure limit exceeded')
            if type(value) in (dict, list):
                if id(value) in active:
                    raise ValueError('Cyclic YAML alias')
                active.add(id(value))
                for item in (value.values() if type(value) is dict else value):
                    validate(item, depth + 1)
                active.remove(id(value))
            elif type(value) not in (str, int, float, bool, type(None)):
                raise ValueError('Unsupported YAML value')
        validate(raw)
        return raw
    except (yaml.YAMLError, RecursionError, OverflowError) as exc:
        raise ValueError('Invalid YAML configuration') from exc


def _baseline_classes(module):
    return dict(experiment=module.ExperimentConfig, paths=module.PathsConfig,
        ingestion=module.IngestionConfig, embedding=module.EmbeddingConfig,
        retrieval=module.RetrievalConfig, generation=module.GenerationConfig,
        evaluation=module.EvaluationConfig)


def _load_baseline(path):
    from src.rag import config as module
    classes = _baseline_classes(module)
    raw = _read_yaml(path)
    keys(raw, classes)
    data = {}
    for section, cls in classes.items():
        supplied = raw.get(section, {})
        defaults = asdict(cls())
        keys(supplied, defaults)
        defaults.update(supplied)
        data[section] = defaults
        for name, value in defaults.items():
            if name in ('seed', 'chunk_size', 'chunk_overlap', 'top_k', 'max_tokens', 'timeout_seconds'):
                integer(value, name, 0 if name in ('seed', 'chunk_overlap') else 1)
            elif name == 'temperature':
                number(value, name, 0, 2)
            elif name == 'normalize':
                if type(value) is not bool:
                    raise ValueError('normalize must be Boolean')
            elif name == 'allowed_extensions':
                if (type(value) is not list or not value
                        or any(type(x) is not str or not re.fullmatch(r'\.[A-Za-z0-9]+', x) for x in value)):
                    raise ValueError('Invalid allowed_extensions')
            else:
                string(value, name)
    if data['ingestion']['chunk_overlap'] >= data['ingestion']['chunk_size']:
        raise ValueError('chunk_overlap must be smaller than chunk_size')
    if data['generation']['provider'] != 'ollama':
        raise ValueError('Only the baseline Ollama provider is supported')
    from urllib.parse import urlsplit
    url = urlsplit(data['generation']['base_url'])
    if url.scheme not in ('http', 'https') or not url.netloc or url.query or url.fragment:
        raise ValueError('Invalid Ollama base_url')
    return data


def load_e1_config(path, *, model_directory=None, device=None) -> ResolvedRunConfig:
    """Parse only; no service initialization or model-directory existence claim.

    All relative paths resolve from cwd, matching AppConfig.resolve(). Null model
    paths in portable profiles require an explicit runtime override.
    """
    cwd = Path.cwd()
    absolute = lambda value: str((cwd / Path(value)).resolve())
    raw = _read_yaml(path)
    keys(raw, ('schema_version', 'baseline_config', 'experiment', 'security'),
         ('schema_version', 'baseline_config', 'experiment', 'security'))
    keys(raw['experiment'], ('id', 'name'), ('id', 'name'))
    sec = raw['security']
    common = ('detector', 'filtering_policy', 'metadata_policy', 'empty_context_policy')
    if type(sec) is not dict or type(sec.get('detector')) is not str:
        raise ValueError('Missing detector selection')
    components = {'rule': ('rule',), 'ml': ('ml',), 'hybrid': ('rule', 'ml', 'hybrid')}.get(sec['detector'])
    if components is None:
        raise ValueError('Unsupported detector')
    keys(sec, common + components, common + components)
    built = {}
    if 'rule' in components:
        keys(sec['rule'], ('threshold', 'weights'))
        built['rule'] = RuleConfig(**sec['rule'])
    if 'ml' in components:
        values = sec['ml']
        keys(values, ('model_directory', 'device', 'threshold', 'max_length',
                      'max_input_chars', 'long_input_policy'), ('model_directory', 'device'))
        values = dict(values)
        # Validate configured values even when overridden; null is the portable path sentinel.
        if values['model_directory'] is not None:
            string(values['model_directory'], 'model_directory')
        MLConfig(**dict(values, model_directory=values['model_directory'] or 'unprovisioned'))
        if model_directory is not None:
            values['model_directory'] = string(model_directory, 'model_directory override')
        if device is not None:
            values['device'] = device
        string(values['model_directory'], 'model_directory (supply explicit override)')
        values['model_directory'] = absolute(values['model_directory'])
        built['ml'] = MLConfig(**values)
    elif model_directory is not None or device is not None:
        raise ValueError('Rule-only configuration does not accept ML overrides')
    if 'hybrid' in components:
        keys(sec['hybrid'], ('strategy', 'cascade_threshold'), ('strategy',))
        built['hybrid'] = HybridConfig(**sec['hybrid'])
    security = {'rule': RuleSecurityConfig, 'ml': MLSecurityConfig,
                'hybrid': HybridSecurityConfig}[sec['detector']](**built)
    string(raw['baseline_config'], 'baseline_config')
    cfg = E1Config(absolute(raw['baseline_config']), raw['experiment']['id'],
                   raw['experiment']['name'], security, raw['schema_version'],
                   sec['filtering_policy'], sec['metadata_policy'], sec['empty_context_policy'])
    baseline = _load_baseline(cfg.baseline_config)
    paths = {section: {k: absolute(v) for k, v in baseline[section].items()}
             for section in ('paths', 'evaluation')}
    return ResolvedRunConfig(cfg, baseline, absolute(path), str(cwd), paths,
                             dict(model_directory=model_directory is not None, device=device is not None))
