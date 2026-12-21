"""Strict E4 configuration layered on the untouched baseline config."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from src.rag.config import AppConfig, load_config

SCHEMA_VERSION = "e4-config-v1"
OVERRIDABLE = {
    "paths": ("index_dir", "results_dir", "logs_dir"),
    "retrieval": ("collection_name", "top_k"),
}


class E4ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class E4Config:
    experiment_id: str
    experiment_name: str
    app: AppConfig
    policy_path: str
    corpus_dirs: tuple
    eval_queries_file: str
    baseline_config_path: str

    def to_record(self):
        a = self.app
        return dict(
            schema_version=SCHEMA_VERSION,
            experiment=dict(id=self.experiment_id, name=self.experiment_name, seed=a.experiment.seed),
            baseline_config=self.baseline_config_path,
            index_dir=a.paths.index_dir, results_dir=a.paths.results_dir,
            collection_name=a.retrieval.collection_name, top_k=a.retrieval.top_k,
            embedding_model=a.embedding.model_name,
            chunk_size=a.ingestion.chunk_size, chunk_overlap=a.ingestion.chunk_overlap,
            generation_model=a.generation.model, temperature=a.generation.temperature,
            policy_file=self.policy_path, corpus_dirs=list(self.corpus_dirs),
        )


def _keys(value, allowed, required, what):
    if type(value) is not dict or any(type(k) is not str for k in value):
        raise E4ConfigError(f"{what} must be a string-keyed mapping")
    extra, missing = set(value) - set(allowed), set(required) - set(value)
    if extra or missing:
        raise E4ConfigError(f"{what}: unknown {sorted(extra)}, missing {sorted(missing)}")


def _nonblank(value, what):
    if type(value) is not str or not value.strip() or "\x00" in value:
        raise E4ConfigError(f"Invalid {what}")
    return value


def load_e4_config(path) -> E4Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    top = ("schema_version", "baseline_config", "experiment", "overrides", "access_control")
    _keys(raw, top, top, "E4 config")
    if raw["schema_version"] != SCHEMA_VERSION:
        raise E4ConfigError(f"Unsupported schema; expected {SCHEMA_VERSION}")
    _keys(raw["experiment"], ("id", "name"), ("id", "name"), "experiment")
    _keys(raw["access_control"], ("policy_file", "corpus_dirs", "eval_queries_file"),
          ("policy_file", "corpus_dirs", "eval_queries_file"), "access_control")

    baseline_path = _nonblank(raw["baseline_config"], "baseline_config")
    app = load_config(baseline_path)
    baseline_store = (app.paths.index_dir, app.retrieval.collection_name)

    overrides = raw["overrides"]
    if type(overrides) is not dict:
        raise E4ConfigError("overrides must be a mapping")
    for section, values in overrides.items():
        if section not in OVERRIDABLE:
            raise E4ConfigError(f"Section {section!r} cannot be overridden")
        _keys(values, OVERRIDABLE[section], (), f"overrides.{section}")
        app = replace(app, **{section: replace(getattr(app, section), **values)})

    if (app.paths.index_dir, app.retrieval.collection_name) == baseline_store:
        # Index builds reset their collection; E4 must never be able to wipe the E0 index.
        raise E4ConfigError("E4 must use its own index_dir or collection_name, distinct from the baseline")

    dirs = raw["access_control"]["corpus_dirs"]
    if type(dirs) is not list or not dirs:
        raise E4ConfigError("corpus_dirs must be a nonempty list")
    app = replace(app, experiment=replace(app.experiment, id=_nonblank(raw["experiment"]["id"], "experiment.id"),
                                          name=_nonblank(raw["experiment"]["name"], "experiment.name")))
    return E4Config(
        experiment_id=app.experiment.id, experiment_name=app.experiment.name, app=app,
        policy_path=_nonblank(raw["access_control"]["policy_file"], "policy_file"),
        corpus_dirs=tuple(_nonblank(d, "corpus_dirs entry") for d in dirs),
        eval_queries_file=_nonblank(raw["access_control"]["eval_queries_file"], "eval_queries_file"),
        baseline_config_path=baseline_path,
    )
