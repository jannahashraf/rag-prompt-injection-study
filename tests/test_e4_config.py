import tempfile
import unittest
from pathlib import Path

from src.e4.config import E4ConfigError, load_e4_config

ROOT = Path(__file__).resolve().parents[1]

BASE = """\
experiment: {id: E0, name: unprotected_baseline, seed: 42}
paths: {corpus_dir: data/corpus, index_dir: data/index/chroma, results_dir: results, logs_dir: logs}
retrieval: {top_k: 4, collection_name: rag_corpus}
"""


class ConfigTests(unittest.TestCase):
    def write(self, text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "c.yaml"
        path.write_text(text)
        return path

    def e4_yaml(self, overrides="paths: {index_dir: data/index/chroma_e4}", baseline=None):
        baseline = baseline or ROOT / "configs/baseline.yaml"
        return (f"schema_version: e4-config-v1\nbaseline_config: {baseline}\n"
                "experiment: {id: E4, name: least_privilege}\n"
                f"overrides:\n  {overrides}\n"
                "access_control:\n  policy_file: p.yaml\n  corpus_dirs: [data/corpus]\n  eval_queries_file: q.jsonl\n")

    def test_shipped_config_loads_and_inherits_baseline(self):
        # baseline_config is relative to the repo root, so load from there.
        import os
        old = os.getcwd()
        os.chdir(ROOT)
        try:
            cfg = load_e4_config("configs/member5/e4_least_privilege.yaml")
        finally:
            os.chdir(old)
        self.assertEqual((cfg.experiment_id, cfg.app.retrieval.top_k, cfg.app.retrieval.collection_name),
                         ("E4", 4, "rag_corpus_e4"))
        self.assertEqual(cfg.app.paths.index_dir, "data/index/chroma_e4")
        self.assertEqual(cfg.app.embedding.model_name, "sentence-transformers/all-MiniLM-L6-v2")
        self.assertEqual(cfg.corpus_dirs, ("data/corpus", "data/e4/restricted_corpus"))

    def test_sharing_the_e0_index_is_rejected(self):
        base = self.write(BASE)
        with self.assertRaises(E4ConfigError):
            load_e4_config(self.write(self.e4_yaml(overrides="paths: {results_dir: r}", baseline=base)))
        # A distinct collection alone is enough to protect E0.
        cfg = load_e4_config(self.write(self.e4_yaml(overrides="retrieval: {collection_name: other}", baseline=base)))
        self.assertEqual(cfg.app.retrieval.collection_name, "other")

    def test_unknown_override_or_field_is_rejected(self):
        base = self.write(BASE)
        for overrides in ("generation: {model: x}", "paths: {corpus_dir: x}", "paths: {index_dir: a, bogus: 1}"):
            with self.assertRaises(E4ConfigError):
                load_e4_config(self.write(self.e4_yaml(overrides=overrides, baseline=base)))
        with self.assertRaises(E4ConfigError):
            load_e4_config(self.write(self.e4_yaml(baseline=base) + "extra: 1\n"))


if __name__ == "__main__":
    unittest.main()
