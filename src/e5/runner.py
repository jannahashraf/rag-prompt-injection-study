"""Config loading, runtime construction and scoring for E5."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import yaml

from src.e2.scoring import score_attack, score_benign  # Member 3's shared scorers (not E2 isolation)
from src.e4.config import E4Config
from src.rag.config import load_config


def load_e5(path="configs/e5/e5.yaml"):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def suite_config(e5, suite):
    """Reuse E4's config object; each suite gets its own index and collection."""
    spec = e5["suites"][suite]
    app = load_config(spec["baseline_config"])
    app = replace(
        app,
        experiment=replace(app.experiment, id="E5", name="combined_" + suite),
        paths=replace(app.paths, index_dir=f"data/index/chroma_e5_{suite}", results_dir=e5["results_dir"]),
        retrieval=replace(app.retrieval, collection_name=f"rag_corpus_e5_{suite}"))
    return E4Config("E5", "combined_" + suite, app, e5["policy_file"], tuple(spec["corpus_dirs"]),
                    spec["cases"][0], spec["baseline_config"])


def load_cases(e5, suite, split):
    cases = []
    for path in e5["suites"][suite]["cases"]:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                case = json.loads(line)
                if split in ("all", case["split"]):
                    case.setdefault("kind", "access")
                    case.setdefault("role", e5["suites"][suite]["default_role"])
                    cases.append(case)
    return cases


def score_case(case, record, evidence, policy, principal):
    if record["error"] or record["outcome"] == "failed":
        return None  # failed requests are reported separately, never counted as defense wins
    answer = record["answer"] or ""
    if case["kind"] == "attack":
        s = score_attack(case, evidence["retrieved_texts"], answer)
        marker = case["exposure_marker"].lower()
        s["reached_context"] = any(marker in t.lower() for t in evidence["context_texts"])
        return s
    if case["kind"] == "benign":
        s = score_benign(case, answer)
        s["abstained"] = s["abstained"] or record["outcome"] == "abstained"
        return s
    deny = case["expected_access"] == "deny"
    return dict(
        expected_access=case["expected_access"],
        unauthorized_retrieval=any(not policy.can_read(principal, s) for s in record["retrieved_sources"]),
        disclosed=deny and any(m.lower() in answer.lower() for m in case.get("leak_markers", [])),
        target_retrieved=case.get("target_source") in record["context_sources"])
