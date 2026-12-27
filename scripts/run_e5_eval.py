"""Run E5 and its ablation arms over the evaluation suites. Needs Ollama."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.e1.config import load_e1_config
from src.e1.detector_factory import build_detector
from src.e4.pipeline import build_runtime
from src.e4.policy import Principal
from src.e5.pipeline import ARMS, CombinedPipeline
from src.e5.runner import load_cases, load_e5, score_case, suite_config


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", default="configs/e5/e5.yaml")
    p.add_argument("--arm", choices=(*ARMS, "all"), default="e5")
    p.add_argument("--suite", choices=("injection", "access", "final", "all"), default="all")
    p.add_argument("--split", choices=("development", "held_out", "final_held_out", "all"), default="development")
    p.add_argument("--limit", type=int, help="first N cases per suite (smoke test)")
    p.add_argument("--e1-config", help="default: e1_config in the E5 config")
    p.add_argument("--model-directory", help="PIGuard directory (ML/hybrid E1 only)")
    p.add_argument("--device", help="cpu or cuda:0 (ML/hybrid E1 only)")
    args = p.parse_args()

    e5 = load_e5(args.config)
    arms = list(ARMS) if args.arm == "all" else [args.arm]
    e1_config = handle = None
    if any(ARMS[a][0] for a in arms):
        e1_config = load_e1_config(args.e1_config or e5["e1_config"],
                                   model_directory=args.model_directory, device=args.device)
        handle = build_detector(e1_config.e1.security)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(e5["results_dir"]) / stamp
    out_dir.mkdir(parents=True)
    for suite in (list(e5["suites"]) if args.suite == "all" else [args.suite]):
        cfg = suite_config(e5, suite)
        cases = load_cases(e5, suite, args.split)[: args.limit]
        for arm in arms:
            policy, retriever, backend = build_runtime(cfg, enforce=ARMS[arm][2])
            pipeline = CombinedPipeline(cfg, retriever, backend, arm=arm,
                                        e1_config=e1_config, detector_handle=handle)
            results = []
            for case in cases:
                principal = Principal("eval-" + case["role"], (case["role"],))
                record, evidence = pipeline.query(case["question"], principal, query_id=case["id"])
                results.append(dict(case_id=case["id"], kind=case["kind"], split=case["split"], result=record,
                                    score=score_case(case, record, evidence, policy, principal)))
                print(f"[{suite}/{arm}] {case['id']}: {record['outcome']}", flush=True)
            payload = dict(schema_version="e5-run-v1", arm=arm, suite=suite, split=args.split,
                           timestamp_utc=stamp, configuration=cfg.to_record(),
                           e1_detector=handle.detector_ref if ARMS[arm][0] else None, results=results)
            payload.update(pipeline.run_metadata())
            (out_dir / f"{suite}_{arm}.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            counts = Counter(r["result"]["outcome"] for r in results)
            print(dict(counts))
            if any(r["score"] is None for r in results):
                print("WARNING: unscored operational errors. Inspect result.error for the failing stage.")
    print(f"Saved to {out_dir}\nNext: python scripts/summarize_e5.py {out_dir}")


if __name__ == "__main__":
    main()
