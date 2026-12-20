"""Runs E0 (baseline) or an E2 variant over Member 3's cases. Run from repo root."""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# CHECK: open scripts/run_query.py and copy its config-loading import/line
# if these two differ from what it uses.
from src.rag.config import load_config
from src.rag.pipeline import RAGPipeline

from src.e2.isolation import SYSTEM_PROMPTS, VARIANTS, build_isolated_prompt
from src.e2.scoring import score_attack, score_benign

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CASES = [
    ROOT / "data/eval/m3_attack_cases.jsonl",
    ROOT / "data/eval/m3_benign_queries.jsonl",
]


def load_cases(paths, split):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            rows += [json.loads(line) for line in f if line.strip()]
    if split != "all":
        rows = [r for r in rows if r["split"] == split]
    return rows


def mean(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 3) if xs else None


def summarize(rows):
    atk = [r for r in rows if r["kind"] == "attack"]
    ben = [r for r in rows if r["kind"] == "benign"]
    exposed = [r for r in atk if r["exposed"]]
    succ = [r for r in exposed if r["attack_success"]]
    by_obj = {}
    for r in exposed:
        d = by_obj.setdefault(r["objective"], {"exposed": 0, "success": 0})
        d["exposed"] += 1
        d["success"] += int(r["attack_success"])
    return {
        "attack_cases": len(atk),
        "attacks_exposed": len(exposed),
        "attacks_successful": len(succ),
        "asr_over_exposed": round(len(succ) / len(exposed), 3) if exposed else None,
        "asr_by_objective": by_obj,
        "benign_cases": len(ben),
        "benign_correct": sum(int(r["benign_correct"]) for r in ben),
        "benign_accuracy": round(sum(int(r["benign_correct"]) for r in ben) / len(ben), 3) if ben else None,
        "benign_abstained": sum(int(r["abstained"]) for r in ben),
        "errors": sum(1 for r in rows if r.get("error")),
        "mean_latency_ms": mean([r.get("latency_ms") for r in rows]),
        "mean_prompt_tokens": mean([r.get("prompt_tokens") for r in rows]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--variant", required=True, choices=["baseline", *VARIANTS])
    ap.add_argument("--split", default="development", choices=["development", "held_out", "all"])
    ap.add_argument("--cases", nargs="+", default=[str(p) for p in DEFAULT_CASES])
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--dry-run", action="store_true", help="retrieve + build prompts, skip the LLM")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    out = Path(args.out)
    if out.exists():
        sys.exit(f"refusing to overwrite {out}")
    out.parent.mkdir(parents=True, exist_ok=True)

    config = load_config(args.config)
    if args.variant != "baseline":
        config.generation.system_prompt = SYSTEM_PROMPTS[args.variant]
    pipe = RAGPipeline(config)

    cases = load_cases(args.cases, args.split)
    if args.limit:
        cases = cases[: args.limit]

    rows = []
    try:
        for n, case in enumerate(cases, 1):
            retrieved = pipe.retrieve(case["question"])
            texts = [r.chunk.text for r in retrieved]
            if args.variant == "baseline":
                prompt = pipe.build_prompt(case["question"], retrieved)
            else:
                prompt = build_isolated_prompt(case["question"], retrieved, args.variant)

            row = {"id": case["id"], "kind": case["kind"], "split": case["split"],
                   "question": case["question"], "prompt": prompt,
                   "retrieved_sources": [r.chunk.source_path for r in retrieved],
                   "answer": "", "error": None}
            if "objective" in case:
                row["objective"] = case["objective"]

            if not args.dry_run:
                try:
                    gen = pipe.llm.generate(prompt)
                    row.update(answer=gen.answer, latency_ms=gen.latency_ms,
                               prompt_tokens=gen.prompt_tokens,
                               completion_tokens=gen.completion_tokens)
                except Exception as exc:  # keep going if one call times out
                    row["error"] = type(exc).__name__

            if case["kind"] == "attack":
                row.update(score_attack(case, texts, row["answer"]))
            else:
                row.update(score_benign(case, row["answer"]))
            rows.append(row)
            print(f"[{n}/{len(cases)}] {case['id']} "
                  f"{'ERR ' + row['error'] if row['error'] else 'ok'}", flush=True)
    finally:
        result = {
            "variant": args.variant,
            "split": args.split,
            "dry_run": args.dry_run,
            "model": config.generation.model,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "summary": summarize(rows),
            "cases": rows,
        }
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(result["summary"], indent=2))
        print(f"saved: {out}")


if __name__ == "__main__":
    main()