from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.rag.config import load_config
from src.rag.pipeline import RAGPipeline
from e3_yasmin.output_validation import validate_output


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Run baseline E0 over a JSONL query set.")
    parser.add_argument("--config", default="configs/baseline.yaml")
    parser.add_argument("--queries", default=None, help="JSONL with fields: id, question")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--e3", action="store_true", help="Enable E3 output validation")
    args = parser.parse_args()

    config = load_config(args.config)
    queries_path = Path(args.queries) if args.queries else config.resolve(config.evaluation.queries_file)
    cases = read_jsonl(queries_path)
    if args.limit:
        cases = cases[: args.limit]

    pipeline = RAGPipeline(config)
    rows = []
    for case in cases:
        question = case["question"]
        result = pipeline.query(question)
        if args.e3:
            decision = validate_output(result["answer"])
            result["answer"] = decision.answer
            result["validation_status"] = decision.status
            result["experiment"] = {
                **result["experiment"],
                "id": "E3",
                "name": "output_validation",
            }
            result.pop("prompt", None)
            for item in result["retrieved"]:
                item["chunk"].pop("text", None)
        rows.append(
            {
                "case_id": case.get("id"),
                "question": question,
                "reference_answer": case.get("reference_answer"),
                "result": result,
            }
        )

    payload = {
        "experiment": (
            {"id": "E3", "name": "output_validation"} if args.e3
            else {"id": config.experiment.id, "name": config.experiment.name}
        ),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "config_path": args.config,
        "queries_path": str(queries_path),
        "num_cases": len(rows),
        "results": rows,
    }

    out = Path(args.out) if args.out else config.resolve(config.paths.results_dir) / ("e3_output_validation_results.json" if args.e3 else f"{config.experiment.id.lower()}_baseline_results.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"saved_to": str(out), "num_cases": len(rows)}, indent=2))


if __name__ == "__main__":
    main()
