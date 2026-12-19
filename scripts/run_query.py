from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.rag.config import load_config
from src.rag.pipeline import RAGPipeline
from e3_yasmin.output_validation import validate_output


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a single baseline RAG query (E0).")
    parser.add_argument("question", help="Question to ask the RAG system")
    parser.add_argument("--config", default="configs/baseline.yaml")
    parser.add_argument("--top-k", type=int, default=None)
    parser.add_argument("--out", default=None, help="Optional path to save JSON result")
    parser.add_argument("--e3", action="store_true", help="Enable E3 output validation")
    args = parser.parse_args()

    config = load_config(args.config)
    pipeline = RAGPipeline(config)
    result = pipeline.query(args.question, top_k=args.top_k)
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
    payload = json.dumps(result, indent=2, ensure_ascii=False)
    print(payload)

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
