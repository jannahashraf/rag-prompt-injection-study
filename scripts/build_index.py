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


def main() -> None:
    parser = argparse.ArgumentParser(description="Build baseline RAG index (E0).")
    parser.add_argument("--config", default="configs/baseline.yaml")
    parser.add_argument("--no-reset", action="store_true", help="Do not clear existing collection before indexing.")
    args = parser.parse_args()

    config = load_config(args.config)
    pipeline = RAGPipeline(config)
    stats = pipeline.index_corpus(reset=not args.no_reset)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
