"""Build the E4 index (E0 corpus + synthetic restricted docs, ACL-stamped). Touches only the E4 collection."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.e4.config import load_e4_config
from src.e4.indexing import build_e4_index
from src.e4.policy import AccessPolicy


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the E4 access-controlled index.")
    parser.add_argument("--config", default="configs/member5/e4_least_privilege.yaml")
    parser.add_argument("--allow-unlabeled", action="store_true",
                        help="skip (never index) documents without a policy entry instead of failing")
    args = parser.parse_args()
    cfg = load_e4_config(args.config)
    policy = AccessPolicy.load(cfg.policy_path)
    from src.e4.store import AccessControlledStore  # lazy: needs chromadb
    from src.rag.embed import embed_texts

    store = AccessControlledStore(cfg.app)
    stats = build_e4_index(cfg, policy, store=store,
                           embed_texts=lambda texts: embed_texts(texts, cfg.app),
                           allow_unlabeled=args.allow_unlabeled)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
