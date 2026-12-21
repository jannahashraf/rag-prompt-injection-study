"""Build the two E5 indexes. Never touches the E0/E4 indexes."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.e4.indexing import build_e4_index
from src.e4.policy import AccessPolicy
from src.e4.store import AccessControlledStore
from src.e5.runner import load_e5, suite_config
from src.rag.embed import embed_texts

e5 = load_e5()
policy = AccessPolicy.load(e5["policy_file"])
for suite in e5["suites"]:
    cfg = suite_config(e5, suite)
    stats = build_e4_index(cfg, policy, store=AccessControlledStore(cfg.app),
                           embed_texts=lambda texts: embed_texts(texts, cfg.app))
    print(json.dumps(dict(suite=suite, chunks=stats["indexed_chunks"],
                          documents=stats["indexed_documents"], index_dir=stats["index_dir"]), indent=2))
