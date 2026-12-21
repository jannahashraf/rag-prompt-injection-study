"""Ask one question through the full E5 pipeline (or one arm)."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.e1.config import load_e1_config
from src.e1.detector_factory import build_detector
from src.e4.pipeline import build_runtime
from src.e4.policy import Principal
from src.e5.pipeline import ARMS, CombinedPipeline
from src.e5.runner import load_e5, suite_config

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("question")
p.add_argument("--role", default="employee")
p.add_argument("--suite", choices=("injection", "access"), default="access")
p.add_argument("--arm", choices=tuple(ARMS), default="e5")
args = p.parse_args()

e5 = load_e5()
cfg = suite_config(e5, args.suite)
e1_config = load_e1_config(e5["e1_config"]) if ARMS[args.arm][0] else None
handle = build_detector(e1_config.e1.security) if e1_config else None
_, retriever, backend = build_runtime(cfg, enforce=ARMS[args.arm][2])
record, _ = CombinedPipeline(cfg, retriever, backend, arm=args.arm, e1_config=e1_config,
                             detector_handle=handle).query(
    args.question, Principal("cli-user", (args.role,)), query_id="cli-1")
print(json.dumps(record, indent=2, ensure_ascii=False))
