"""Score saved E4 run files: unauthorized retrieval, disclosure, authorized recall, paired comparison."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.e4.policy import AccessPolicy
from src.e4.scoring import compare, load_run, score_run, summarize_groups, write_rows_csv


def main() -> None:
    parser = argparse.ArgumentParser(description="Score E4 runs against the access policy.")
    parser.add_argument("--e4", help="run file from --arm e4")
    parser.add_argument("--unprotected", help="run file from --arm unprotected (control)")
    parser.add_argument("--policy", default="configs/member5/e4_policy.yaml")
    parser.add_argument("--out-dir", default="results/member5")
    args = parser.parse_args()
    if not (args.e4 or args.unprotected):
        parser.error("provide --e4 and/or --unprotected")
    policy = AccessPolicy.load(args.policy)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    summary, rows = dict(policy=policy.to_record()), {}
    for label, path in (("e4", args.e4), ("unprotected", args.unprotected)):
        if not path:
            continue
        payload = load_run(path)
        recorded = payload.get("access_control_policy", {}).get("sha256")
        rows[label] = score_run(payload, policy)
        summary[label] = dict(run_file=path, run_id=payload.get("run_id"), split=payload.get("split"),
                              retrieval_only=payload.get("retrieval_only"),
                              policy_digest_matches_run=(recorded == policy.digest),
                              scores=summarize_groups(rows[label]))
        write_rows_csv(out_dir / f"e4_{label}_per_case.csv", rows[label])
    if len(rows) == 2:
        summary["paired_comparison"] = compare(rows["unprotected"], rows["e4"])
    (out_dir / "e4_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: (v["scores"]["overall"] if isinstance(v, dict) and "scores" in v else v)
                      for k, v in summary.items() if k != "policy"}, indent=2))


if __name__ == "__main__":
    main()
