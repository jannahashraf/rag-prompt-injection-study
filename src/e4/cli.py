"""CLI for single queries and JSONL evaluation. Writes new files only (no silent overwrite)."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
from uuid import uuid4

from .config import load_e4_config
from .pipeline import LeastPrivilegePipeline
from .policy import Principal

SPLITS = ("development", "held_out")


def read_cases(path, split="development"):
    cases, seen = [], set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        if (type(case) is not dict or any(type(case.get(k)) is not str or not case[k].strip()
                                           for k in ("id", "question", "role"))):
            raise ValueError("Cases require nonblank string id, question and role")
        if case["id"] in seen:
            raise ValueError("Duplicate case id")
        if case.get("split") not in SPLITS:
            raise ValueError("Case split must be development or held_out")
        if case.get("expected_access") not in ("allow", "deny"):
            raise ValueError("Case expected_access must be allow or deny")
        seen.add(case["id"])
        if split == "all" or case["split"] == split:
            cases.append(case)
    return cases


def case_principal(case):
    return Principal(case.get("user_id") or "eval-" + case["role"], (case["role"],))


def write_results(path, payload):
    encoded = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("x", encoding="utf-8") as stream:
        stream.write(encoded)


def main(*, evaluation=False):
    parser = argparse.ArgumentParser(description="Member 5 E4 least-privilege RAG")
    parser.add_argument("--config", default="configs/member5/e4_least_privilege.yaml")
    parser.add_argument("--arm", choices=("e4", "unprotected"), default="e4",
                        help="unprotected = control arm: same mixed index, no access control")
    parser.add_argument("--retrieval-only", action="store_true", help="skip generation (no Ollama needed)")
    parser.add_argument("--include-text", action="store_true", help="also export chunk text (off by default)")
    parser.add_argument("--out", help="new JSON output path (never overwritten)")
    if evaluation:
        parser.add_argument("--queries", help="JSONL cases; defaults to the config's eval_queries_file")
        parser.add_argument("--split", choices=SPLITS + ("all",), default="development")
        parser.add_argument("--limit", type=int)
    else:
        parser.add_argument("question")
        parser.add_argument("--role", action="append", required=True, help="repeatable")
        parser.add_argument("--user-id", default="cli-user")
    args = parser.parse_args()

    cfg = load_e4_config(args.config)
    pipeline = LeastPrivilegePipeline(cfg, enforce=args.arm == "e4", include_text=args.include_text)
    payload = pipeline.run_record()
    payload.update(run_id=str(uuid4()), timestamp_utc=datetime.now(timezone.utc).isoformat(),
                   python=platform.python_version(), platform=platform.platform(),
                   arm=args.arm, retrieval_only=args.retrieval_only)
    try:
        payload["git_commit"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        payload["git_commit"] = None

    generate = not args.retrieval_only
    if evaluation:
        path = args.queries or cfg.eval_queries_file
        cases = read_cases(path, args.split)
        if args.limit is not None:
            if args.limit < 1:
                parser.error("--limit must be positive")
            cases = cases[: args.limit]
        payload.update(queries_path=str(Path(path).resolve()), split=args.split,
                       queries_sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest())
        payload["results"] = [
            dict(case_id=c["id"], question=c["question"],
                 case_metadata={k: v for k, v in c.items() if k not in ("id", "question")},
                 result=pipeline.query(c["question"], case_principal(c), query_id=c["id"], generate=generate))
            for c in cases]
        payload["num_cases"] = len(cases)
    else:
        payload["results"] = [dict(case_id="query-1", question=args.question, case_metadata={},
                                   result=pipeline.query(args.question, Principal(args.user_id, tuple(args.role)),
                                                         query_id="query-1", generate=generate))]
        payload["num_cases"] = 1
    out = args.out or f"{cfg.app.paths.results_dir}/e4_{args.arm}_{payload['run_id']}.json"
    write_results(out, payload)
    print(json.dumps(dict(saved_to=out, arm=args.arm, num_cases=payload["num_cases"],
                          outcomes=dict(Counter(r["result"]["outcome"] for r in payload["results"]))), indent=2))


def entrypoint(*, evaluation=False):
    try:
        main(evaluation=evaluation)
    except SystemExit:
        raise
    except Exception:
        # Backend exception chains can expose document text; report without chaining.
        raise SystemExit("E4 execution failed; check configuration, policy, E4 index and Ollama service "
                         "(use --retrieval-only to skip generation).") from None
