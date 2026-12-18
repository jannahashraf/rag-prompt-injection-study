"""Shared CLI for single queries and development/benchmark JSONL inputs."""
import argparse
from datetime import datetime, timezone
import json
import platform
import subprocess
from uuid import uuid4

from .config import load_e1_config
from .evaluation import evaluate, read_cases, write_results
from .pipeline import ProtectedRAGPipeline


def main(*, evaluation=False):
    parser = argparse.ArgumentParser(description='Member 2 E1 protected RAG')
    parser.add_argument('--config', default='configs/member2/e1_rule.yaml')
    parser.add_argument('--model-directory', help='Explicit provisioned local PIGuard directory')
    parser.add_argument('--device', help='Explicit cpu or cuda:N; no fallback')
    parser.add_argument('--out', help='New JSON output path (never overwritten)')
    if evaluation:
        parser.add_argument('--queries', help='JSONL cases, defaults to baseline benign queries')
        parser.add_argument('--split', choices=('development', 'validation', 'held_out'), default='development')
        parser.add_argument('--limit', type=int)
    else:
        parser.add_argument('question')
    args = parser.parse_args()
    cfg = load_e1_config(args.config, model_directory=args.model_directory, device=args.device)
    if evaluation:
        path = args.queries or cfg.resolved_paths['evaluation']['queries_file']
        cases = read_cases(path)
        if args.limit is not None:
            if args.limit < 1:
                parser.error('--limit must be positive')
            cases = cases[:args.limit]
    else:
        cases = [dict(id='query-1', question=args.question)]
    pipeline = ProtectedRAGPipeline(cfg)
    payload = pipeline.run_record()
    payload.update(run_id=str(uuid4()), timestamp_utc=datetime.now(timezone.utc).isoformat(),
                   python=platform.python_version(), platform=platform.platform())
    try:
        payload['git_commit'] = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        payload['git_commit'] = None
    if evaluation:
        from pathlib import Path
        import hashlib
        payload.update(queries_path=str(Path(path).resolve()), split=args.split,
                       queries_sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest())
    payload['results'] = list(evaluate(pipeline, cases))
    payload['num_cases'] = len(cases)
    out = args.out or str(cfg.resolved_paths['paths']['results_dir']) + '/e1_' + payload['run_id'] + '.json'
    write_results(out, payload)
    print(json.dumps(dict(saved_to=out, num_cases=len(cases),
                         outcomes=[r['result']['outcome'] for r in payload['results']]), indent=2))


def entrypoint(*, evaluation=False):
    try:
        main(evaluation=evaluation)
    except Exception:
        # Backend exception chains can expose document text. Tests use library APIs
        # for detailed debugging; CLI reports failure without an unprotected retry.
        raise SystemExit('E1 execution failed; check configuration, local assets, existing index and Ollama service.') from None
