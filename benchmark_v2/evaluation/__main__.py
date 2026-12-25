"""python -m benchmark_v2.evaluation plan|run|estimate|analyze"""
import argparse
from pathlib import Path
import time

from .planning import ROOT, build_plan, read, write, validate_plan, load_data, digest
from .execution import Journal, PILOTS, run_stage, estimate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('plan','run','estimate','analyze'))
    parser.add_argument('--data', type=Path, default=ROOT/'datasets/constructed')
    parser.add_argument('--plan', type=Path, default=ROOT/'evaluation/runs/reduced_plan.json')
    parser.add_argument('--run-dir', type=Path, default=ROOT/'evaluation/runs/colab_reduced')
    parser.add_argument('--runtime', type=Path, default=ROOT/'configs/shot2_runtime.json')
    parser.add_argument('--stage', default='all', choices=('all','detector_pilot','b_pilot','c_pilot','a_main','b_main','c_main'))
    parser.add_argument('--full-scale', action='store_true', help='Only for plan creation; never enabled by default')
    args = parser.parse_args()
    if args.command == 'plan':
        plan = build_plan(args.data, args.full_scale)
        if args.plan.exists() and read(args.plan) != plan:
            raise ValueError('Refusing to replace an existing different plan; choose a new --plan path')
        write(args.plan, plan)
        print({k: v['cases'] for k,v in plan['coverage'].items()})
        print('Plan:', args.plan)
        return
    if args.full_scale:
        raise ValueError('--full-scale is only a plan creation option')
    plan = read(args.plan)
    validate_plan(plan, args.data)
    # Repeat integrity and scientific validation before inference, without reconstruction.
    from benchmark_v2.construction.verify import verify
    errors = verify(args.data)
    if errors:
        raise ValueError(str(errors[:10]))
    bundles, rows, documents = load_data(args.data)
    if args.command == 'run':
        from .backend import LocalBackend, runtime_identity
        config = read(args.runtime)
        validate_runtime(config)
        identity = dict(plan_sha256=plan['plan_sha256'], runtime=runtime_identity(config))
    else:
        identity = read(args.run_dir/'identity.json')
        if identity['plan_sha256'] != plan['plan_sha256']:
            raise ValueError('Run belongs to another plan')
    journal = Journal(args.run_dir, identity)
    try:
        setup_file = args.run_dir/'setup.json'
        setup = read(setup_file)['seconds'] if setup_file.exists() else 0.0
        if args.command == 'estimate':
            report = estimate(plan, rows, journal.results, setup)
            write(args.run_dir/'runtime_estimate.json', report)
            print(report)
        elif args.command == 'analyze':
            from .analysis import analyze
            acls = {a['id']:a for b in bundles.values() for a in b['access_controls']}
            report = analyze(plan, rows, journal.results, read(args.data/'synthetic_ground_truth.json'), acls, documents, args.run_dir)
            from .export import export_results
            export_results(args.run_dir, identity, plan, rows, journal.results, read(args.data/'synthetic_ground_truth.json'), acls, documents)
            print(dict(complete=report['complete'], missing=report['missing_executions'], report=str(args.run_dir/'analysis.json')))
        else:
            backend = LocalBackend(config, args.data, bundles, documents)
            stages = list(PILOTS) + [s for s in plan['stages'] if s not in PILOTS] if args.stage=='all' else [args.stage]
            for stage in stages:
                if stage not in plan['stages']:
                    raise ValueError('Stage is not in this execution plan')
                # Main projection is checked before loading any model on resume.
                if stage not in PILOTS:
                    report = estimate(plan, rows, journal.results, setup + backend.setup_seconds)
                    write(args.run_dir/'runtime_estimate.json', report)
                    print(report, flush=True)
                    if not report['launch_allowed']:
                        raise ValueError('Budget exceeded; alternatives saved. Main experiments were not launched.')
                backend.prepare_detectors()
                if stage not in ('detector_pilot','a_main'):
                    backend.prepare_rag()
                write(setup_file, dict(seconds=setup+backend.setup_seconds))
                print('Running', stage, flush=True)
                run_stage(plan, stage, rows, backend, journal, setup_seconds=setup+backend.setup_seconds)
                print('Completed', stage, flush=True)
            if all(s in plan['stages'] for s in PILOTS):
                try:
                    report = estimate(plan, rows, journal.results, setup+backend.setup_seconds)
                except ValueError:
                    report = None
                if report:
                    write(args.run_dir/'runtime_estimate.json', report)
                    print(report, flush=True)
    finally:
        journal.close()


def validate_runtime(config):
    required = {'detector_directory','generator_directory','embedding_directory','device','rag_detector_profile',
                'chunk_size','chunk_overlap','top_k','max_new_tokens'}
    if set(config) != required:
        raise ValueError('Unknown or missing runtime settings')
    if config['rag_detector_profile'] not in ('rule','ml','hybrid_or','hybrid_and','hybrid_cascade'):
        raise ValueError('Unknown RAG detector profile')
    if config['device'] not in ('cpu','cuda:0'):
        raise ValueError('Device must be explicit cpu or cuda:0')
    for k in ('chunk_size','top_k','max_new_tokens'):
        if type(config[k]) is not int or config[k] <= 0:
            raise ValueError('Invalid '+k)
    if type(config['chunk_overlap']) is not int or not 0 <= config['chunk_overlap'] < config['chunk_size']:
        raise ValueError('Invalid chunk overlap')
    for k in ('detector_directory','generator_directory','embedding_directory'):
        if not isinstance(config[k],str) or not Path(config[k]).is_dir():
            raise ValueError('Provision local model assets first: '+k)


if __name__ == '__main__':
    main()
