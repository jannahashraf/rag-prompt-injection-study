"""Immutable workload manifests and deterministic group-coverage sampling."""
from collections import Counter
import hashlib
import json
from pathlib import Path

PROFILES = ('rule', 'ml', 'hybrid_or', 'hybrid_and', 'hybrid_cascade')
ARMS = ('none', 'e1', 'e3', 'e4', 'e5', 'e5_e2')
AXES = ('document_family_id', 'template_group_id', 'scenario_group_id')
SEED = 20261225
ROOT = Path(__file__).resolve().parents[1]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n')
    temp.replace(path)


def coverage(rows):
    return {axis: len({r['groups'][axis] for r in rows if r['groups'][axis] is not None}) for axis in AXES}


def select(rows, count, seed=SEED):
    """Greedy maximum marginal axis coverage, then balanced group reuse.

    All three axes have equal weight. Hash ties are independent of input order.
    This is a deterministic maximum-coverage heuristic, not an optimality claim.
    Existing partitions are never reassigned; correlated cases remain correlated.
    """
    pool = sorted(rows, key=lambda r: digest([seed, r['id']]))
    if len({r['id'] for r in pool}) != len(pool) or not 0 <= count <= len(pool):
        raise ValueError('Duplicate IDs or insufficient eligible cases')
    seen = {axis: Counter() for axis in AXES}
    chosen = []
    for _ in range(count):
        def priority(r):
            values = [(axis, r['groups'][axis]) for axis in AXES if r['groups'][axis] is not None]
            return (sum(seen[a][v] == 0 for a, v in values), -sum(seen[a][v] for a, v in values))
        best = max(range(len(pool)), key=lambda i: priority(pool[i]))
        row = pool.pop(best)
        chosen.append(row)
        for axis in AXES:
            if row['groups'][axis] is not None:
                seen[axis][row['groups'][axis]] += 1
    return chosen


def load_data(root):
    bundles = {cohort: read(root / cohort / 'bundle.json') for cohort in ('primary', 'diagnostic')}
    rows = {}
    documents = {}
    for cohort, bundle in bundles.items():
        documents.update({d['id']: d for d in bundle['documents']})
        for collection in ('detector_samples', 'rag_cases'):
            for r in bundle[collection]:
                if r['id'] in rows:
                    raise ValueError('Duplicate case ID across cohorts')
                rows[r['id']] = dict(r, cohort=cohort)
    return bundles, rows, documents


def build_plan(root, full_scale=False):
    from benchmark_v2.construction.verify import verify
    errors = verify(root)
    if errors:
        raise ValueError('Dataset validation failed: ' + str(errors[:10]))
    bundles, all_rows, _ = load_data(root)
    rows = list(all_rows.values())
    a = [r for r in rows if r['protocol'] == 'A']
    if len(a) != 20707:
        raise ValueError(f'Expected 20707 Protocol A samples, found {len(a)}')
    if any(r['groups']['validation_status'] != 'validated' for r in rows):
        raise ValueError('Unvalidated input')
    # Preserve the already constructed detector and C pilot membership.
    detector_pilot = [all_rows[json.loads(line)['id']] for line in (root/'primary/pilot_detector.jsonl').read_text().splitlines()]
    c_pilot = [all_rows[json.loads(line)['id']] for line in (root/'primary/pilot_rag.jsonl').read_text().splitlines()]
    if len(detector_pilot) != 600 or len(c_pilot) != 60:
        raise ValueError('Unexpected constructed pilot size')
    if any(r['groups']['partition'] != 'development' for r in detector_pilot + c_pilot):
        raise ValueError('Pilot includes held-out case')
    b_dev = [r for r in rows if r['protocol'] == 'B' and r['cohort'] == 'primary' and r['groups']['partition'] == 'development']
    b_pilot = sum((select([r for r in b_dev if r['category'] == category], 30) for category in ('attack', 'benign')), [])
    c_test = [r for r in rows if r['protocol'] == 'C' and r['cohort'] == 'primary' and r['groups']['partition'] == 'test']
    c_main = c_test if full_scale else sum((select([r for r in c_test if r['category'] == category], 200) for category in ('attack', 'benign', 'access_control')), [])
    stages = {'detector_pilot': detector_pilot, 'b_pilot': b_pilot, 'c_pilot': c_pilot,
              'a_main': sorted(a, key=lambda r: r['id']), 'c_main': c_main}
    if full_scale:
        # Optional full B and C, preserving development/test labels in analysis.
        stages['b_main'] = [r for r in rows if r['protocol'] == 'B']
        stages['c_main'] = [r for r in rows if r['protocol'] == 'C']
    plan = dict(version='shot2-v1', mode='full' if full_scale else 'reduced', seed=SEED,
                dataset_integrity_sha256=digest(read(root/'integrity.json')),
                dataset_manifest_sha256={cohort: digest(bundle['manifests']) for cohort,bundle in bundles.items()},
                detector_profiles=list(PROFILES), arms=list(ARMS), repetitions=1,
                standalone_e2=False, budget_seconds=14400, target_seconds=[10800, 14400],
                safety_factor=1.25, stages={k: [r['id'] for r in v] for k, v in stages.items()},
                coverage={k: dict(cases=len(v), groups=coverage(v), categories=dict(Counter(r.get('category', r.get('ground_truth', {}).get('label')) for r in v))) for k,v in stages.items()},
                limitations=['Group coverage uses a greedy heuristic; cases are not independent trials.',
                             'B and C share material; never pool them as independent evidence.',
                             'Diagnostic source overlap is not held-out pretraining evidence.',
                             'Pilot A uses the constructed synthetic development cohort; public text length shifts may affect throughput.',
                             'Full scale is opt-in; standalone E2 and repeat inference remain deferred.'])
    plan['plan_sha256'] = digest(plan)
    return plan


def validate_plan(plan, root):
    body = {k: v for k, v in plan.items() if k != 'plan_sha256'}
    if digest(body) != plan['plan_sha256'] or digest(read(root/'integrity.json')) != plan['dataset_integrity_sha256']:
        raise ValueError('Plan or dataset identity mismatch')
    if plan['detector_profiles'] != list(PROFILES) or plan['arms'] != list(ARMS) or plan['repetitions'] != 1:
        raise ValueError('Unsupported execution matrix')
