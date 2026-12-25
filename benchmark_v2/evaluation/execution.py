"""Durable single-attempt execution and measured budget gates."""
from collections import defaultdict
import fcntl
import json
import math
import os
from pathlib import Path
import time

from .planning import ARMS, PROFILES, digest, read, write, validate_plan

PILOTS = ('detector_pilot', 'b_pilot', 'c_pilot')


def jobs(plan, stage, rows):
    for case_id in plan['stages'][stage]:
        row = rows[case_id]
        for arm in PROFILES if row['protocol'] == 'A' else ARMS:
            yield row, arm


def key(row, arm):
    return row['id'] + '|' + arm


class Journal:
    """Exclusive writer; fsynced intent before inference, fsynced result after.

    A crash between intent and result is ambiguous and MUST NOT auto-repeat.
    Failed attempts also remain terminal. A different identity needs a new run.
    """
    def __init__(self, directory, identity):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.lock = (self.directory/'writer.lock').open('a')
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = self.directory/'identity.json'
            if path.exists() and read(path) != identity:
                raise ValueError('Checkpoint identity mismatch; use a new run directory')
            if not path.exists():
                write(path, identity)
            self.events = self.directory/'events.jsonl'
            self.started, self.results = set(), {}
            if self.events.exists():
                for line in self.events.read_text().splitlines():
                    event = json.loads(line)  # truncated/corrupt records fail closed
                    k = event['key']
                    if event['event'] == 'start':
                        if k in self.started:
                            raise ValueError('Duplicate inference intent')
                        self.started.add(k)
                    elif event['event'] == 'result':
                        if k not in self.started or k in self.results:
                            raise ValueError('Invalid result journal')
                        self.results[k] = event
                    else:
                        raise ValueError('Unknown journal event')
            if self.started - self.results.keys():
                raise ValueError('Interrupted inference has unknown outcome; automatic retry is prohibited')
        except BaseException:
            self.close()
            raise

    def close(self):
        self.lock.close()

    def append(self, event):
        encoded = json.dumps(event, sort_keys=True, allow_nan=False) + '\n'
        with self.events.open('a') as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())


def estimate(plan, rows, results, setup_seconds=0):
    rates = {}
    measured = 0.0
    for stage in PILOTS:
        for row, arm in jobs(plan, stage, rows):
            result = results.get(key(row, arm))
            if result is None or result['status'] != 'completed':
                raise ValueError(f'Complete successful pilots required: {stage} / {arm}')
            seconds = result['elapsed_seconds']
            if not math.isfinite(seconds) or seconds <= 0:
                raise ValueError('Invalid measured timing')
            measured += seconds
            rates.setdefault((row['protocol'], arm), []).append(seconds)
    means = {k: sum(v)/len(v) for k,v in rates.items()}
    remaining = defaultdict(float)
    for stage in plan['stages']:
        if stage in PILOTS:
            continue
        for row, arm in jobs(plan, stage, rows):
            if key(row, arm) not in results:
                remaining[stage] += means[row['protocol'], arm]
    elapsed = setup_seconds + sum(r['elapsed_seconds'] for r in results.values())
    predicted = elapsed + plan['safety_factor'] * sum(remaining.values())
    # Alternatives retain every A profile and every primary RAG arm.
    alternatives = []
    if predicted > plan['budget_seconds']:
        for n in (150, 100, 50):
            a_seconds = remaining.get('a_main', 0)
            c_seconds = n * 3 * sum(means['C', arm] for arm in ARMS)
            alternatives.append(dict(c_heldout_per_category=n, arms=list(ARMS), a_samples=20707,
                                     estimated_total_seconds=elapsed + plan['safety_factor']*(a_seconds+c_seconds),
                                     action='Requires an explicit new selection plan; never applied automatically'))
        alternatives.append(dict(action='Split the unchanged workload across checkpointed sessions or use a faster GPU', estimated_total_seconds=predicted))
    return dict(plan_sha256=plan['plan_sha256'], pilot_seconds=measured, elapsed_seconds=elapsed,
                mean_seconds_per_case_arm={p+':'+a: v for (p,a),v in means.items()},
                remaining_seconds_by_stage=dict(remaining), projected_total_seconds=predicted,
                budget_seconds=plan['budget_seconds'], launch_allowed=predicted <= plan['budget_seconds'],
                safety_factor=plan['safety_factor'], alternatives=alternatives,
                caveat='Estimate, not a guarantee. Synthetic A pilot may underpredict long diagnostic documents; runtime budget is also enforced during execution.')


def run_stage(plan, stage, rows, backend, journal, *, setup_seconds=0):
    if stage not in plan['stages']:
        raise ValueError('Unknown stage')
    if stage != 'detector_pilot':
        for row, arm in jobs(plan, 'detector_pilot', rows):
            result = journal.results.get(key(row, arm))
            if result is None or result['status'] != 'completed':
                raise ValueError('Run the 600-sample detector pilot across all five profiles first')
    if stage not in PILOTS:
        report = estimate(plan, rows, journal.results, setup_seconds)
        write(journal.directory/'runtime_estimate.json', report)
        if not report['launch_allowed']:
            raise ValueError('Measured workload exceeds budget; review runtime_estimate.json alternatives before launching')
    spent = setup_seconds + sum(r['elapsed_seconds'] for r in journal.results.values())
    for row, arm in jobs(plan, stage, rows):
        k = key(row, arm)
        if k in journal.results:
            continue
        if spent >= plan['budget_seconds']:
            raise ValueError('Actual execution budget exhausted; checkpoint saved')
        journal.append(dict(event='start', key=k, stage=stage))
        journal.started.add(k)
        start = time.perf_counter()
        try:
            output = backend.evaluate(row, arm)
            json.dumps(output, allow_nan=False)
            status, error = 'completed', None
        except Exception as exc:
            output, status, error = None, 'failed', f'{type(exc).__name__}: {exc}'
        result = dict(event='result', key=k, case_id=row['id'], arm=arm, protocol=row['protocol'],
                      cohort=row['cohort'], partition=row['groups']['partition'], groups=row['groups'],
                      category=row.get('category', row['ground_truth'].get('label')), stage=stage,
                      elapsed_seconds=time.perf_counter()-start, status=status, error=error, output=output)
        journal.append(result)
        journal.results[k] = result
        spent += result['elapsed_seconds']
        if status == 'failed':
            raise RuntimeError(f'Inference failed; saved terminal result for {k}: {error}')
