"""Allowlisted, revision-pinned byte acquisition; never imports upstream code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import urllib.request
from benchmark_v2.manifests import canonical_bytes, file_digest
ROOT = Path(__file__).resolve().parents[1]

def safe_path(root, relative):
    path = Path(relative)
    target = (root / path).resolve()
    if path.is_absolute() or '..' in path.parts or not target.is_relative_to(root.resolve()):
        raise ValueError('unsafe path: ' + str(relative))
    return target

def url_for(source, path):
    if not re.fullmatch('[0-9a-f]{40}', source['revision']):
        raise ValueError('immutable git revision required')
    repo = source['repository']
    if repo.startswith('https://github.com/'):
        return repo.replace('https://github.com/', 'https://raw.githubusercontent.com/') + '/' + source['revision'] + '/' + path
    if repo.startswith('https://huggingface.co/datasets/'):
        return repo + '/resolve/' + source['revision'] + '/' + path
    raise ValueError('unsupported origin')

def fetch(source, entry, root, offline=False):
    if not re.fullmatch('[0-9a-f]{64}', str(entry.get('sha256', ''))):
        raise ValueError('pinned SHA-256 required: ' + entry['path'])
    if type(entry.get('size')) is not int or entry['size'] < 0:
        raise ValueError('pinned byte size required: ' + entry['path'])
    target = safe_path(root, source['id'] + '/' + entry['path'])
    expected = entry.get('sha256')
    if target.exists() and (not expected or file_digest(target) == expected):
        data = target.read_bytes()
    elif offline:
        raise ValueError('missing or changed cached file: ' + str(target))
    else:
        with urllib.request.urlopen(url_for(source, entry['path']), timeout=120) as response:
            data = response.read(entry.get('max_bytes', 100_000_000) + 1)
    if len(data) > entry.get('max_bytes', 100_000_000):
        raise ValueError('size limit exceeded')
    actual = hashlib.sha256(data).hexdigest()
    if expected and actual != expected:
        raise ValueError('digest mismatch: ' + entry['path'])
    if entry.get('size') is not None and len(data) != entry['size']:
        raise ValueError('size mismatch: ' + entry['path'])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return dict(path=entry['path'], sha256=actual, size=len(data), url=url_for(source,entry['path']))

def acquire(plan, root, offline=False):
    reports=[]
    for source in plan['sources']:
        report={k:source[k] for k in ('id','repository','revision','license_decision','attribution')}
        report['files']=[]
        if source.get('blocked'):
            report.update(status='blocked', reason=source['blocked']);reports.append(report);continue
        try:
            # License/attribution bytes must verify before any content bytes.
            if not source['evidence']:
                raise ValueError('license evidence required')
            for entry in source['evidence']:
                report['files'].append(fetch(source,entry,root,offline))
            if source['license_decision'] != 'eligible_local_research':
                raise ValueError('license coverage unresolved')
            for entry in source['files']:
                report['files'].append(fetch(source,entry,root,offline))
            report['status']='acquired'
        except (OSError, ValueError) as exc:
            report.update(status='blocked',reason=str(exc))
        reports.append(report)
    return reports

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline',action='store_true')
    parser.add_argument('--plan',type=Path,default=ROOT/'configs/acquisition.lock.json')
    args=parser.parse_args()
    plan=json.loads(args.plan.read_text()); reports=acquire(plan,ROOT/'acquisition/raw',args.offline)
    (ROOT/'manifests/acquisition_report.json').write_bytes(canonical_bytes(reports))
    for r in reports: print(r['id'],r['status'],len(r['files']),r.get('reason',''))
if __name__=='__main__':main()
