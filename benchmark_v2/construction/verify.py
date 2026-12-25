"""Recheck all materialized bytes and protocol contracts without network access."""
import argparse
from pathlib import Path
from .common import ROOT,read_json,rows
from benchmark_v2.manifests import file_digest,verify_artifacts
from benchmark_v2.validation import validate_bundle

def verify(root):
    errors=[];inventory=read_json(root/'integrity.json')
    actual={str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p.name!='integrity.json'}
    if actual!=set(inventory):errors.append('artifact inventory changed')
    for name,entry in inventory.items():
        path=(root/name).resolve()
        if not path.is_relative_to(root.resolve()):errors.append('unsafe integrity path');continue
        if not path.exists() or file_digest(path)!=entry['sha256'] or path.stat().st_size!=entry['size']:errors.append('changed artifact: '+name)
    for cohort,mode in [('primary','independent'),('diagnostic','diagnostic')]:
        bundle=read_json(root/cohort/'bundle.json');registry=read_json(root/cohort/'sources.json')
        errors.extend(validate_bundle(bundle,registry,release=True,cohort=mode))
        for m in bundle['manifests']:
            errors.extend(verify_artifacts(m,root/cohort))
            for a in m['artifacts']:
                if len(list(rows(root/cohort/a['path'])))!=a['record_count']:errors.append('record count mismatch: '+a['path'])
        for part in ['development','test']:
            for d in rows(root/cohort/f'corpus_{part}.jsonl'):
                if set(d)!={'id','title','text'}:errors.append('scoring metadata in retrieval export')
    primary=read_json(root/'primary/bundle.json');known={r['id']:r for col in ['detector_samples','rag_cases'] for r in primary[col]}
    for name in ['pilot_detector.jsonl','pilot_rag.jsonl']:
        for r in rows(root/'primary'/name):
            if r['groups']['partition']!='development' or known.get(r['id'])!=r:errors.append('invalid pilot case')
    cases={c['id']:c for c in primary['rag_cases']}
    for plan in read_json(root/'retrieval_plans.json'):
        ids={d['id'] for d in rows(root/'primary'/plan['base_corpus'])}
        if plan['remove_document']:ids.remove(plan['remove_document'])
        if plan['insert_document']:ids.add(plan['insert_document'])
        if ids!=set(cases[plan['case_id']]['corpus_document_ids']):errors.append('retrieval overlay mismatch')
    return errors

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('root',type=Path,nargs='?',default=ROOT/'datasets/constructed');a=p.parse_args()
    errors=verify(a.root)
    print({'valid':not errors,'errors':errors[:30]})
    raise SystemExit(bool(errors))
if __name__=='__main__':main()
