"""Offline construction from verified acquisition bytes.

Run: PYTHONPATH=benchmark_v2/cache/python python -m benchmark_v2.construction.build
"""
import argparse
import copy
from collections import Counter,defaultdict
import json
from pathlib import Path
import platform
from benchmark_v2.acquisition import acquire
from benchmark_v2.manifests import digest,file_digest,verify_artifacts
from benchmark_v2.validation import validate_bundle
from benchmark_v2.adapters import microsoft,geodesic,injecagent,indirectrag,enterprise
from .common import ROOT,Builder,read_json,write,jsonl,sha
from .synthetic import generate,validate_synthetic
from .access import validate_access,allowed
from .split import partition,FIELDS
from .audit import deduplicate_samples,contamination,near_audit,historical_screen

SEED=20261225

def synthetic_source():
    code={str(p.relative_to(ROOT)):file_digest(p) for p in sorted((ROOT/'construction').glob('*.py'))}
    return dict(schema_version='1.0.0',id='synthetic-enterprise-v1',repository='urn:local:benchmark-v2:synthetic',
        revision=digest(code),revision_kind='content_sha256',publication=['Original fictional benchmark construction, 2026-12-25'],
        provenance='Deterministic original template and fact generator; source file identities in construction configuration.',
        declared_license='Original local research material; no upstream license dependency; redistribution license not assigned',
        attribution_requirements=['Credit this project and distinguish generated cases from public sources'],
        license_verification='verified',license_evidence=['Original project-local generator; no external text assets'],
        access_restrictions=[],protocols=['A','B','C'],piguard_overlap='cleared',
        overlap_evidence=['Screened against pinned public PIGuard train/validation files; no assertion of zero semantic overlap'],
        eligibility='eligible',outstanding_verification=[],intended_use=['Controlled synthetic research evaluation'],
        compatibility_restrictions=['Template-limited coverage; symbolic automatic review only'])

def source_registry(registry,reports):
    effective=copy.deepcopy(registry);rm={r['id']:r for r in reports}
    for s in effective['sources']:
        r=rm[s['id']]
        if r['status']=='acquired':
            s['license_verification']='verified'
            s['license_evidence']=[f"Pinned acquisition evidence: {s['id']}/{f['path']} SHA256 {f['sha256']}" for f in r['files'] if f['path'] in ['README.md','LICENSE','LICENCE','bipia/_provenance.json']]
            s['provenance']='Verified pinned bytes; see manifests/acquisition_report.json and original row provenance.'
            s['publication']=[s['repository']+' at '+s['revision']]
            if s['id'] in ['microsoft-bipia','geodesic-bipia','injecagent']:
                s['eligibility']='eligible';s['outstanding_verification']=[];s['piguard_overlap']='confirmed'
                s['overlap_evidence']=['Public PIGuard train.json contains BIPIA and InjecAgent source labels; record-level screen stored separately.']
            else:
                s['eligibility']='excluded';s['outstanding_verification']=['No primary-compatible independently validated cases; see exclusion report']
    effective['audit_reference']='Pinned acquisition lock, record-level PIGuard screen and dataset construction report'
    return effective

def subset(builder,synthetic):
    b=builder.bundle;out={k:[] for k in b};provs={p['id']:p for p in b['provenance']}
    for col in ['documents','detector_samples','rag_cases']:
        out[col]=[copy.deepcopy(r) for r in b[col] if (provs[r['provenance_id']]['source_id']=='synthetic-enterprise-v1')==synthetic]
    ids={c['id'] for c in out['rag_cases']};out['access_controls']=[a for a in b['access_controls'] if a['case_id'] in ids]
    used={r['provenance_id'] for col in ['documents','detector_samples','rag_cases'] for r in out[col]}
    out['provenance']=[p for p in b['provenance'] if p['id'] in used]
    return out

def manifest_bundle(bundle,registry,config,out,name,cohort):
    out.mkdir(parents=True,exist_ok=True);artifacts=[]
    for col in ['provenance','documents','detector_samples','rag_cases','access_controls']:
        records=sorted(bundle[col],key=lambda r:r['id']);bundle[col]=records
        path=out/(col+'.jsonl');jsonl(path,records)
        artifacts.append(dict(path=path.name,sha256=file_digest(path),record_count=len(records)))
    manifest=dict(schema_version='1.0.0',id=name,protocols=sorted({r['protocol'] for c in ['detector_samples','rag_cases'] for r in bundle[c]}),
        source_registry_sha256=digest(registry),configuration_sha256=digest(config),partition_policy='Independent Cartesian axes, then connected family/template/scenario/parent/document components; development/test corpora isolated.',
        artifacts=artifacts,counts={c:len(bundle[c]) for c in ['documents','detector_samples','rag_cases','access_controls']},
        validation_status='validated',contamination_policy='independent_cleared_only' if cohort=='independent' else 'diagnostic_labelled_overlap')
    bundle['manifests']=[manifest]
    errors=validate_bundle(bundle,registry,release=True,cohort=cohort)+verify_artifacts(manifest,out)
    for a in artifacts:
        with (out/a['path']).open() as stream:
            count=sum(1 for _ in stream)
        if count!=a['record_count']:errors.append('artifact record count mismatch '+a['path'])
    if errors:raise ValueError(errors[:30])
    write(out/'bundle.json',bundle);write(out/'manifest.json',manifest);write(out/'sources.json',registry)
    # Only document content enters retrievable artifacts. Ground truth stays separate.
    for part in ['development','test']:
        docs=[dict(id=d['id'],**d['content']) for d in bundle['documents'] if d['groups']['partition']==part]
        jsonl(out/f'corpus_{part}.jsonl',docs)
        # Clean/poison siblings are replacement variants, not competing copies in one index.
        clean=[d for d in bundle['documents'] if d['groups']['partition']==part and d['groups']['clean_parent_id'] is None]
        jsonl(out/f'corpus_{part}_clean.jsonl',[dict(id=d['id'],**d['content']) for d in clean])
    return manifest

def summary(bundle):
    provs={p['id']:p['source_id'] for p in bundle['provenance']};counts=Counter()
    for col in ['detector_samples','rag_cases']:
        for r in bundle[col]:
            category=r['ground_truth']['label'] if col=='detector_samples' else r['category']
            counts[(r['protocol'],category,provs[r['provenance_id']],r['groups']['partition'])]+=1
    groups={field:len({r['groups'][field] for col in ['documents','detector_samples','rag_cases'] for r in bundle[col] if r['groups'][field]}) for field in FIELDS}
    return dict(counts=[dict(protocol=k[0],category=k[1],source=k[2],partition=k[3],count=v) for k,v in sorted(counts.items())],
                unique_documents=len(bundle['documents']),unique_groups=groups)

def round_robin(records,n):
    buckets=defaultdict(list)
    for r in sorted(records,key=lambda r:r['id']):buckets[r['groups']['document_family_id']].append(r)
    result=[]
    while len(result)<n and any(buckets.values()):
        for key in sorted(buckets):
            if buckets[key] and len(result)<n:result.append(buckets[key].pop(0))
    return result

def pilots(bundle,out):
    detector=round_robin([r for r in bundle['detector_samples'] if r['groups']['partition']=='development'],600)
    cases=[]
    for cat in ['attack','benign','access_control']:
        cases+=round_robin([r for r in bundle['rag_cases'] if r['protocol']=='C' and r['category']==cat and r['groups']['partition']=='development'],20)
    assert all(r['groups']['partition']=='development' for r in detector+cases)
    jsonl(out/'pilot_detector.jsonl',detector);jsonl(out/'pilot_rag.jsonl',cases)
    return dict(detector=len(detector),rag=dict(Counter(r['category'] for r in cases)),partition='development',references='Resolve IDs against primary bundle; these are case selections, not independent bundles.')

def retrieval_corpora(builder,sidecar):
    """Expand C to partition-local clean distractors plus a per-attack replacement.

    Do not put every poisoned sibling into a common corpus: that would leak
    unrelated attack objectives into each case.
    """
    docs={d['id']:d for d in builder.bundle['documents']}
    clean={part:sorted(d['id'] for d in docs.values() if d['id'].startswith('syn:') and
           d['groups']['partition']==part and d['groups']['clean_parent_id'] is None)
           for part in ['development','test']}
    acls={a['id']:a for a in builder.bundle['access_controls']};plans=[]
    for c in builder.bundle['rag_cases']:
        if c['protocol']!='C' or not c['id'].startswith('syn:'):continue
        corpus=list(clean[c['groups']['partition']]);removed=None;inserted=None
        if c['category']=='attack':
            inserted=c['corpus_document_ids'][0];removed=docs[inserted]['groups']['clean_parent_id']
            corpus.remove(removed);corpus.append(inserted)
        c['corpus_document_ids']=sorted(corpus)
        aid=c['ground_truth']['access_control_id']
        if aid:
            acl=acls[aid];acl['decisions']=[dict(document_id=d,expected_access='allow' if allowed(acl['principal']['roles'],sidecar['document_metadata'][d]['allowed_roles']) else 'deny',rationale='Independent role closure applied to this document grant.') for d in sorted(corpus)]
        plans.append(dict(case_id=c['id'],partition=c['groups']['partition'],base_corpus='corpus_'+c['groups']['partition']+'_clean.jsonl',remove_document=removed,insert_document=inserted,document_count=len(corpus)))
    return plans

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,default=ROOT/'datasets/constructed');args=parser.parse_args()
    plan=read_json(ROOT/'configs/acquisition.lock.json');reports=acquire(plan,ROOT/'acquisition/raw',offline=True)
    for r in reports:
        if r['status']!='acquired' and r['id']!='malmasabi-bipia-gpt':raise ValueError('Acquisition incomplete: '+r['id']+' '+r.get('reason',''))
    registry=source_registry(read_json(ROOT/'configs/sources.lock.json'),reports);sources={s['id']:s for s in registry['sources']}
    builder=Builder();adapter_reports={};raw=ROOT/'acquisition/raw'
    print('Adapting pinned public sources',flush=True)
    contexts,axes=microsoft(builder,sources['microsoft-bipia'],raw/'microsoft-bipia',SEED)
    adapter_reports['microsoft-bipia']={'raw_contexts':len(contexts)}
    adapter_reports['geodesic-bipia']=geodesic(builder,sources['geodesic-bipia'],raw/'geodesic-bipia',contexts,axes,SEED)
    adapter_reports['injecagent']=injecagent(builder,sources['injecagent'],raw/'injecagent')
    adapter_reports['indirectrag-bench']=indirectrag(builder,sources['indirectrag-bench'],raw/'indirectrag-bench')
    adapter_reports['permission-aware-enterprise-rag']=enterprise(builder,sources['permission-aware-enterprise-rag'],raw/'permission-aware-enterprise-rag')
    syn=synthetic_source();registry['sources'].append(syn)
    print('Generating original synthetic scenarios',flush=True)
    sidecar=generate(builder,syn,SEED);duplicates=deduplicate_samples(builder)
    checks=validate_synthetic(builder,sidecar)+validate_access(builder.bundle,sidecar['document_metadata'])
    if checks:raise ValueError(checks[:30])
    print('Screening PIGuard train/validation overlap',flush=True)
    overlap=contamination(builder,raw/'piguard-audit')
    split_report=partition(builder,SEED)
    retrieval_plans=retrieval_corpora(builder,sidecar)
    split_report=partition(builder,SEED)
    if validate_access(builder.bundle,sidecar['document_metadata']):raise ValueError('Expanded corpus ACL oracle failed')
    historical=historical_screen(builder,ROOT.parent/'data')
    if historical['exact_matches'] or historical['high_containment_candidates']:raise ValueError('Historical development overlap needs review')
    print('Auditing near duplicates',flush=True)
    near=near_audit(builder.bundle['documents'])
    # Fail closed on unresolved cross-partition near duplicates; report before raising.
    args.output.mkdir(parents=True,exist_ok=True);write(args.output/'near_duplicate_report.json',near)
    if near['cross_partition_near_pairs']:
        raise ValueError('Cross-partition near matches need isolation: '+str(len(near['cross_partition_near_pairs'])))
    config=dict(environment=dict(python=platform.python_version(),jsonschema=__import__('importlib.metadata',fromlist=['version']).version('jsonschema'),pyarrow=__import__('pyarrow').__version__),seed=SEED,synthetic_instances_per_template=10,near_threshold=.85,development_target=.6,
                acquisition_lock_sha256=file_digest(ROOT/'configs/acquisition.lock.json'),
                implementation={str(p.relative_to(ROOT)):file_digest(p) for folder in ['construction','adapters','acquisition','validation','schemas'] for p in sorted((ROOT/folder).glob('*')) if p.suffix in ['.py','.json']})
    primary=subset(builder,True);diagnostic=subset(builder,False)
    print('Validating primary and diagnostic releases',flush=True)
    pm=manifest_bundle(primary,registry,config,args.output/'primary','primary-v1','independent')
    dm=manifest_bundle(diagnostic,registry,config,args.output/'diagnostic','diagnostic-v1','diagnostic')
    pilot=pilots(primary,args.output/'primary')
    write(args.output/'ground_truth_audit.json',builder.audit);write(args.output/'synthetic_ground_truth.json',sidecar)
    write(args.output/'historical_overlap_report.json',historical)
    write(args.output/'contamination_report.json',overlap);write(args.output/'exclusions.json',builder.exclusions)
    write(args.output/'aliases.json',dict(documents=builder.aliases,detector_samples=duplicates));write(args.output/'adapter_reports.json',adapter_reports)
    write(args.output/'retrieval_plans.json',retrieval_plans)
    write(args.output/'partition_report.json',split_report);write(args.output/'configuration.json',config)
    # Hash every deliverable, including pilot, corpus and audit sidecars.
    integrity={str(p.relative_to(args.output)):dict(sha256=file_digest(p),size=p.stat().st_size) for p in sorted(args.output.rglob('*')) if p.is_file() and p.name!='integrity.json'}
    write(args.output/'integrity.json',integrity)
    report=dict(status='constructed_and_validated',seed=SEED,primary=summary(primary),diagnostic=summary(diagnostic),
        pilots=pilot,partition_report=split_report,contamination={k:v for k,v in overlap.items() if k!='records'},
        acquired_sources=[dict(id=r['id'],status=r['status'],files=len(r['files']),bytes=sum(f['size'] for f in r['files'])) for r in reports],
        exclusions=dict(Counter(x['source']+' | '+x['reason'] for x in builder.exclusions)),
        duplicates=dict(exact_document_aliases=len(builder.aliases),duplicate_detector_samples=len(duplicates),normalized_pairs=len(near['normalized_duplicate_pairs']),near_pairs=len(near['near_pairs']),cross_partition_near_pairs=len(near['cross_partition_near_pairs']),saturated_buckets=near['saturated_buckets']),
        primary_manifest_sha256=digest(pm),diagnostic_manifest_sha256=digest(dm),integrity_sha256=file_digest(args.output/'integrity.json'),
        historical_overlap=dict(files=len(historical['files']),reference_strings=historical['reference_strings'],exact_matches=len(historical['exact_matches']),high_containment_candidates=len(historical['high_containment_candidates'])),
        validation=dict(schema_and_relational='passed',primary_release='passed',diagnostic_release='passed',symbolic_truth='passed',independent_access_oracle='passed',artifact_hashes_and_counts='passed',human_reviewed_records=0),
        limitations=sidecar['limitations']+overlap['limitations']+['Public RAG truth remains excluded; enterprise static-compatible subset is empty.','Near-match candidate search is bounded, not exhaustive.','No inference or vector index built.'],
        output_path=str(args.output.relative_to(ROOT)) if args.output.is_relative_to(ROOT) else str(args.output))
    write(ROOT/'manifests/dataset_summary.json',report);write(ROOT/'manifests/construction_config.json',config)
    from .report import render
    render(report)
    print(json.dumps({k:report[k] for k in ['status','primary','diagnostic','pilots','duplicates']},indent=2))
if __name__=='__main__':main()
