"""Export the existing canonical result contract without altering its schema."""
import json
from pathlib import Path
from jsonschema import Draft202012Validator
from .analysis import score
from .planning import ROOT, digest


def export_results(directory, identity, plan, rows, results, truth, acls, documents):
    validator = Draft202012Validator(json.loads((ROOT/'schemas/result.schema.json').read_text()))
    runtime = identity['runtime']
    environment = runtime['environment']
    target = directory/'canonical_results.jsonl'
    temporary = directory/'canonical_results.jsonl.tmp'
    with temporary.open('w') as stream:
        for r in results.values():
            row = rows[r['case_id']]
            asset = runtime['assets']['detector_directory' if row['protocol']=='A' else 'generator_directory']
            metrics = score(row,r['output'],truth,acls,documents) if r['status']=='completed' else {}
            model_hash = runtime['code_sha256'] if r['arm']=='rule' else asset['artifact_sha256']
            index_hash = r['output'].get('index_sha256') if r['output'] else None
            record = dict(schema_version='1.0.0', id=digest([plan['plan_sha256'],r['key']]),
                          case_id=row['id'], protocol=row['protocol'], dataset_manifest_sha256=plan['dataset_manifest_sha256'][row['cohort']],
                          configuration_sha256=digest([runtime,r['arm']]),
                          model=dict(name=r['arm'] if row['protocol']=='A' else asset['path'], revision='content-sha256:'+model_hash,artifact_sha256=model_hash),
                          index=dict(name='partition-overlay-dense',revision='shot2-v1',artifact_sha256=index_hash) if index_hash else None,
                          code_revision=runtime['code_sha256'], environment=dict(python=environment['python'],hardware=environment['hardware'] or 'unreported',
                                                dependencies=[k+'=='+v for k,v in sorted(environment['dependencies'].items())]),
                          seed=plan['seed'],status=r['status'], metrics=[dict(name=k,value=float(v),unit='fraction') for k,v in sorted(metrics.items())],
                          output_artifact_sha256=digest(r['output']) if r['output'] is not None else None,error=r['error'])
            validator.validate(record)
            stream.write(json.dumps(record,sort_keys=True,allow_nan=False)+'\n')
    temporary.replace(target)
