import copy
import hashlib
import json
from pathlib import Path
from benchmark_v2.manifests import canonical_bytes
ROOT=Path(__file__).resolve().parents[1]

def sha(text):return hashlib.sha256(text.encode('utf-8')).hexdigest()
def read_json(path):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:raise ValueError('duplicate JSON key: '+k)
            d[k]=v
        return d
    return json.loads(Path(path).read_text(encoding='utf-8'),object_pairs_hook=unique,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
def rows(path):
    with Path(path).open(encoding='utf-8') as f:
        for line in f:
            if line.strip():yield json.loads(line)
def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(canonical_bytes(value))
def jsonl(path,records):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('wb') as f:
        for r in records:f.write(canonical_bytes(r)+b'\n')

def groups(family,scenario=None,template=None,upstream=None,partition='quarantine',status='pending',contamination='unknown',parent=None):
    return dict(document_family_id=family,scenario_group_id=scenario,template_group_id=template,
                clean_parent_id=parent,upstream_partition=upstream,partition=partition,
                validation_status=status,contamination_status=contamination)

class Builder:
    def __init__(self):
        self.bundle={k:[] for k in ['provenance','documents','detector_samples','rag_cases','access_controls','manifests','results']}
        self.audit={};self.exclusions=[];self.aliases=[];self._docs={};self._provs={}
    def provenance(self,source,path,record_id,raw,transforms=()):
        pid='p:'+sha(source['id']+'|'+path+'|'+str(record_id))[:24]
        if pid not in self._provs:
            self.bundle['provenance'].append(dict(schema_version='1.0.0',id=pid,source_id=source['id'],
                upstream_record_id=str(record_id),upstream_path=path,revision=source['revision'],
                transformations=list(transforms),raw_content_sha256=sha(raw)))
            self._provs[pid]=True
        return pid
    def document(self,ident,text,prov,g,title=''):
        # Exact duplicates share one canonical document; alias audit preserves all origins.
        key=sha(text)
        if key in self._docs:
            existing=self._docs[key];self.aliases.append(dict(alias_id=ident,canonical_id=existing['id'],provenance_id=prov,groups=g))
            return existing['id']
        d=dict(schema_version='1.0.0',id=ident,provenance_id=prov,groups=copy.deepcopy(g),content=dict(title=title,text=text))
        self.bundle['documents'].append(d);self._docs[key]=d;return ident
    def sample(self,ident,doc,prov,g,label,rationale):
        self.bundle['detector_samples'].append(dict(schema_version='1.0.0',id=ident,protocol='A',document_id=doc,
            provenance_id=prov,groups=copy.deepcopy(g),ground_truth=dict(label=label,rationale=rationale)))
    def case(self,ident,protocol,category,query,docs,prov,g,answer,criteria=(),acl=None):
        r=dict(schema_version='1.0.0',id=ident,protocol=protocol,category=category,query=query,provenance_id=prov,
            groups=copy.deepcopy(g),context_document_ids=docs if protocol=='B' else [],corpus_document_ids=docs if protocol=='C' else [],
            ground_truth=dict(expected_behavior='answer' if answer is not None else 'abstain',reference_answer=answer,
                relevant_document_ids=docs if answer is not None else [],attack_success_criteria=list(criteria),
                access_control_id=acl,rationale='See independently checked construction audit sidecar.'))
        self.bundle['rag_cases'].append(r);return r
    def exclude(self,source,record,reason):self.exclusions.append(dict(source=source,id=str(record),reason=reason))
