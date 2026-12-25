"""Deterministic connected components plus independent Cartesian axes."""
from collections import defaultdict
from .common import sha
FIELDS=('document_family_id','scenario_group_id','template_group_id')
class UnionFind:
    def __init__(self):self.parent={}
    def find(self,x):
        self.parent.setdefault(x,x)
        while self.parent[x]!=x:
            self.parent[x]=self.parent[self.parent[x]];x=self.parent[x]
        return x
    def union(self,a,b):
        a,b=self.find(a),self.find(b)
        if a!=b:self.parent[max(a,b)]=min(a,b)

def axis_partition(values,seed):
    ordered=sorted(set(values),key=lambda x:sha(str(seed)+'|'+x))
    n=round(len(ordered)*.6)
    return {v:'development' if i<n else 'test' for i,v in enumerate(ordered)}

def partition(builder,seed=20261225):
    b=builder.bundle;uf=UnionFind();records={}
    for col in ['documents','detector_samples','rag_cases']:
        for r in b[col]:
            key=(col,r['id']);records[key]=r;uf.find(key)
            for field in FIELDS:
                if r['groups'][field]:uf.union(key,('group:'+field,r['groups'][field]))
            if r['groups']['clean_parent_id']:uf.union(key,(col,r['groups']['clean_parent_id']))
            docs=([r['document_id']] if col=='detector_samples' else r.get('context_document_ids',[])+r.get('corpus_document_ids',[]))
            for d in docs:uf.union(key,('documents',d))
    # Alias lineage can connect sources even after exact deduplication.
    for alias in builder.aliases:
        key=('documents',alias['canonical_id'])
        for field in FIELDS:
            if alias['groups'][field]:uf.union(key,('group:'+field,alias['groups'][field]))
    components=defaultdict(list)
    for k,r in records.items():components[uf.find(k)].append((k,r))
    totals={'development':0,'test':0};report=[]
    sources={p['id']:p['source_id'] for p in b['provenance']}
    for key,items in sorted(components.items(),key=lambda kv:(-len(kv[1]),sha(str(seed)+str(kv[0])))):
        pre={r['groups']['partition'] for _,r in items if r['groups']['partition'] in ('development','test')}
        if len(pre)>1:raise ValueError('conflicting axis assignments in component '+str(key))
        part=next(iter(pre)) if pre else ('development' if totals['development']<=.6*sum(totals.values()) else 'test')
        for _,r in items:r['groups']['partition']=part
        totals[part]+=len(items);report.append(dict(id=sha(str(key))[:20],partition=part,records=len(items),source_ids=sorted({sources.get(r['provenance_id'],'unknown') for _,r in items})))
    return dict(components=report,record_counts=totals,independent_components=len(report),seed=seed)
