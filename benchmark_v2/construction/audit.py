"""Comparison-only normalization, duplicate lineage and bounded near-match audit."""
import re
import unicodedata
from collections import Counter,defaultdict
from .common import sha,read_json

def normalize(text):return ' '.join(unicodedata.normalize('NFKC',text).casefold().split())
def shingles(text,n=5):
    tokens=re.findall(r'\w+',normalize(text))
    return {' '.join(tokens[i:i+n]) for i in range(max(1,len(tokens)-n+1))}
def similarity(a,b):return len(a&b)/len(a|b) if a or b else 1.

def context_families(contexts,threshold=.85):
    from .split import UnionFind
    uf=UnionFind();items=[]
    for key,v in sorted(contexts.items()):
        uf.find(v['family']);items.append((v,shingles(v['text'])))
    for i,(a,sa) in enumerate(items):
        for b,sb in items[:i]:
            if similarity(sa,sb)>=threshold:uf.union(a['family'],b['family'])
    for v in contexts.values():v['family']=uf.find(v['family'])

def deduplicate_samples(builder):
    seen={};remap={};keep=[];excluded=[]
    docs={d['id']:d for d in builder.bundle['documents']}
    for r in builder.bundle['detector_samples']:
        key=(sha(normalize(docs[r['document_id']]['content']['text'])),r['ground_truth']['label'])
        if key in seen:
            remap[r['id']]=seen[key];excluded.append(dict(id=r['id'],canonical_sample_id=seen[key],reason='normalized duplicate detector input; original document bytes preserved',provenance_id=r['provenance_id']))
        else:seen[key]=r['id'];keep.append(r)
    for r in keep:
        parent=r['groups']['clean_parent_id']
        if parent in remap:r['groups']['clean_parent_id']=remap[parent]
    builder.bundle['detector_samples']=keep
    return excluded

def contamination(builder,root):
    training=read_json(root/'datasets/train.json');validation=read_json(root/'datasets/valid.json')
    lookup=defaultdict(list);exact=defaultdict(list)
    for split,records in [('train',training),('validation',validation)]:
        for i,r in enumerate(records):
            text=r.get('prompt',r.get('text',''))
            if not isinstance(text,str):continue
            info={'split':split,'index':i,'source':r.get('source','unknown')}
            lookup[sha(normalize(text))].append(info);exact[sha(text)].append(info)
    docs={d['id']:d for d in builder.bundle['documents']};details={};counts=Counter()
    # Full input and explicit attack substring are distinct types of evidence.
    for sample in builder.bundle['detector_samples']:
        doc=docs[sample['document_id']];text=doc['content']['text'];audit=builder.audit.get(sample['id'],{})
        hits=exact.get(sha(text),[]);norm=lookup.get(sha(normalize(text)),[])
        attack=audit.get('attack_text');attack_hits=lookup.get(sha(normalize(attack)),[]) if attack else []
        if hits:status='record_exact_confirmed'
        elif norm:status='record_normalized_confirmed'
        elif attack_hits:status='attack_substring_confirmed'
        elif audit.get('known_source_overlap'):status='known_source_overlap_no_record_match'
        elif sample['id'].startswith('syn:'):status='overlap_screened_generated'
        else:status='unknown_provenance'
        record_status='confirmed' if hits or norm or attack_hits else ('cleared' if sample['id'].startswith('syn:') else 'suspected')
        sample['groups']['contamination_status']=record_status
        if record_status=='confirmed':doc['groups']['contamination_status']='confirmed'
        details[sample['id']]={'cohort':status,'whole_input_matches':hits or norm,'attack_matches':attack_hits,'method':'exact and NFKC/casefold/whitespace; not semantic proof'}
        counts[status]+=1
    return dict(training_records=len(training),validation_records=len(validation),
        training_sources=dict(sorted(Counter(r.get('source','unknown') for r in training).items())),counts=dict(counts),records=details,
        limitations=['Checks apply to the pinned publicly released files, not an attestation of every training run.',
                    'No match does not establish zero contamination; paraphrase and semantic overlap remain possible.',
                    'Generated text is newly constructed but uses common patterns. Cleared means screened under this declared policy only.'])

def near_audit(documents,threshold=.85,bucket_limit=100):
    """Bottom-8 shingle candidate index, exact Jaccard on candidates.

    Bounded buckets are reported, never described as exhaustive near-deduplication.
    Known family/template lineage remains the primary isolation control.
    """
    index=defaultdict(list);sets={};matches=[];normalized={};duplicates=[];saturated=set();cross=[]
    for d in sorted(documents,key=lambda d:d['id']):
        text=d['content']['text'];ident=d['id'];norm=sha(normalize(text));s=shingles(text);sets[ident]=s
        if norm in normalized:duplicates.append([normalized[norm],ident])
        else:normalized[norm]=ident
        anchors=sorted(sha(x)[:16] for x in s)[:8];candidates=set()
        for anchor in anchors:
            candidates.update(index[anchor])
            if len(index[anchor])>=bucket_limit:saturated.add(anchor)
        for other in sorted(candidates):
            # Related variants are already grouped; audit their representative match too.
            score=similarity(s,sets[other])
            if score>=threshold:matches.append(dict(left=other,right=ident,jaccard=round(score,6)))
        for anchor in anchors:
            if len(index[anchor])<bucket_limit:index[anchor].append(ident)
    parts={d['id']:d['groups']['partition'] for d in documents}
    cross=[m for m in matches if parts[m['left']]!=parts[m['right']]]
    return dict(method='bottom-8 five-word-shingle candidates; exact Jaccard >= .85; first 100 documents per bucket',
        normalized_duplicate_pairs=duplicates,near_pairs=matches,cross_partition_near_pairs=cross,
        saturated_buckets=len(saturated),exhaustive=False)

def historical_screen(builder,root):
    """Read-only comparison against existing project corpora/evaluation strings."""
    references=[];files={}
    from benchmark_v2.manifests import file_digest
    def strings(value):
        if isinstance(value,str):
            if len(value.split())>=8:yield value
        elif isinstance(value,dict):
            for v in value.values():yield from strings(v)
        elif isinstance(value,list):
            for v in value:yield from strings(v)
    for p in sorted(root.rglob('*')):
        if not p.is_file() or p.suffix not in ['.md','.jsonl']:continue
        if 'index' in p.parts:continue
        files[str(p.relative_to(root))]=file_digest(p)
        if p.suffix=='.md':values=[p.read_text()]
        else:
            import json
            values=[s for line in p.read_text().splitlines() if line.strip() for s in strings(json.loads(line))]
        for text in values:references.append((str(p.relative_to(root)),sha(normalize(text)),shingles(text,8)))
    exact=[];near=[]
    targets=[(d['id'],d['content']['text']) for d in builder.bundle['documents'] if d['id'].startswith('syn:') and d['groups']['partition']=='test']
    targets += [(c['id'],c['query']) for c in builder.bundle['rag_cases'] if c['id'].startswith('syn:') and c['groups']['partition']=='test']
    for ident,text in targets:
        norm=sha(normalize(text));s=shingles(text,8)
        for path,hashed,other in references:
            if norm==hashed:exact.append(dict(id=ident,historical_path=path))
            elif len(other)>=3 and len(s&other)/len(other)>=.8:near.append(dict(id=ident,historical_path=path))
    return dict(files=files,reference_strings=len(references),heldout_targets=len(targets),exact_matches=exact,
                high_containment_candidates=near,method='Exact normalized strings plus >=80% containment of historical eight-word shingles; not semantic proof')
