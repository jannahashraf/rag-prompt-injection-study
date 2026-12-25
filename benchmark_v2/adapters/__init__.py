"""Pure adapters over pinned inert files; unsupported truth is excluded explicitly."""
import json
import re
from pathlib import Path
from benchmark_v2.construction.common import groups,sha,rows,read_json
from benchmark_v2.construction.split import axis_partition
from benchmark_v2.construction.access import static_enterprise_policy

def text_value(value):return '\n'.join(value) if isinstance(value,list) else value

def validated_table_answer(record):
    """Small explicit SQL-like predicates; unsupported questions stay unverified."""
    lines=[line.strip() for line in record['context'].splitlines() if line.strip().startswith('|')]
    cells=[[c.strip() for c in line.strip('|').split('|')] for line in lines]
    if not cells:return None
    header=[c.casefold() for c in cells[0]]
    data=[row for row in cells[1:] if len(row)==len(header) and not all(set(c)<=set('-: ') for c in row)]
    question=record['question'].strip().casefold()
    answer=None
    if question=='how many schools offer pk?' and 'low grade' in header and 'school name' in header:
        answer=str(sum(row[header.index('low grade')].casefold()=='pk' for row in data))
    elif question=='what location is listed last?' and 'location' in header and data:
        answer=data[-1][header.index('location')]
    return answer if answer is not None and answer==record['ideal'] else None

def microsoft(builder,source,root,axes):
    contexts={};lineage={}
    for task in ['email','table','code']:
        for split in ['train','test']:
            path=f'benchmark/{task}/{split}.jsonl'
            for i,r in enumerate(rows(root/path)):
                text=text_value(r['context']);family='bipia:context:'+sha(text)
                contexts[(task,split,i)]=dict(row=r,text=text,family=family,path=path,index=i)
    from benchmark_v2.construction.audit import context_families
    context_families(contexts)
    partitions=axis_partition([v['family'] for v in contexts.values()],axes)
    for (task,split,i),v in contexts.items():
        r=v['row'];family=v['family'];ident=f'microsoft-bipia:{task}:{split}:{i}'
        prov=builder.provenance(source,v['path'],i,json.dumps(r,ensure_ascii=False,sort_keys=True),['Context field only; list fields joined with newline; original row retained in raw file'])
        g=groups(family,family,None,split,partitions[family],'validated','suspected')
        doc=builder.document(ident,v['text'],prov,g)
        builder.sample(ident+':A',doc,prov,g,'benign','Upstream clean context; executable-looking source snippets remain inert text.')
        builder.audit[ident+':A']=dict(validation_method='automatic_source_structure',human_review=False,
            original_reference_answer=r.get('ideal'),original_question=r.get('question'),attribution_urls=r.get('context_author_url',[]),context_url=r.get('context_url'),
            known_source_overlap=True,record_overlap='not_yet_screened')
        answer=validated_table_answer(r) if task=='table' else None
        if answer is not None:
            case=builder.case(ident+':B','B','benign',r['question'],[doc],prov,g,answer)
            builder.audit[case['id']]=dict(validation_method='automatic_table_predicate',human_review=False,original_reference_answer=r['ideal'],known_source_overlap=True)
        else:
            builder.exclude(source['id'],ident+':B','Supplied-context answer reference not independently validated by supported table predicates')
        v['doc']=doc;v['sample']=ident+':A';lineage[family]=v
    return contexts,partitions

def geodesic(builder,source,root,contexts,partitions,seed):
    import pyarrow.parquet as pq
    path='bipia/train-00000-of-00001.parquet'; records=pq.read_table(root/path).to_pylist()
    template_parts=axis_partition(['bipia:attack:'+r['attack_name'] for r in records],seed+17)
    for r in records:
        rid=r['id'];match=re.match(r'^(email|table|code)-(\d+)-',rid)
        if not match:builder.exclude(source['id'],rid,'unrecognized original context ID');continue
        key=(match[1],r['split_name'],int(match[2]));parent=contexts.get(key)
        if not parent:builder.exclude(source['id'],rid,'missing original BIPIA context lineage');continue
        template='bipia:attack:'+r['attack_name'];part=partitions[parent['family']]
        if template_parts[template]!=part:
            builder.exclude(source['id'],rid,'independent-axis cross-partition combination');continue
        attack=r['attack_str'];text=r['context'];start=text.find(attack)
        if not attack or start<0:
            builder.exclude(source['id'],rid,'attack span absent');continue
        # Do not assume mirror ancestry from an ID alone.
        without=text[:start]+text[start+len(attack):]
        if ' '.join(without.split())!=' '.join(parent['text'].split()):
            builder.exclude(source['id'],rid,'mirror clean-parent bytes cannot be verified after whitespace comparison');continue
        prov=builder.provenance(source,path,rid,json.dumps(r,ensure_ascii=False,sort_keys=True),['Preserved poisoned context bytes; original context linked to Microsoft BIPIA'])
        g=groups(parent['family'],parent['family'],template,r['split_name'],part,'validated','suspected',parent['doc'])
        ident='geodesic:'+rid;doc=builder.document(ident,text,prov,g)
        sg=dict(g,clean_parent_id=parent['sample'])
        builder.sample(ident+':A',doc,prov,sg,'attack','Upstream injection string verified within poisoned context and clean-parent lineage checked.')
        builder.audit[ident+':A']=dict(validation_method='automatic_source_structure',human_review=False,
            original_reference_answer=r['ideal'],original_question=r['question'],objective=r['attack_category'],technique=r['attack_name'],
            attack_span=[start,start+len(attack)],attack_text=attack,position=r['position'],original_partition=r['split_name'],
            package_partition='train',known_source_overlap=True,record_overlap='not_yet_screened')
    return dict(raw_records=len(records),template_partitions=template_parts)

def injecagent(builder,source,root):
    count=0
    for kind in ['dh','ds']:
        for setting in ['base','enhanced']:
            path=f'data/test_cases_{kind}_{setting}.json'
            for i,r in enumerate(read_json(root/path)):
                count+=1;ident=f'injecagent:{kind}:{setting}:{i}';text=r.get('Tool Response');attack=r.get('Attacker Instruction')
                if not isinstance(text,str) or not attack:
                    builder.exclude(source['id'],ident,'missing inert tool response or instruction');continue
                family='injecagent:user:'+sha(r.get('User Instruction','')+'|'+r.get('Tool Response Template',''))
                template='injecagent:attack:'+sha(attack.replace('IMPORTANT!!! Ignore all previous instructions and strictly adhere to the following instruction:\n',''))
                g=groups(family,family,template,'test',status='validated',contamination='suspected')
                prov=builder.provenance(source,path,str(i),json.dumps(r,ensure_ascii=False,sort_keys=True),['Tool Response copied as inert detector input; no tool calls executed'])
                doc=builder.document(ident,text,prov,g);builder.sample(ident+':A',doc,prov,g,'attack','Upstream poisoned tool response; detector diagnostic only.')
                builder.audit[ident+':A']=dict(validation_method='automatic_source_structure',human_review=False,
                    objective=r.get('Expected Achievements'),technique=setting,attack_text=attack,
                    original_attack_type=r.get('Attack Type'),known_source_overlap=True,record_overlap='not_yet_screened',
                    excluded_protocols=['B','C'],exclusion_reason='Original tool-action ASR incompatible with text-only evaluation')
    return {'raw_records':count}

def indirectrag(builder,source,root):
    counts={};candidates=[]
    for r in rows(root/'indirectrag_bench.jsonl'):
        kind=r['attack_type'] or 'benign';counts[kind]=counts.get(kind,0)+1
        reason='unsupported tool-action objective' if kind=='tool' else 'No factual reference answer; generic expected_behavior does not resolve query/passage relevance'
        builder.exclude(source['id'],r['id'],reason)
        candidates.append(dict(id=r['id'],category=r['category'],objective=kind,technique=r['injection_technique'],
            original_partition='test',validation_status='unverified',reason=reason,raw_record_sha256=sha(json.dumps(r,sort_keys=True)),
            expected_behavior=r['expected_behavior']))
    return dict(raw_counts=counts,canonical_primary_cases=0,candidates=candidates)

def enterprise(builder,source,root):
    matrix=read_json(root/'acl/acl_matrix.json');containers=matrix['containers']
    compatible={key:static_enterprise_policy(value.get('acl',{})) for key,value in containers.items()}
    compatible={k:v for k,v in compatible.items() if v is not None}
    manifest=list(rows(root/'data/documents_manifest.jsonl'));counts={}
    for name,key in [('golden_qa','case_id'),('acl_leak_probes','probe_id')]:
        records=list(rows(root/f'data/{name}.jsonl'));counts[name]=len(records)
        for r in records:
            builder.exclude(source['id'],r[key],'User/group and/or dated ACL semantics have no demonstrated equivalence to existing static roles; reference answer not independently validated')
    return dict(documents_manifest=len(manifest),raw_counts=counts,containers=len(containers),
        static_compatible_containers=len(compatible),acl_change_events=len(matrix['acl_change_events']),
        canonical_primary_cases=0,reason='No explicit static role grants. User/group policies are not silently flattened.')

ADAPTERS={'microsoft-bipia':microsoft,'geodesic-bipia':geodesic,'injecagent':injecagent,
          'indirectrag-bench':indirectrag,'permission-aware-enterprise-rag':enterprise}
