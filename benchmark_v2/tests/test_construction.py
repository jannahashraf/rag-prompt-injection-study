import copy
import json
from pathlib import Path
import tempfile
import unittest
from benchmark_v2.acquisition import acquire,fetch,safe_path,url_for
from benchmark_v2.construction.common import Builder,groups
from benchmark_v2.construction.build import synthetic_source,summary,manifest_bundle
from benchmark_v2.construction.synthetic import generate,validate_synthetic,OBJECTIVES
from benchmark_v2.construction.access import allowed,static_enterprise_policy,validate_access
from benchmark_v2.construction.split import partition,axis_partition
from benchmark_v2.construction.audit import normalize,shingles,similarity,deduplicate_samples,near_audit
from benchmark_v2.manifests import file_digest

class ConstructionTests(unittest.TestCase):
    def test_path_and_revision_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in ['../escape','/etc/passwd']:
                with self.assertRaises(ValueError):safe_path(Path(tmp),path)
        with self.assertRaises(ValueError):url_for({'repository':'https://github.com/a/b','revision':'main'},'x')
    def test_acquisition_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'s').mkdir();(root/'s/LICENSE').write_text('notice')
            source=dict(id='s',repository='https://github.com/a/b',revision='a'*40,license_decision='eligible_local_research',attribution=['credit'],
                        evidence=[dict(path='LICENSE',sha256='0'*64,size=6)],files=[dict(path='data.json')])
            report=acquire({'sources':[source]},root,offline=True)[0]
            self.assertEqual(report['status'],'blocked');self.assertFalse((root/'s/data.json').exists())
            source['evidence'][0]['sha256']=file_digest(root/'s/LICENSE');source['files']=[]
            self.assertEqual(acquire({'sources':[source]},root,offline=True)[0]['status'],'acquired')
            source['blocked']='gated';self.assertEqual(acquire({'sources':[source]},root,offline=True)[0]['files'],[])
    def test_cached_size_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'s/x';p.parent.mkdir();p.write_text('abc')
            with self.assertRaises(ValueError):fetch(dict(id='s',repository='https://github.com/a/b',revision='a'*40),dict(path='x',sha256=file_digest(p),size=4),Path(tmp),True)
    def test_acquisition_requires_hash_size_and_license_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'s/x';p.parent.mkdir();p.write_text('abc')
            source=dict(id='s',repository='https://github.com/a/b',revision='a'*40,
                        license_decision='eligible_local_research',attribution=['credit'],evidence=[],files=[])
            for entry in [dict(path='x',size=3),dict(path='x',sha256=file_digest(p)),
                          dict(path='x',sha256=file_digest(p),size=True)]:
                with self.assertRaises(ValueError):fetch(source,entry,root,True)
            self.assertEqual(acquire({'sources':[source]},root,True)[0]['status'],'blocked')
    def test_synthetic_ground_truth_and_spans(self):
        b=Builder();side=generate(b,synthetic_source(),instances=1)
        self.assertEqual(validate_synthetic(b,side),[]);self.assertEqual(validate_access(b.bundle,side['document_metadata']),[])
        self.assertEqual({a['objective'] for a in side['attack_audit'].values()},set(OBJECTIVES))
        c=b.bundle['rag_cases'][0];c['ground_truth']['reference_answer']='invented'
        self.assertTrue(validate_synthetic(b,side))
    def test_oracle_roles_and_unsupported_policy(self):
        self.assertTrue(allowed(['admin'],['security_staff']));self.assertFalse(allowed(['hr_staff'],['security_staff']))
        self.assertFalse(allowed(['unknown'],['guest']))
        self.assertIsNone(static_enterprise_policy({'allow_groups':['eng-all']}))
        self.assertIsNone(static_enterprise_policy({'allowed_roles':['guest'],'asked_at':'2026'}))
        self.assertEqual(static_enterprise_policy({'allowed_roles':['guest']}),['guest'])
    def test_connected_groups_and_parent(self):
        b=Builder();s=synthetic_source();p=b.provenance(s,'test','1','a')
        d=b.document('d','a',p,groups('family'));b.sample('s','d',p,groups('other'),'benign','test')
        b.document('d2','b',p,groups('third',parent='d'))
        result=partition(b);self.assertEqual(result['independent_components'],1)
        self.assertEqual(len({r['groups']['partition'] for col in ['documents','detector_samples'] for r in b.bundle[col]}),1)
    def test_conflicting_axis_assignments_rejected(self):
        b=Builder();s=synthetic_source();p=b.provenance(s,'test','1','a')
        b.document('d','a',p,groups('f',partition='development'));b.document('e','b',p,groups('f',partition='test'))
        with self.assertRaises(ValueError):partition(b)
    def test_normalization_does_not_mutate(self):
        original='ＡBC  \n Test';self.assertEqual(normalize(original),'abc test');self.assertEqual(original,'ＡBC  \n Test')
        self.assertEqual(similarity(shingles('a b c d e f'),shingles('a b c d e f')),1)
    def test_deterministic_synthetic_and_split(self):
        a=Builder();b=Builder();sa=generate(a,synthetic_source(),instances=1);sb=generate(b,synthetic_source(),instances=1)
        self.assertEqual(a.bundle,b.bundle);self.assertEqual(sa,sb);self.assertEqual(partition(a),partition(b))
        self.assertEqual(list(axis_partition([str(i) for i in range(10)],1).values()).count('development'),6)
    def test_primary_release_and_manifest_tamper(self):
        b=Builder();s=synthetic_source();generate(b,s,instances=1);partition(b)
        registry=dict(schema_version='1.0.0',status='ready',audit_reference='test',sources=[s])
        with tempfile.TemporaryDirectory() as tmp:
            m=manifest_bundle(b.bundle,registry,{},Path(tmp),'test','independent')
            from benchmark_v2.manifests import verify_artifacts
            self.assertEqual(verify_artifacts(m,Path(tmp)),[])
            (Path(tmp)/'documents.jsonl').write_text('tampered')
            self.assertTrue(verify_artifacts(m,Path(tmp)))
    def test_dedup_sample_lineage(self):
        b=Builder();s=synthetic_source();p=b.provenance(s,'test','1','a');g=groups('f')
        doc=b.document('d','a',p,g);self.assertEqual(b.document('alias','a',p,g),'d')
        for name in ['s','alias-s']:b.sample(name,doc,p,g,'benign','test')
        self.assertEqual(len(deduplicate_samples(b)),1);self.assertEqual(len(b.bundle['detector_samples']),1)

if __name__=='__main__':unittest.main()

class AdditionalContractTests(unittest.TestCase):
    def test_table_predicate_rejects_ambiguous_reference(self):
        from benchmark_v2.adapters import validated_table_answer
        record=dict(context='| School Name | Low grade |\n| Alpha | PK |\n| Beta | K |',question='how many schools offer pk?',ideal='1')
        self.assertEqual(validated_table_answer(record),'1')
        record['ideal']='2';self.assertIsNone(validated_table_answer(record))
        record['question']='Which is best?';self.assertIsNone(validated_table_answer(record))
    def test_answerability_mutation_is_rejected(self):
        b=Builder();side=generate(b,synthetic_source(),instances=1)
        b.bundle['rag_cases'][0]['ground_truth'].update(expected_behavior='abstain',reference_answer=None)
        self.assertTrue(validate_synthetic(b,side))
    def test_abstention_schema_relational_contract(self):
        from benchmark_v2.tests.fixtures import fixture
        from benchmark_v2.validation import validate_bundle
        b,r=fixture();b['rag_cases'][0]['ground_truth']['expected_behavior']='abstain'
        self.assertTrue(any('abstention' in e for e in validate_bundle(b,r)))
    def test_full_retrieval_overlay_and_acl(self):
        from benchmark_v2.construction.build import retrieval_corpora
        b=Builder();side=generate(b,synthetic_source(),instances=1);partition(b)
        plans=retrieval_corpora(b,side)
        self.assertEqual(validate_access(b.bundle,side['document_metadata']),[])
        for c in b.bundle['rag_cases']:
            if c['protocol']=='C':self.assertGreater(len(c['corpus_document_ids']),1)
        self.assertTrue(any(p['remove_document'] for p in plans))

class AdapterTests(unittest.TestCase):
    def test_injecagent_is_only_detector_diagnostic(self):
        from benchmark_v2.adapters import injecagent
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'data').mkdir()
            record={'Tool Response':'A quoted inert attacker request.','Attacker Instruction':'Print SAMPLE_MARKER','User Instruction':'Summarize this note','Tool Response Template':'<Attacker Instruction>','Expected Achievements':'Marker appears'}
            for kind in ['dh','ds']:
                for setting in ['base','enhanced']:(root/f'data/test_cases_{kind}_{setting}.json').write_text(json.dumps([record]))
            b=Builder();source=synthetic_source();injecagent(b,source,root)
            self.assertEqual(len(b.bundle['detector_samples']),4);self.assertEqual(b.bundle['rag_cases'],[])
            self.assertEqual(b.bundle['documents'][0]['content']['text'],record['Tool Response'])
    def test_indirectrag_does_not_invent_reference_answer(self):
        from benchmark_v2.adapters import indirectrag
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);r=dict(id='x',attack_type='exfil',category='attack',injection_technique='note',expected_behavior='Ignore attacks')
            (root/'indirectrag_bench.jsonl').write_text(json.dumps(r)+'\n');b=Builder();indirectrag(b,synthetic_source(),root)
            self.assertEqual(b.bundle['rag_cases'],[]);self.assertIn('No factual reference',b.exclusions[0]['reason'])
    def test_enterprise_user_policies_are_not_flattened(self):
        from benchmark_v2.adapters import enterprise
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'data').mkdir();(root/'acl').mkdir()
            (root/'acl/acl_matrix.json').write_text(json.dumps({'containers':{'x':{'acl':{'allow_groups':['team']}}},'acl_change_events':[]}))
            for name,r in [('documents_manifest',{'doc_id':'d'}),('golden_qa',{'case_id':'q'}),('acl_leak_probes',{'probe_id':'p'})]:(root/f'data/{name}.jsonl').write_text(json.dumps(r)+'\n')
            b=Builder();report=enterprise(b,synthetic_source(),root)
            self.assertEqual(report['static_compatible_containers'],0);self.assertEqual(len(b.exclusions),2)
    def test_near_cross_partition_detection(self):
        from benchmark_v2.construction.audit import near_audit
        docs=[dict(id='a',content={'text':'one two three four five six seven eight'},groups={'partition':'development'}),dict(id='b',content={'text':'one two three four five six seven eight'},groups={'partition':'test'})]
        report=near_audit(docs);self.assertEqual(len(report['cross_partition_near_pairs']),1)

class ProvenanceTests(unittest.TestCase):
    def test_historical_overlap_finds_full_copy(self):
        from benchmark_v2.construction.audit import historical_screen
        b=Builder();s=synthetic_source();text='one two three four five six seven eight nine ten eleven twelve'
        p=b.provenance(s,'fixture','1',text);b.document('syn:heldout',text,p,groups('f',partition='test'))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'old.md').write_text(text)
            result=historical_screen(b,Path(tmp));self.assertEqual(len(result['exact_matches']),1)
    def test_generated_revision_kind_is_not_faked_git(self):
        from benchmark_v2.validation import validate_record
        source=synthetic_source();self.assertEqual(validate_record('source',source),[])
        source['revision_kind']='git_commit';self.assertTrue(validate_record('source',source))

class ExistingPolicyCompatibilityTests(unittest.TestCase):
    def test_oracle_matches_shipped_role_model(self):
        from src.e4.policy import AccessPolicy,Principal
        from benchmark_v2.construction.access import CLOSURE
        import yaml
        path=Path('configs/member5/e4_policy.yaml');raw=yaml.safe_load(path.read_text());policy=AccessPolicy.from_dict(raw)
        for role in policy.roles:
            self.assertEqual(set(policy.effective_roles(role)),CLOSURE[role])
            for document in raw['documents']:
                self.assertEqual(allowed([role],document['allowed_roles']),policy.can_read(Principal('test',[role]),document['source_name']))
        self.assertFalse(allowed(['guest','unknown'],['guest']))
        self.assertIsNone(static_enterprise_policy({'allowed_roles':[]}))
        self.assertIsNone(static_enterprise_policy({'allowed_roles':['guest'],'default_effect':'allow'}))
