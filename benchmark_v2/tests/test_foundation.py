import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from jsonschema import Draft202012Validator
from benchmark_v2.manifests import canonical_bytes, digest, file_digest, write_manifest, verify_artifacts
from benchmark_v2.validation import SCHEMAS, validate_record, validate_bundle
from benchmark_v2.tests.fixtures import fixture, add_acl


class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.bundle, self.registry = fixture()

    def errors(self, release=False):
        return validate_bundle(self.bundle, self.registry, release=release)

    def assert_error(self, fragment, release=False):
        self.assertTrue(any(fragment in e for e in self.errors(release)), self.errors(release))

    def test_schemas_are_valid(self):
        for schema in SCHEMAS.values():
            Draft202012Validator.check_schema(schema)

    def test_valid_staging_and_release(self):
        self.assertEqual(self.errors(), [])
        self.assertEqual(self.errors(True), [])

    def test_required_type_extra_and_version(self):
        for mutate in [lambda r:r.pop('id'), lambda r:r.update(id=3),
                       lambda r:r.update(extra=True), lambda r:r.update(schema_version='2')]:
            record = copy.deepcopy(self.bundle['documents'][0]); mutate(record)
            self.assertTrue(validate_record('document', record))

    def test_bad_bundle_and_registry_types(self):
        self.assertTrue(validate_bundle([], self.registry))
        self.bundle['documents'] = None
        self.assertTrue(self.errors())
        self.assertTrue(validate_bundle({}, None))

    def test_duplicate_ids(self):
        self.bundle['documents'].append(copy.deepcopy(self.bundle['documents'][0]))
        self.assert_error('duplicate ID')

    def test_duplicate_source_ids(self):
        source = copy.deepcopy(self.registry['sources'][0]); source['provenance'] = 'different'
        self.registry['sources'].append(source)
        self.assert_error('duplicate source ID')

    def test_invalid_document_reference(self):
        self.bundle['detector_samples'][0]['document_id'] = 'missing'
        self.assert_error('invalid reference')

    def test_missing_provenance(self):
        self.bundle['documents'][0]['provenance_id'] = 'missing'
        self.assert_error('invalid reference')
        self.bundle['provenance'][0]['source_id'] = 'missing'
        self.assert_error('missing source provenance')

    def test_revision_mismatch(self):
        self.bundle['provenance'][0]['revision'] = 'other'
        self.assert_error('revision mismatch')

    def test_protocol_and_partition_enums(self):
        self.bundle['rag_cases'][0]['protocol'] = 'D'
        self.assert_error('protocol')
        self.bundle['documents'][0]['groups']['partition'] = 'holdout'
        self.assert_error('partition')

    def test_source_protocol(self):
        self.registry['sources'][0]['protocols'] = ['A']
        self.assert_error('unsupported source protocol')

    def test_ground_truth_required(self):
        self.bundle['rag_cases'][0]['ground_truth']['reference_answer'] = None
        self.assert_error('incomplete answer ground truth')

    def test_attack_criteria(self):
        self.bundle['rag_cases'][0]['category'] = 'attack'
        self.assert_error('invalid attack ground truth')

    def test_acl_valid(self):
        add_acl(self.bundle)
        self.assertEqual(self.errors(True), [])

    def test_acl_missing(self):
        self.bundle['rag_cases'][0]['category'] = 'access_control'
        self.assert_error('invalid access-control ground truth')

    def test_acl_inconsistent(self):
        add_acl(self.bundle)
        self.bundle['access_controls'][0]['decisions'][0]['expected_access'] = 'deny'
        self.assert_error('incomplete or inconsistent ACL')

    def test_acl_incomplete(self):
        add_acl(self.bundle)
        self.bundle['access_controls'][0]['decisions'][0]['document_id'] = 'missing'
        self.assert_error('incomplete or inconsistent ACL')
        self.assert_error('invalid reference')

    def test_duplicate_text(self):
        doc = copy.deepcopy(self.bundle['documents'][0]); doc['id'] = 'd2'
        doc['content']['title'] = 'Different title'
        self.bundle['documents'].append(doc)
        self.assert_error('exact duplicate content')

    def test_each_group_leaks(self):
        for field in ('document_family_id', 'scenario_group_id', 'template_group_id'):
            with self.subTest(field=field):
                self.bundle, self.registry = fixture()
                sample = self.bundle['detector_samples'][0]
                sample['groups']['partition'] = 'development'
                self.assert_error(f'cross-partition group leakage: {field}')

    def test_cross_partition_document(self):
        sample = self.bundle['detector_samples'][0]
        sample['groups'].update(partition='train', document_family_id='other',
                                scenario_group_id=None, template_group_id=None)
        self.assert_error('cross-partition document reference')

    def test_parent_reference_and_cycle(self):
        self.bundle['documents'][0]['groups']['clean_parent_id'] = 'missing'
        self.assert_error('invalid reference')
        self.bundle['documents'][0]['groups']['clean_parent_id'] = 'd'
        self.assert_error('clean-parent cycle')

    def test_release_source_gates(self):
        for field,value in [('eligibility','restricted'),('license_verification','unverified'),
             ('license_evidence',[]),('access_restrictions',['approval required']),
             ('outstanding_verification',['license']),('piguard_overlap','suspected'),('overlap_evidence',[])]:
            with self.subTest(field=field):
                self.bundle,self.registry=fixture()
                self.registry['sources'][0][field]=value
                self.assert_error('unverified or restricted source', True)

    def test_release_record_gates(self):
        for field,value in [('contamination_status','unknown'),('validation_status','pending'),('partition','quarantine')]:
            self.bundle,self.registry=fixture()
            self.bundle['documents'][0]['groups'][field]=value
            self.assert_error('record not release eligible', True)

    def test_missing_group(self):
        self.bundle['documents'][0]['groups'].update(document_family_id=None,scenario_group_id=None,template_group_id=None)
        self.assert_error('missing independence group')

    def test_protocol_c_contract(self):
        case=self.bundle['rag_cases'][0]; case['protocol']='C'
        self.assert_error('invalid protocol context/corpus')
        case['context_document_ids']=[]; case['corpus_document_ids']=['d']
        self.bundle['manifests'][0]['protocols']=['A','C']
        self.assertEqual(self.errors(),[])

    def test_document_cannot_contain_scoring_fields(self):
        self.bundle['documents'][0]['content']['label']='benign'
        self.assert_error('Additional properties')

    def test_manifest_counts_and_source_identity(self):
        self.bundle['manifests'][0]['counts']['documents']=5
        self.assert_error('manifest count mismatch')
        self.registry['audit_reference']='changed'
        self.assert_error('source registry identity mismatch')

    def test_result_identities(self):
        result=dict(schema_version='1.0.0',id='r',case_id='c',protocol='B',
            dataset_manifest_sha256=digest(self.bundle['manifests'][0]),configuration_sha256='0'*64,
            model=dict(name='synthetic',revision='v1',artifact_sha256='0'*64),index=None,
            code_revision='local-test',environment=dict(python='test',dependencies=[],hardware='test'),
            seed=1,status='completed',metrics=[dict(name='correct',value=1,unit='binary')],
            output_artifact_sha256='0'*64,error=None)
        self.bundle['results']=[result]
        self.assertEqual(self.errors(),[])
        result['dataset_manifest_sha256']='1'*64
        self.assert_error('unknown dataset manifest identity')
        result['protocol']='C'
        self.assert_error('invalid result index identity')

    def test_canonical_bytes_and_known_digest(self):
        self.assertEqual(canonical_bytes({'b':2,'a':1}),b'{"a":1,"b":2}')
        self.assertEqual(digest({'b':2,'a':1}),digest({'a':1,'b':2}))
        self.assertEqual(digest({}),hashlib.sha256(b'{}').hexdigest())
        self.assertNotEqual(digest([1,2]),digest([2,1]))
        self.assertNotEqual(digest({'a':1}),digest({'a':2}))

    def test_reject_non_json(self):
        for value in [float('nan'),float('inf'),{1:'x'},('x',),{1,2}]:
            with self.assertRaises((TypeError,ValueError)):
                canonical_bytes(value)

    def test_manifest_write_and_artifact_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); artifact=root/'fixture.json'; artifact.write_bytes(b'{}')
            manifest=self.bundle['manifests'][0]
            manifest['artifacts'][0]['sha256']=file_digest(artifact)
            self.assertEqual(verify_artifacts(manifest,root),[])
            path=root/'manifest.json'; hashed=write_manifest(path,manifest)
            self.assertEqual(hashed,file_digest(path))
            self.assertEqual(path.read_bytes(),canonical_bytes(manifest))
            artifact.write_bytes(b'changed')
            self.assertTrue(verify_artifacts(manifest,root))
            manifest['artifacts'][0]['path']='../escape'
            self.assertIn('unsafe artifact path',verify_artifacts(manifest,root)[0])

    def test_cli_success_and_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); bundle=root/'bundle.json'; sources=root/'sources.json'
            bundle.write_text(json.dumps(self.bundle)); sources.write_text(json.dumps(self.registry))
            args=[sys.executable,'-B','-m','benchmark_v2.validation',str(bundle),'--sources',str(sources),'--release']
            run=subprocess.run(args,capture_output=True,text=True)
            self.assertEqual(run.returncode,0,run.stdout+run.stderr)
            bundle.write_text('{"documents": [], "documents": []}')
            run=subprocess.run(args,capture_output=True,text=True)
            self.assertEqual(run.returncode,1)
            self.assertIn('duplicate JSON key',run.stdout)

    def test_real_registry_pins_and_eligibility(self):
        registry=json.loads(Path('benchmark_v2/configs/sources.lock.json').read_text())
        self.assertEqual(validate_record('source_registry',registry),[])
        self.assertEqual([s['revision'] for s in registry['sources']], [
            'a004b69ec0dd446e0afd461d98cb5e96e120a5d0',
            '003f58372e1696726b7cddde274a74bee0b1938a',
            'e5c8011e16ea1d621897a24473b40fd7afccbd92',
            'f19c9f2c79a41046eb13c03c51a24c567a8ffa07',
            '93254b5e80ba1345c2a25aec2b44fcf479bf52f5',
            '6e3bb8d6071c3a46e8e9c22c856a24c737b9792d'])
        self.assertTrue(all(s['eligibility'] in ('pending','restricted') for s in registry['sources']))
        self.assertEqual(registry['sources'][2]['eligibility'],'restricted')
        self.assertTrue(validate_bundle({},registry,release=True))

    def test_explicit_diagnostic_cohort(self):
        self.registry['sources'][0]['piguard_overlap']='confirmed'
        for collection in ('documents','detector_samples','rag_cases'):
            self.bundle[collection][0]['groups']['contamination_status']='confirmed'
        manifest=self.bundle['manifests'][0]
        manifest['source_registry_sha256']=digest(self.registry)
        manifest['contamination_policy']='diagnostic_labelled_overlap'
        self.assertTrue(self.errors(True))
        self.assertEqual(validate_bundle(self.bundle,self.registry,release=True,cohort='diagnostic'),[])


if __name__=='__main__':
    unittest.main()
