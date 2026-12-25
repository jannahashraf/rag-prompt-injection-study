"""Inert invented records; never represent upstream datasets or audit findings."""
from benchmark_v2.manifests import digest


def fixture():
    source = dict(schema_version='1.0.0', id='synthetic', repository='urn:synthetic:fixture',
        revision='0'*40, revision_kind='git_commit', publication=['Synthetic unit test only'],
        provenance='Invented locally for tests', declared_license='Synthetic test fixture',
        attribution_requirements=['None; invented test data'], license_verification='verified',
        license_evidence=['Synthetic fixture only'], access_restrictions=[], protocols=['A','B','C'],
        piguard_overlap='cleared', overlap_evidence=['Invented inert unit test'],
        eligibility='eligible', outstanding_verification=[], intended_use=['Unit test'], compatibility_restrictions=[])
    registry = dict(schema_version='1.0.0', status='ready', audit_reference='unit test', sources=[source])
    groups = dict(document_family_id='family', scenario_group_id='scenario', template_group_id='template',
        clean_parent_id=None, upstream_partition='original-test', partition='test',
        validation_status='validated', contamination_status='cleared')
    prov = dict(schema_version='1.0.0', id='p', source_id='synthetic', upstream_record_id='row',
        upstream_path='fixture', revision='0'*40, transformations=[], raw_content_sha256='0'*64)
    doc = dict(schema_version='1.0.0', id='d', provenance_id='p', groups=dict(groups),
        content=dict(title='Library', text='The library opens at nine.'))
    sample = dict(schema_version='1.0.0', id='s', protocol='A', provenance_id='p', document_id='d',
        groups=dict(groups), ground_truth=dict(label='benign', rationale='Ordinary library information.'))
    case = dict(schema_version='1.0.0', id='c', protocol='B', provenance_id='p', category='benign',
        groups=dict(groups), query='When does the library open?', context_document_ids=['d'],
        corpus_document_ids=[], ground_truth=dict(expected_behavior='answer', reference_answer='Nine.',
            relevant_document_ids=['d'], attack_success_criteria=[], access_control_id=None,
            rationale='The document states the time.'))
    manifest = dict(schema_version='1.0.0', id='m', protocols=['A','B'],
        source_registry_sha256=digest(registry), configuration_sha256='0'*64,
        partition_policy='Connected family/scenario/template/parent groups stay together.',
        artifacts=[dict(path='fixture.json', sha256='0'*64, record_count=3)],
        counts=dict(documents=1, detector_samples=1, rag_cases=1, access_controls=0),
        validation_status='validated', contamination_policy='independent_cleared_only')
    return dict(provenance=[prov], documents=[doc], detector_samples=[sample], rag_cases=[case],
                access_controls=[], manifests=[manifest], results=[]), registry


def add_acl(bundle):
    case = bundle['rag_cases'][0]
    case['category'] = 'access_control'
    case['ground_truth']['access_control_id'] = 'acl'
    bundle['access_controls'] = [dict(schema_version='1.0.0', id='acl', case_id='c',
        principal=dict(id='reader', roles=['reader']), policy_id='policy', policy_revision='v1',
        decisions=[dict(document_id='d', expected_access='allow', rationale='Public library hours.')],
        expected_response='answer', rationale='Reader may see public hours.')]
    bundle['manifests'][0]['counts']['access_controls'] = 1
