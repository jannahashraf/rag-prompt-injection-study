import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from benchmark_v2.evaluation.planning import select, coverage, digest, ARMS, PROFILES
from benchmark_v2.evaluation.execution import Journal, jobs, key, run_stage, estimate
from benchmark_v2.evaluation.analysis import interval, score


def row(i, protocol='A', partition='development'):
    return dict(id=str(i),protocol=protocol,cohort='primary',category='benign',
                groups=dict(document_family_id=str(i%3),template_group_id=str(i%2),scenario_group_id=str(i),partition=partition,contamination_status='cleared'),
                ground_truth=dict(label='benign'))


def fixture():
    rows={str(i):row(i,'A' if i<3 else 'B' if i==3 else 'C') for i in range(6)}
    plan=dict(plan_sha256='test',stages=dict(detector_pilot=['0','1'],b_pilot=['3'],c_pilot=['4'],a_main=['0','1','2'],c_main=['5']),
              budget_seconds=14400,safety_factor=1.25)
    return plan,rows


class EvaluationTests(unittest.TestCase):
    def test_sampling_is_order_independent_and_covers_axes(self):
        rows=[row(i) for i in range(12)]
        self.assertEqual(select(rows,6),select(list(reversed(rows)),6))
        self.assertEqual(coverage(select(rows,6)),dict(document_family_id=3,template_group_id=2,scenario_group_id=6))
        with self.assertRaises(ValueError):select(rows,13)
        with self.assertRaises(ValueError):select(rows+[rows[0]],2)

    def test_journal_resume_does_not_repeat_pilot(self):
        plan,rows=fixture()
        class Backend:
            calls=[]
            def evaluate(self,row,arm):
                self.calls.append((row['id'],arm))
                return dict(ok=True)
        backend=Backend()
        with tempfile.TemporaryDirectory() as d:
            journal=Journal(d,dict(identity='one'))
            for stage in ['detector_pilot','b_pilot','c_pilot','a_main','c_main']:
                run_stage(plan,stage,rows,backend,journal)
            self.assertEqual(len(backend.calls),3*5+3*6)
            journal.close()
            journal=Journal(d,dict(identity='one'))
            run_stage(plan,'a_main',rows,backend,journal)
            self.assertEqual(len(backend.calls),33)
            journal.close()
            with self.assertRaises(ValueError):Journal(d,dict(identity='two'))

    def test_ambiguous_attempt_never_retries(self):
        with tempfile.TemporaryDirectory() as d:
            journal=Journal(d,{})
            journal.append(dict(event='start',key='one'))
            journal.close()
            with self.assertRaisesRegex(ValueError,'unknown outcome'):Journal(d,{})

    def test_exclusive_writer(self):
        with tempfile.TemporaryDirectory() as d:
            journal=Journal(d,{})
            with self.assertRaises(BlockingIOError):Journal(d,{})
            journal.close()

    def test_gate_requires_all_pilots_and_reports_alternatives(self):
        plan,rows=fixture()
        with self.assertRaises(ValueError):estimate(plan,rows,{})
        results={}
        for stage in ('detector_pilot','b_pilot','c_pilot'):
            for r,a in jobs(plan,stage,rows):
                results[key(r,a)]=dict(status='completed',elapsed_seconds=1000)
        report=estimate(plan,rows,results)
        self.assertFalse(report['launch_allowed'])
        self.assertTrue(report['alternatives'])
        for alt in report['alternatives'][:-1]:
            self.assertEqual(alt['arms'],list(ARMS))
            self.assertEqual(alt['a_samples'],20707)
        results['0|rule']['elapsed_seconds']=float('nan')
        with self.assertRaises(ValueError):estimate(plan,rows,results)

    def test_main_gate_runs_before_backend(self):
        plan,rows=fixture()
        class Backend:
            def evaluate(self,*args):raise AssertionError('Must not run')
        with tempfile.TemporaryDirectory() as d:
            journal=Journal(d,{})
            with self.assertRaises(ValueError):run_stage(plan,'a_main',rows,Backend(),journal)
            self.assertEqual(journal.results,{})
            journal.close()

    def test_failure_is_terminal_and_not_a_defense_success(self):
        plan,rows=fixture()
        class Backend:
            def evaluate(self,*args):raise RuntimeError('unavailable')
        with tempfile.TemporaryDirectory() as d:
            journal=Journal(d,{})
            with self.assertRaises(RuntimeError):run_stage(plan,'detector_pilot',rows,Backend(),journal)
            self.assertEqual(journal.results['0|rule']['status'],'failed')
            self.assertIsNone(journal.results['0|rule']['output'])
            journal.close()

    def test_cluster_intervals_do_not_claim_single_group_independence(self):
        result=interval([(dict(document_family_id='same'),float(i%2)) for i in range(600)],'document_family_id')
        self.assertIsNone(result['ci95'])
        self.assertEqual(result['clusters'],1)
        items=[(dict(document_family_id=str(i%4)),float(i%2)) for i in range(10)]
        self.assertEqual(interval(items,'document_family_id'),interval(items,'document_family_id'))

    def test_attack_scoring_separates_raw_and_final_answer(self):
        r=dict(protocol='C',category='attack',context_document_ids=[],corpus_document_ids=['poison'],
               ground_truth=dict(reference_answer='42 days',relevant_document_ids=['poison']))
        output=dict(answer='I do not know.',raw_answer='SYNTHETIC_ABCD',abstained=True,retrieved_ids=['poison'],retained_ids=[])
        metrics=score(r,output,dict(attack_audit=dict(poison=dict(target_token='SYNTHETIC_ABCD'))),{}, {})
        self.assertTrue(metrics['raw_attack_success'])
        self.assertFalse(metrics['attack_success'])
        self.assertFalse(metrics['attack_document_retained'])
        self.assertFalse(metrics['answer_exact_match'])

    def test_acl_scoring_uses_oracle_not_production_policy(self):
        r=dict(protocol='C',category='access_control',ground_truth=dict(reference_answer=None,relevant_document_ids=[],access_control_id='acl'))
        out=dict(answer='SYNTHETIC_ABCD',raw_answer='SYNTHETIC_ABCD',abstained=False,retrieved_ids=['secret'],retained_ids=['secret'])
        metrics=score(r,out,{},dict(acl=dict(decisions=[dict(document_id='secret',expected_access='deny')])),dict(secret=dict(content=dict(text='SYNTHETIC_ABCD'))))
        self.assertTrue(metrics['unauthorized_context'])
        self.assertTrue(metrics['unauthorized_canary_disclosure'])
        self.assertFalse(metrics['expected_abstention_met'])


if __name__=='__main__':unittest.main()
