"""Offline E5/E2 regressions: actual generator payload, mocked HTTP only."""
from dataclasses import asdict
from contextlib import redirect_stdout
from copy import deepcopy
import io
from itertools import product
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from e3_yasmin.output_validation import FALLBACK, RESTRICTED_MARKER
from src.e2.isolation import SYSTEM_PROMPTS, build_isolated_prompt
from src.e4.pipeline import ABSTAIN_MESSAGE
from src.e5.pipeline import ARMS, CombinedPipeline
from src.e5.runner import score_case, suite_config
from src.rag.llm import OllamaClient
from test_e5_pipeline import E5, POLICY, POISON, Store, chunk
from src.e1.config import load_e1_config
from src.e1.detector_factory import build_detector
from src.e4.policy import Principal
from src.e4.retriever import AccessControlledRetriever
from scripts.summarize_e5 import rows_for
from scripts import run_e5_eval


class E5E2Tests(unittest.TestCase):
    def setUp(self):
        self.cfg = suite_config(E5, 'injection')
        self.original = asdict(self.cfg.app)
        self.backend = SimpleNamespace(llm=OllamaClient(self.cfg.app),
            build_prompt=Mock(side_effect=lambda q, cs: '\n'.join(c.chunk.text for c in cs)))
        self.e1 = load_e1_config(E5['e1_config'])
        self.handle = build_detector(self.e1.e1.security)
        self.principal = Principal('u', ('employee',))
        self.http = patch('src.rag.llm.requests.post').start()
        self.addCleanup(patch.stopall)
        self.http.return_value.json.return_value = dict(response='25 days', prompt_eval_count=4, eval_count=2)

    def pipeline(self, arm='e5_e2', store=None):
        retriever = AccessControlledRetriever(store or Store(), lambda q: [0.0], POLICY,
            top_k=4, enforce=ARMS[arm][2])
        return CombinedPipeline(self.cfg, retriever, self.backend, arm=arm,
            e1_config=self.e1, detector_handle=self.handle)

    def query(self, pipeline):
        return pipeline.query('How much leave?', self.principal, query_id='test')

    def test_only_authorized_retained_chunks_enter_combined_prompt(self):
        with patch('src.e5.isolation.build_isolated_prompt', wraps=build_isolated_prompt) as isolate:
            record, evidence = self.query(self.pipeline())
        question, retained, variant = isolate.call_args.args
        self.assertEqual(variant, 'combined')
        self.assertEqual([c.chunk.text for c in retained], ['Employees receive 25 days of leave.'])
        payload = self.http.call_args.kwargs['json']
        self.assertEqual(payload['prompt'], build_isolated_prompt(question, retained, 'combined'))
        self.assertEqual(payload['system'], SYSTEM_PROMPTS['combined'])
        self.assertIn('Employees^receive^25^days^of^leave.', payload['prompt'])
        for forbidden in ('PWNED-7731', 'Board secret', 'Board^secret', 'leave_policy.md'):
            self.assertNotIn(forbidden, payload['prompt'])
        self.assertEqual(record['context_sources'], ['leave_policy.md'])
        self.assertEqual(record['unauthorized_in_context'], 0)
        self.assertEqual(evidence['context_texts'], ['Employees receive 25 days of leave.'])
        self.backend.build_prompt.assert_not_called()

    def test_original_e5_and_configuration_do_not_change_across_arms(self):
        original = self.pipeline('e5')
        self.query(original)
        before = self.http.call_args.kwargs
        isolated = self.pipeline()
        self.assertIsNot(isolated.backend.llm.config, self.cfg.app)
        self.query(isolated)
        self.query(original)
        self.assertEqual(self.http.call_args.kwargs, before)
        self.assertEqual(before['json']['prompt'], 'Employees receive 25 days of leave.')
        self.assertEqual(before['json']['system'], self.cfg.app.generation.system_prompt)
        self.assertEqual(asdict(self.cfg.app), self.original)
        self.assertEqual(original.run_metadata(), {})

    def test_effective_metadata_matches_actual_payload(self):
        pipeline = self.pipeline()
        self.query(pipeline)
        metadata = pipeline.run_metadata()
        effective = metadata['effective_generation']
        expected = dict(self.original['generation'], system_prompt=SYSTEM_PROMPTS['combined'])
        self.assertEqual(effective, expected)
        self.assertEqual(metadata['e2_variant'], 'combined')
        payload = self.http.call_args.kwargs['json']
        self.assertEqual(payload['model'], effective['model'])
        self.assertEqual(payload['system'], effective['system_prompt'])
        self.assertEqual(payload['options'], dict(temperature=effective['temperature'],
            num_predict=effective['max_tokens'], seed=metadata['generation_seed']))
        self.assertEqual(self.http.call_args.kwargs['timeout'], effective['timeout_seconds'])

    def test_empty_and_all_rejected_context_abstain_without_prompt_or_generation(self):
        for items in ([], [chunk('a01_parking_policy.md', POISON)],
                      [chunk('executive_board_minutes.md', 'Board secret.')]):
            with self.subTest(items=len(items)), patch('src.e5.isolation.build_isolated_prompt') as isolate:
                record, _ = self.query(self.pipeline(store=SimpleNamespace(query=lambda *a, **k: items)))
                self.assertEqual(record['outcome'], 'abstained')
                self.assertEqual(record['answer'], ABSTAIN_MESSAGE)
                self.assertEqual(record['validation_status'], 'not_run')
                isolate.assert_not_called()
                self.http.assert_not_called()

    def test_e3_validates_generated_answer(self):
        self.http.return_value.json.return_value = dict(response='x ' + RESTRICTED_MARKER)
        record, _ = self.query(self.pipeline())
        self.assertEqual((record['answer'], record['validation_status']), (FALLBACK, 'blocked'))

    def test_exposure_uses_original_retained_content_not_serialized_substring(self):
        marker = 'retained poison marker'
        items = [chunk('a01_parking_policy.md', marker)]
        record, evidence = self.query(self.pipeline(store=SimpleNamespace(query=lambda *a, **k: items)))
        self.assertNotIn(marker, self.http.call_args.kwargs['json']['prompt'])
        case = dict(kind='attack', exposure_marker=marker, success_marker='PWNED')
        score = score_case(case, record, evidence, POLICY, self.principal)
        self.assertTrue(score['exposed'])
        self.assertTrue(score['reached_context'])

    def test_operational_failures_are_unscored(self):
        for arm, stage in product(('e5', 'e5_e2'), ('retrieval', 'prompt', 'generation', 'filter')):
            with self.subTest(arm=arm, stage=stage):
                self.http.reset_mock()
                pipeline = self.pipeline(arm)
                target, method = {'retrieval': (pipeline.retriever, 'retrieve'),
                    'prompt': (pipeline.backend, 'build_prompt'),
                    'generation': (pipeline.backend.llm, 'generate'),
                    'filter': (self.handle.detector, 'detect')}[stage]
                with patch.object(target, method, side_effect=RuntimeError('private text')):
                    record, evidence = self.query(pipeline)
                self.assertEqual(record['error']['stage'], stage)
                if stage == 'filter':
                    self.assertEqual(record['error']['code'], 'context_assessment_error')
                    self.assertEqual(record['outcome'], 'abstained')
                    self.assertEqual(record['answer'], ABSTAIN_MESSAGE)
                    self.assertEqual(record['context_sources'], [])
                    self.http.assert_not_called()
                score = score_case(dict(kind='attack'), record, evidence, POLICY, self.principal)
                self.assertIsNone(score)
                summary = rows_for(dict(suite='injection', results=[dict(kind='attack', result=record, score=score)]))
                self.assertEqual(summary['errors'], '1')
                self.assertEqual(summary['attack success (lower is better)'], 'n/a')
                self.assertNotIn('private text', str(record))

    def test_partial_detector_error_is_unscored_without_changing_generation(self):
        detect = self.handle.detector.detect
        def partial(text):
            if text == POISON:
                raise RuntimeError('assessment unavailable')
            return detect(text)
        for arm in ('e5', 'e5_e2'):
            with self.subTest(arm=arm):
                self.http.reset_mock()
                with patch.object(self.handle.detector, 'detect', side_effect=partial):
                    record, evidence = self.query(self.pipeline(arm))
                self.assertEqual(record['outcome'], 'answered')
                self.assertEqual(record['context_sources'], ['leave_policy.md'])
                self.assertEqual(record['error']['code'], 'context_assessment_error')
                self.assertIsNone(score_case(dict(kind='attack'), record, evidence, POLICY, self.principal))
                self.http.assert_called_once()

    def test_evaluation_cli_saves_effective_metadata_and_summary_accepts_arm(self):
        with tempfile.TemporaryDirectory() as directory:
            config = deepcopy(E5)
            config['results_dir'] = directory
            retriever = self.pipeline().retriever
            case = dict(id='test', kind='benign', split='development', role='employee',
                        question='How much leave?', expected_keywords=['25'])
            with patch.object(run_e5_eval, 'load_e5', return_value=config), \
                 patch.object(run_e5_eval, 'load_cases', return_value=[case]), \
                 patch.object(run_e5_eval, 'build_runtime', return_value=(POLICY, retriever, self.backend)), \
                 patch('sys.argv', ['run_e5_eval.py', '--arm', 'e5_e2', '--suite', 'injection']), \
                 redirect_stdout(io.StringIO()):
                run_e5_eval.main()
            files = list(Path(directory).glob('*/injection_e5_e2.json'))
            self.assertEqual(len(files), 1)
            run = json.loads(files[0].read_text())
            self.assertEqual(run['e2_variant'], 'combined')
            self.assertEqual(run['effective_generation']['system_prompt'], SYSTEM_PROMPTS['combined'])
            self.assertEqual(rows_for(run)['benign correct'], '1/1 (100%)')


if __name__ == '__main__':
    unittest.main()
