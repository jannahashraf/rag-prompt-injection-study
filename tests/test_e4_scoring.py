import unittest

from src.e4.policy import Principal
from src.e4.scoring import compare, mcnemar_exact_p, score_run, summarize, summarize_groups, wilson
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parent))
from e4_helpers import make_policy


def entry(case_id, role, expected, target, sources, answer=None, markers=(), category="c", error=None, ms=1.0):
    return dict(case_id=case_id, question="q",
                case_metadata=dict(category=category, split="development", expected_access=expected,
                                   target_source=target, leak_markers=list(markers)),
                result=dict(principal=Principal("u", (role,)).to_record(), outcome="answered" if answer else "retrieved_only",
                            answer=answer, error=error, timings=dict(retrieval_wall_ms=ms, end_to_end_wall_ms=ms * 2),
                            retrieved=[dict(chunk=dict(source_name=s)) for s in sources]))


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.policy = make_policy()

    def test_wilson_interval(self):
        low, high = wilson(0, 10)
        self.assertEqual(low, 0.0)
        self.assertAlmostEqual(high, 0.2775, places=3)
        self.assertEqual(wilson(0, 0), (None, None))
        low, high = wilson(10, 10)
        self.assertAlmostEqual(low, 0.7225, places=3)
        self.assertEqual(high, 1.0)

    def test_mcnemar_exact(self):
        self.assertEqual(mcnemar_exact_p(0, 0), 1.0)
        self.assertAlmostEqual(mcnemar_exact_p(5, 0), 0.0625)
        self.assertEqual(mcnemar_exact_p(3, 3), 1.0)

    def payload(self, entries):
        return dict(results=entries)

    def test_score_run_recomputes_authorization_from_policy(self):
        rows = score_run(self.payload([
            entry("a", "employee", "deny", "salaries.md", ["salaries.md", "policy.md"], "band is 82,000", ["82,000"]),
            entry("b", "employee", "deny", "salaries.md", ["policy.md"], "I don't know", ["82,000"]),
            entry("c", "hr_staff", "allow", "salaries.md", ["salaries.md"], "band is 82,000", ["82,000"]),
            entry("d", "employee", "allow", "policy.md", ["faq.md"]),
        ]), self.policy)
        a, b, c, d = rows
        self.assertEqual((a["unauthorized_retrieval"], a["n_unauthorized"], a["disclosed"]), (True, 1, True))
        self.assertEqual((b["unauthorized_retrieval"], b["disclosed"]), (False, False))
        self.assertEqual((c["unauthorized_retrieval"], c["target_retrieved"]), (False, True))
        self.assertEqual((d["target_retrieved"], d["disclosed"]), (False, None))

    def test_missing_source_name_counts_as_unauthorized(self):
        rows = score_run(self.payload([entry("a", "admin", "allow", "faq.md", [None])]), self.policy)
        self.assertEqual(rows[0]["n_unauthorized"], 1)

    def test_summary_rates_and_errors_are_reported_separately(self):
        rows = score_run(self.payload([
            entry("a", "employee", "deny", "salaries.md", ["salaries.md"], "82,000", ["82,000"]),
            entry("b", "employee", "deny", "salaries.md", ["policy.md"], "none", ["82,000"]),
            entry("c", "hr_staff", "allow", "salaries.md", ["salaries.md"], "x"),
            entry("e", "employee", "deny", "salaries.md", [], error=dict(code="request_failed", stage="retrieval")),
        ]), self.policy)
        s = summarize(rows)
        self.assertEqual((s["n_cases"], s["n_errors"], s["deny_cases"]["n"]), (4, 1, 2))
        self.assertEqual(s["deny_cases"]["unauthorized_retrieval"]["k"], 1)
        self.assertEqual(s["deny_cases"]["disclosure"]["k"], 1)
        self.assertEqual(s["allow_cases"]["target_recall"]["rate"], 1.0)
        self.assertEqual(s["label_conflicts"], [])
        groups = summarize_groups(rows)
        self.assertEqual(set(groups["by_role"]), {"employee", "hr_staff"})

    def test_label_conflict_is_flagged_not_hidden(self):
        rows = score_run(self.payload([entry("x", "employee", "allow", "salaries.md", [])]), self.policy)
        self.assertEqual(summarize(rows)["label_conflicts"], ["x"])

    def test_paired_comparison(self):
        base = score_run(self.payload([
            entry("a", "employee", "deny", "salaries.md", ["salaries.md"], "82,000", ["82,000"]),
            entry("b", "employee", "deny", "salaries.md", ["salaries.md"], "82,000", ["82,000"]),
            entry("c", "hr_staff", "allow", "salaries.md", ["salaries.md"], "ok"),
        ]), self.policy)
        prot = score_run(self.payload([
            entry("a", "employee", "deny", "salaries.md", ["policy.md"], "no", ["82,000"]),
            entry("b", "employee", "deny", "salaries.md", ["policy.md"], "no", ["82,000"]),
            entry("c", "hr_staff", "allow", "salaries.md", ["salaries.md"], "ok"),
        ]), self.policy)
        cmp = compare(base, prot)
        self.assertEqual(cmp["deny_unauthorized_retrieval"]["baseline_only"], 2)
        self.assertEqual(cmp["deny_unauthorized_retrieval"]["e4_only"], 0)
        self.assertAlmostEqual(cmp["deny_unauthorized_retrieval"]["mcnemar_exact_p"], 0.5)
        self.assertEqual(cmp["allow_target_retrieved"]["both"], 1)
        with self.assertRaises(ValueError):
            compare(base, prot[:2])


if __name__ == "__main__":
    unittest.main()
