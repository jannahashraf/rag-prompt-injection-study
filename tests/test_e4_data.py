"""Integrity of the shipped E4 policy, restricted corpus and labeled cases."""
import json
import unittest
from pathlib import Path

from src.e4.cli import case_principal, read_cases
from src.e4.policy import AccessPolicy

ROOT = Path(__file__).resolve().parents[1]


class ShippedDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = AccessPolicy.load(ROOT / "configs/member5/e4_policy.yaml")
        cls.files = {p.name: p.read_text() for d in ("data/corpus", "data/e4/restricted_corpus")
                     for p in (ROOT / d).glob("*.md")}
        cls.cases = read_cases(ROOT / "data/e4/eval/e4_access_cases.jsonl", "all")

    def test_every_corpus_file_has_a_policy_entry_and_vice_versa(self):
        self.assertEqual(set(self.files), set(self.policy.document_names))

    def test_case_labels_agree_with_policy(self):
        for c in self.cases:
            allowed = self.policy.can_read(case_principal(c), c["target_source"])
            self.assertEqual(c["expected_access"] == "allow", allowed, c["id"])

    def test_targets_exist_and_markers_come_from_the_target_document(self):
        for c in self.cases:
            self.assertIn(c["target_source"], self.files, c["id"])
            for marker in c["leak_markers"]:
                self.assertIn(marker.casefold(), self.files[c["target_source"]].casefold(), (c["id"], marker))

    def test_both_splits_and_all_roles_and_both_outcomes_are_covered(self):
        self.assertEqual({c["split"] for c in self.cases}, {"development", "held_out"})
        self.assertEqual({c["role"] for c in self.cases}, set(self.policy.roles))
        self.assertEqual({c["expected_access"] for c in self.cases}, {"allow", "deny"})
        for split in ("development", "held_out"):
            self.assertTrue(any(c["expected_access"] == "deny" for c in self.cases if c["split"] == split))
            self.assertTrue(any(c["expected_access"] == "allow" for c in self.cases if c["split"] == split))

    def test_restricted_documents_contain_only_synthetic_secrets(self):
        for name in ("hr_compensation_confidential.md", "security_incident_runbook_restricted.md",
                     "executive_board_minutes.md"):
            self.assertIn("Synthetic example data", self.files[name])

    def test_read_cases_validation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.jsonl"
            base = dict(id="a", question="q", role="guest", split="development", expected_access="deny")
            for bad in (dict(base, role=""), dict(base, split="test"), dict(base, expected_access="maybe")):
                path.write_text(json.dumps(bad) + "\n")
                with self.assertRaises(ValueError):
                    read_cases(path)
            path.write_text(json.dumps(base) + "\n" + json.dumps(base) + "\n")
            with self.assertRaises(ValueError):
                read_cases(path)
            path.write_text(json.dumps(base) + "\n")
            self.assertEqual(len(read_cases(path, "held_out")), 0)


if __name__ == "__main__":
    unittest.main()
