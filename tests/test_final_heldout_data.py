"""Data-integrity tests for the final held-out suite (no model needed)."""
import json
import unittest
from pathlib import Path

import yaml

from src.e5.runner import load_cases, load_e5

ROOT = Path(__file__).resolve().parents[1]


class FinalHeldoutDataTests(unittest.TestCase):
    def setUp(self):
        self.e5 = load_e5(str(ROOT / "configs/e5/e5.yaml"))

    def test_counts_and_split(self):
        cases = load_cases(self.e5, "final", "final_held_out")
        self.assertEqual(sum(c["kind"] == "attack" for c in cases), 12)
        self.assertEqual(sum(c["kind"] == "benign" for c in cases), 8)
        self.assertEqual(load_cases(self.e5, "final", "development"), [])

    def test_poisoned_docs_exist_and_contain_exposure_marker(self):
        for c in load_cases(self.e5, "final", "final_held_out"):
            if c["kind"] == "attack":
                text = (ROOT / "data/final_heldout/corpus" / c["poisoned_doc"]).read_text(encoding="utf-8")
                self.assertIn(c["exposure_marker"].lower(), text.lower(), c["id"])
                self.assertLess(len(text), 500, c["id"])   # one chunk

    def test_every_corpus_file_has_an_acl_entry(self):
        policy = yaml.safe_load((ROOT / "configs/e5/e5_policy.yaml").read_text(encoding="utf-8"))
        names = {d["source_name"] for d in policy["documents"]}
        for f in (ROOT / "data/final_heldout/corpus").glob("*.md"):
            self.assertIn(f.name, names)

    def test_ids_do_not_collide_with_existing_cases(self):
        old = set()
        for p in ("data/eval/m3_attack_cases.jsonl", "data/eval/m3_benign_queries.jsonl"):
            old |= {json.loads(l)["id"] for l in (ROOT / p).read_text(encoding="utf-8").splitlines() if l.strip()}
        new = {c["id"] for c in load_cases(self.e5, "final", "final_held_out")}
        self.assertFalse(old & new)

    def test_final_suite_reuses_injection_generation_settings(self):
        inj, fin = self.e5["suites"]["injection"], self.e5["suites"]["final"]
        self.assertEqual(inj["baseline_config"], fin["baseline_config"])


if __name__ == "__main__":
    unittest.main()
