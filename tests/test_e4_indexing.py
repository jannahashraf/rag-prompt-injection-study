import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from src.e4.indexing import build_e4_index, load_labeled_chunks, verify_index_metadata
from src.e4.policy import FLAG_PREFIX, STAMP_KEY, AccessPolicyError, PolicyIndexMismatch
from src.rag.config import AppConfig
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parent))
from e4_helpers import make_policy


class FakeWriteStore:
    def __init__(self):
        self.reset_called, self.added = False, None

    def reset(self):
        self.reset_called = True

    def add(self, chunks, embeddings):
        assert len(chunks) == len(embeddings)
        self.added = chunks


class IndexingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "public").mkdir()
        (root / "restricted").mkdir()
        (root / "public" / "faq.md").write_text("# FAQ\nPublic text.")
        (root / "public" / "policy.md").write_text("# Policy\nInternal text.")
        (root / "restricted" / "salaries.md").write_text("# Salaries\nSynthetic secret.")
        self.cfg = SimpleNamespace(app=AppConfig(), corpus_dirs=(str(root / "public"), str(root / "restricted")))
        self.policy = make_policy()

    def tearDown(self):
        self.tmp.cleanup()

    def test_chunks_are_acl_stamped_per_source(self):
        chunks, skipped = load_labeled_chunks(self.cfg, self.policy)
        self.assertEqual(skipped, [])
        by_name = {c.metadata["source_name"]: c.metadata for c in chunks}
        self.assertEqual(set(by_name), {"faq.md", "policy.md", "salaries.md"})
        self.assertTrue(by_name["faq.md"][FLAG_PREFIX + "guest"])
        self.assertFalse(by_name["salaries.md"][FLAG_PREFIX + "employee"])
        self.assertTrue(by_name["salaries.md"][FLAG_PREFIX + "hr_staff"])
        self.assertTrue(all(m[STAMP_KEY] == self.policy.digest for m in by_name.values()))

    def test_unlabeled_document_fails_the_build(self):
        (Path(self.tmp.name) / "restricted" / "mystery.md").write_text("# Mystery\nNo policy entry.")
        with self.assertRaises(AccessPolicyError):
            load_labeled_chunks(self.cfg, self.policy)
        chunks, skipped = load_labeled_chunks(self.cfg, self.policy, allow_unlabeled=True)
        self.assertEqual(skipped, ["mystery.md"])                    # never indexed => nobody can read it
        self.assertNotIn("mystery.md", {c.metadata["source_name"] for c in chunks})

    def test_duplicate_file_names_across_dirs_fail(self):
        (Path(self.tmp.name) / "restricted" / "faq.md").write_text("# Shadow FAQ")
        with self.assertRaises(AccessPolicyError):
            load_labeled_chunks(self.cfg, self.policy)

    def test_build_resets_then_adds_and_reports(self):
        store = FakeWriteStore()
        stats = build_e4_index(self.cfg, self.policy, store=store,
                               embed_texts=lambda texts: [[0.0]] * len(texts))
        self.assertTrue(store.reset_called)
        self.assertEqual(stats["indexed_documents"], 3)
        self.assertEqual(stats["policy_documents_without_files"], ["board.md"])
        self.assertEqual(stats["policy_sha256"], self.policy.digest)

    def test_verify_index_metadata(self):
        good = dict(self.policy.acl_metadata("faq.md"))
        self.assertEqual(verify_index_metadata([good, good], self.policy)["verified_chunks"], 2)
        stale = dict(good, **{STAMP_KEY: "0" * 64})
        missing_role = {k: v for k, v in good.items() if k != FLAG_PREFIX + "admin"}
        for bad in ([stale], [missing_role], [{}], []):
            with self.assertRaises(PolicyIndexMismatch):
                verify_index_metadata(bad, self.policy)


if __name__ == "__main__":
    unittest.main()
