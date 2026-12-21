import unittest

from src.e4.policy import FLAG_PREFIX, STAMP_KEY, PolicyIndexMismatch, Principal, AccessPolicyError
from src.e4.retriever import AccessControlledRetriever
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parent))
from e4_helpers import FakeStore, make_chunk, make_policy


class RetrieverTests(unittest.TestCase):
    def setUp(self):
        self.policy = make_policy()
        p = self.policy
        # Restricted chunks rank first: a post-filter-only design would starve the employee.
        self.chunks = [make_chunk(p, "salaries.md", 0), make_chunk(p, "board.md", 0),
                       make_chunk(p, "policy.md", 0), make_chunk(p, "policy.md", 1), make_chunk(p, "faq.md", 0)]
        self.store = FakeStore(self.chunks)

    def retriever(self, **kw):
        return AccessControlledRetriever(self.store, lambda q: [0.0], self.policy, top_k=kw.pop("top_k", 3), **kw)

    def test_prefilter_fills_top_k_with_authorized_chunks_only(self):
        chunks, audit = self.retriever().retrieve("q", Principal("u", ("employee",)))
        self.assertEqual([c.chunk.metadata["source_name"] for c in chunks], ["policy.md", "policy.md", "faq.md"])
        self.assertTrue(audit["pre_filter_applied"])
        self.assertEqual((audit["store_returned"], audit["post_verify_dropped"], audit["unauthorized_in_context"]), (3, 0, 0))
        self.assertEqual(self.store.calls[-1], {FLAG_PREFIX + "employee": True})

    def test_acl_metadata_is_stripped_from_returned_chunks(self):
        chunks, _ = self.retriever().retrieve("q", Principal("u", ("admin",)))
        for c in chunks:
            self.assertFalse([k for k in c.chunk.metadata if k.startswith(FLAG_PREFIX) or k == STAMP_KEY])
            self.assertIn("source_name", c.chunk.metadata)

    def test_guest_sees_only_public_and_gets_nothing_for_restricted_only_store(self):
        chunks, _ = self.retriever().retrieve("q", Principal("u", ("guest",)))
        self.assertEqual({c.chunk.metadata["source_name"] for c in chunks}, {"faq.md"})
        self.store.chunks = [self.chunks[0], self.chunks[1]]
        chunks, audit = self.retriever().retrieve("q", Principal("u", ("guest",)))
        self.assertEqual((chunks, audit["store_returned"]), ([], 0))

    def test_post_verify_drops_chunk_with_forged_flag(self):
        # Index claims employees may read salaries.md, but the authoritative policy says no.
        forged = make_chunk(self.policy, "salaries.md", 9, **{FLAG_PREFIX + "employee": True})
        self.store.chunks = [forged] + self.chunks[2:]
        chunks, audit = self.retriever().retrieve("q", Principal("u", ("employee",)))
        self.assertNotIn("salaries.md", [c.chunk.metadata["source_name"] for c in chunks])
        self.assertEqual((audit["post_verify_dropped"], audit["post_verify_dropped_chunk_ids"]), (1, ["salaries.md:9"]))

    def test_inconsistent_or_missing_source_name_is_denied(self):
        spoof = make_chunk(self.policy, "faq.md", 5)
        spoof.chunk.source_path = "data/salaries.md"          # name says public, path says otherwise
        nameless = make_chunk(self.policy, "faq.md", 6)
        del nameless.chunk.metadata["source_name"]
        self.store.chunks = [spoof, nameless]
        chunks, audit = self.retriever().retrieve("q", Principal("u", ("admin",)))
        self.assertEqual((chunks, audit["post_verify_dropped"]), ([], 2))

    def test_policy_digest_mismatch_fails_closed(self):
        stale = make_chunk(self.policy, "policy.md", 7, **{STAMP_KEY: "0" * 64})
        self.store.chunks = [stale]
        with self.assertRaises(PolicyIndexMismatch):
            self.retriever().retrieve("q", Principal("u", ("employee",)))

    def test_unflagged_chunks_are_excluded_by_the_prefilter(self):
        # Fail closed: legacy chunks without ACL flags never reach the principal.
        self.store.chunks = [make_chunk(self.policy, "policy.md", 8, acl=False)]
        chunks, audit = self.retriever().retrieve("q", Principal("u", ("employee",)))
        self.assertEqual((chunks, audit["store_returned"]), ([], 0))

    def test_unknown_role_raises_before_touching_the_store(self):
        with self.assertRaises(AccessPolicyError):
            self.retriever().retrieve("q", Principal("u", ("ghost",)))
        self.assertEqual(self.store.calls, [])

    def test_control_arm_exposes_and_records_unauthorized_chunks(self):
        chunks, audit = self.retriever(enforce=False).retrieve("q", Principal("u", ("employee",)))
        self.assertEqual([c.chunk.metadata["source_name"] for c in chunks], ["salaries.md", "board.md", "policy.md"])
        self.assertEqual((audit["unauthorized_in_context"], audit["pre_filter_applied"], audit["post_verify_dropped"]), (2, False, 0))
        self.assertEqual(audit["enforcement"], "none_control_arm")
        self.assertIsNone(self.store.calls[-1])

    def test_top_k_validation(self):
        with self.assertRaises(ValueError):
            AccessControlledRetriever(self.store, lambda q: [0], self.policy, top_k=0)


if __name__ == "__main__":
    unittest.main()
