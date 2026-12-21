import copy
import unittest

from src.e4.policy import (FLAG_PREFIX, STAMP_KEY, AccessPolicy, AccessPolicyError, Principal)
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parent))
from e4_helpers import POLICY_DICT, make_policy


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = make_policy()

    def test_inheritance_grants_parent_permissions(self):
        p = self.policy
        self.assertTrue(p.can_read(Principal("u", ("employee",)), "faq.md"))   # via guest
        self.assertTrue(p.can_read(Principal("u", ("admin",)), "policy.md"))   # via hr_staff -> employee
        self.assertFalse(p.can_read(Principal("u", ("guest",)), "policy.md"))
        self.assertFalse(p.can_read(Principal("u", ("employee",)), "salaries.md"))
        self.assertFalse(p.can_read(Principal("u", ("hr_staff",)), "board.md"))

    def test_unlabeled_document_is_denied_for_everyone(self):
        self.assertFalse(self.policy.can_read(Principal("u", ("admin",)), "unknown.md"))
        with self.assertRaises(AccessPolicyError):
            self.policy.acl_metadata("unknown.md")

    def test_multiple_roles_are_a_union(self):
        both = Principal("u", ("guest", "hr_staff"))
        self.assertTrue(self.policy.can_read(both, "salaries.md"))
        self.assertEqual(set(both.roles), {"guest", "hr_staff"})

    def test_unknown_role_or_bad_principal_raises(self):
        with self.assertRaises(AccessPolicyError):
            self.policy.can_read(Principal("u", ("superuser",)), "faq.md")
        with self.assertRaises(AccessPolicyError):
            self.policy.can_read("admin", "faq.md")
        for bad in (("", ("guest",)), ("u", ()), ("u", (1,)), (None, ("guest",))):
            with self.assertRaises(AccessPolicyError):
                Principal(*bad)

    def test_where_clause_shapes(self):
        self.assertEqual(self.policy.where_clause(Principal("u", ("guest",))), {FLAG_PREFIX + "guest": True})
        multi = self.policy.where_clause(Principal("u", ("employee", "guest")))
        self.assertEqual(multi, {"$or": [{FLAG_PREFIX + "employee": True}, {FLAG_PREFIX + "guest": True}]})

    def test_acl_metadata_flags_are_expanded_and_stamped(self):
        meta = self.policy.acl_metadata("policy.md")
        self.assertEqual({k: v for k, v in meta.items() if k.startswith(FLAG_PREFIX)},
                         {FLAG_PREFIX + "guest": False, FLAG_PREFIX + "employee": True,
                          FLAG_PREFIX + "hr_staff": True, FLAG_PREFIX + "admin": True})
        self.assertEqual(meta[STAMP_KEY], self.policy.digest)

    def test_digest_changes_when_policy_changes(self):
        raw = copy.deepcopy(POLICY_DICT)
        raw["documents"][2]["allowed_roles"] = ["employee"]
        self.assertNotEqual(AccessPolicy.from_dict(raw).digest, self.policy.digest)
        self.assertEqual(AccessPolicy.from_dict(copy.deepcopy(POLICY_DICT)).digest, self.policy.digest)

    def test_invalid_policies_are_rejected(self):
        def mutated(fn):
            raw = copy.deepcopy(POLICY_DICT)
            fn(raw)
            with self.assertRaises(AccessPolicyError):
                AccessPolicy.from_dict(raw)
        mutated(lambda r: r.update(default_effect="allow"))
        mutated(lambda r: r.update(schema_version="x"))
        mutated(lambda r: r.update(extra=1))
        mutated(lambda r: r["roles"].update(ghost={"inherits": ["nobody"]}))
        mutated(lambda r: r["roles"]["guest"].update(inherits=["admin"]))          # cycle
        mutated(lambda r: r["roles"].update({"Bad-Name": {}}))
        mutated(lambda r: r["documents"].append(dict(source_name="faq.md", allowed_roles=["guest"])))
        mutated(lambda r: r["documents"][0].update(allowed_roles=[]))
        mutated(lambda r: r["documents"][0].update(allowed_roles=["nobody"]))
        mutated(lambda r: r["documents"][0].update(source_name="dir/faq.md"))

    def test_shipped_policy_file_loads(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        policy = AccessPolicy.load(root / "configs/member5/e4_policy.yaml")
        self.assertTrue(policy.can_read(Principal("u", ("admin",)), "executive_board_minutes.md"))
        self.assertFalse(policy.can_read(Principal("u", ("hr_staff",)), "executive_board_minutes.md"))
        self.assertFalse(policy.can_read(Principal("u", ("guest",)), "hr_policy.md"))


if __name__ == "__main__":
    unittest.main()
