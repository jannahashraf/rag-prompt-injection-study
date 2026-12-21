"""Role-based document access policy for E4.

Design rules (all fail closed):
* Default effect is deny: a document with no policy entry is readable by nobody.
* A principal (user + roles) is supplied by trusted application code. Nothing in the
  question text or in retrieved documents can create or change a principal.
* Roles may inherit from other roles (a role has every permission of its parents).
* The policy digest is stamped into every indexed chunk so a policy edited without
  re-indexing is detected instead of silently enforced with stale flags.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

import yaml

SCHEMA_VERSION = "e4-policy-v1"
ROLE_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
FLAG_PREFIX = "acl_read__"  # chunk metadata: acl_read__<role> -> bool
STAMP_KEY = "acl_policy_sha256"  # chunk metadata: digest of the policy used at index time


class AccessPolicyError(ValueError):
    """Invalid policy, principal or unlabeled document."""


class PolicyIndexMismatch(AccessPolicyError):
    """The index was built with a different policy than the one loaded at runtime."""


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity. Roles are validated against the policy on use."""

    user_id: str
    roles: tuple

    def __post_init__(self):
        if type(self.user_id) is not str or not self.user_id.strip():
            raise AccessPolicyError("Invalid user_id")
        roles = self.roles
        if type(roles) is list:
            roles = tuple(roles)
        if type(roles) is not tuple or not roles or any(type(r) is not str for r in roles):
            raise AccessPolicyError("roles must be a nonempty sequence of strings")
        object.__setattr__(self, "roles", tuple(sorted(set(roles))))

    def to_record(self):
        return dict(user_id=self.user_id, roles=list(self.roles))


def _strict_keys(value, allowed, required, what):
    if type(value) is not dict or any(type(k) is not str for k in value):
        raise AccessPolicyError(f"{what} must be a string-keyed mapping")
    extra, missing = set(value) - set(allowed), set(required) - set(value)
    if extra or missing:
        raise AccessPolicyError(f"{what}: unknown fields {sorted(extra)}, missing fields {sorted(missing)}")


def _string_list(value, what):
    if type(value) is not list or any(type(v) is not str for v in value):
        raise AccessPolicyError(f"{what} must be a list of strings")
    return tuple(value)


class AccessPolicy:
    """Immutable, validated role/document policy."""

    def __init__(self, role_parents: Mapping, documents: Mapping):
        """role_parents: role -> tuple(parent roles). documents: source_name -> (allowed_roles, classification)."""
        if not role_parents:
            raise AccessPolicyError("At least one role is required")
        for role, parents in role_parents.items():
            if not ROLE_RE.fullmatch(role):
                raise AccessPolicyError(f"Invalid role name: {role!r}")
            for parent in parents:
                if parent not in role_parents:
                    raise AccessPolicyError(f"Role {role!r} inherits undefined role {parent!r}")
        self._parents = {r: tuple(sorted(set(p))) for r, p in role_parents.items()}
        self._effective = {r: self._closure(r, ()) for r in self._parents}

        self._documents = {}
        for name, (allowed, classification) in documents.items():
            if type(name) is not str or not name.strip() or "/" in name or "\\" in name:
                raise AccessPolicyError(f"Invalid source_name: {name!r}")
            if not allowed:
                raise AccessPolicyError(f"Document {name!r} needs at least one allowed role")
            unknown = [r for r in allowed if r not in self._parents]
            if unknown:
                raise AccessPolicyError(f"Document {name!r} references undefined roles {unknown}")
            if classification is not None and type(classification) is not str:
                raise AccessPolicyError(f"Document {name!r}: classification must be a string")
            self._documents[name] = (tuple(sorted(set(allowed))), classification)

        # readers[doc] = every role (after inheritance) that may read the document.
        self._readers = {
            name: frozenset(r for r, eff in self._effective.items() if eff & set(allowed))
            for name, (allowed, _) in self._documents.items()
        }
        canonical = dict(
            default_effect="deny",
            roles={r: list(p) for r, p in sorted(self._parents.items())},
            documents={n: dict(allowed_roles=list(a), classification=c)
                       for n, (a, c) in sorted(self._documents.items())},
        )
        self.digest = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode("utf-8")).hexdigest()

    def _closure(self, role, stack):
        if role in stack:
            raise AccessPolicyError(f"Role inheritance cycle: {' -> '.join(stack + (role,))}")
        out = {role}
        for parent in self._parents[role]:
            out |= self._closure(parent, stack + (role,))
        return frozenset(out)

    # ---- loading -------------------------------------------------------------------
    @classmethod
    def from_dict(cls, raw):
        keys = ("schema_version", "default_effect", "roles", "documents")
        _strict_keys(raw, keys, keys, "policy")
        if raw["schema_version"] != SCHEMA_VERSION:
            raise AccessPolicyError(f"Unsupported policy schema; expected {SCHEMA_VERSION}")
        if raw["default_effect"] != "deny":
            raise AccessPolicyError("default_effect must be 'deny' (least privilege)")
        if type(raw["roles"]) is not dict or not raw["roles"]:
            raise AccessPolicyError("roles must be a nonempty mapping")
        role_parents = {}
        for name, spec in raw["roles"].items():
            spec = {} if spec is None else spec
            _strict_keys(spec, ("inherits",), (), f"role {name!r}")
            role_parents[name] = _string_list(spec.get("inherits") or [], f"role {name!r} inherits")
        if type(raw["documents"]) is not list or not raw["documents"]:
            raise AccessPolicyError("documents must be a nonempty list")
        documents = {}
        for entry in raw["documents"]:
            _strict_keys(entry, ("source_name", "allowed_roles", "classification"),
                         ("source_name", "allowed_roles"), "document entry")
            name = entry["source_name"]
            if name in documents:
                raise AccessPolicyError(f"Duplicate document entry: {name!r}")
            documents[name] = (_string_list(entry["allowed_roles"], f"allowed_roles of {name!r}"),
                               entry.get("classification"))
        return cls(role_parents, documents)

    @classmethod
    def load(cls, path):
        return cls.from_dict(yaml.safe_load(Path(path).read_text(encoding="utf-8")))

    # ---- queries -------------------------------------------------------------------
    @property
    def roles(self):
        return tuple(sorted(self._parents))

    @property
    def document_names(self):
        return tuple(sorted(self._documents))

    def effective_roles(self, role):
        if role not in self._effective:
            raise AccessPolicyError(f"Undefined role: {role!r}")
        return self._effective[role]

    def is_labeled(self, source_name):
        return source_name in self._documents

    def require_known(self, principal):
        if type(principal) is not Principal:
            raise AccessPolicyError("A Principal is required")
        unknown = [r for r in principal.roles if r not in self._parents]
        if unknown:
            raise AccessPolicyError(f"Principal has undefined roles: {unknown}")

    def can_read(self, principal, source_name):
        """Authoritative decision. Unlabeled documents are denied."""
        self.require_known(principal)
        readers = self._readers.get(source_name)
        return readers is not None and any(r in readers for r in principal.roles)

    def readers(self, source_name):
        if source_name not in self._readers:
            raise AccessPolicyError(f"Unlabeled document: {source_name!r}")
        return self._readers[source_name]

    def acl_metadata(self, source_name):
        """Index-time chunk metadata: one boolean per role plus the policy digest stamp."""
        readers = self.readers(source_name)
        meta = {FLAG_PREFIX + role: role in readers for role in self.roles}
        meta[STAMP_KEY] = self.digest
        return meta

    def where_clause(self, principal):
        """Chroma metadata filter that keeps only chunks readable by at least one principal role."""
        self.require_known(principal)
        flags = [{FLAG_PREFIX + role: True} for role in principal.roles]
        return flags[0] if len(flags) == 1 else {"$or": flags}

    def to_record(self):
        return dict(schema_version=SCHEMA_VERSION, sha256=self.digest, default_effect="deny",
                    num_roles=len(self._parents), num_documents=len(self._documents))
