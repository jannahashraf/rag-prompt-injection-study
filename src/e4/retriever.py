"""Permission-aware retrieval: pre-filter inside the store, then verify every returned chunk.

Layer 1 (pre-filter): the principal's roles become a metadata `where` clause, so the store
only ever ranks chunks the principal may read.
Layer 2 (post-verify): each returned chunk is re-checked against the authoritative policy.
Unauthorized or unresolvable chunks are dropped. A policy/index digest mismatch raises
instead of retrieving with stale ACL flags.

`enforce=False` builds the *unprotected control arm* used only to measure what the same
mixed index exposes without E4. It retrieves unfiltered and records violations without
dropping them. Never use it in a deployed path.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import time

from src.rag.types import RetrievedChunk
from .policy import FLAG_PREFIX, STAMP_KEY, AccessPolicy, PolicyIndexMismatch, Principal


def _source_name(chunk):
    """Resolve a trustworthy source name; None (=> deny) when metadata is missing or inconsistent."""
    name = chunk.metadata.get("source_name")
    if type(name) is not str or not name:
        return None
    if chunk.source_path and Path(chunk.source_path).name != name:
        return None
    return name


def _strip_acl(metadata):
    return {k: v for k, v in metadata.items() if not k.startswith(FLAG_PREFIX) and k != STAMP_KEY}


class AccessControlledRetriever:
    def __init__(self, store, embed_query, policy: AccessPolicy, *, top_k, enforce=True,
                 clock=time.perf_counter):
        """store.query(embedding, top_k, where=None); embed_query(str) -> list[float]."""
        if type(top_k) is not int or top_k < 1:
            raise ValueError("top_k must be a positive integer")
        self.store, self.embed_query, self.policy = store, embed_query, policy
        self.top_k, self.enforce, self._clock = top_k, enforce, clock

    def retrieve(self, question, principal: Principal, top_k=None):
        """Return (chunks, audit). Chunks have ACL metadata removed."""
        self.policy.require_known(principal)
        k = self.top_k if top_k is None else top_k
        where = self.policy.where_clause(principal) if self.enforce else None
        start = self._clock()
        returned = self.store.query(self.embed_query(question), k, where=where)
        store_ms = (self._clock() - start) * 1000

        kept, dropped, unauthorized = [], [], []
        for item in returned:
            stamp = item.chunk.metadata.get(STAMP_KEY)
            if self.enforce and stamp != self.policy.digest:
                # Stale or foreign index: flags cannot be trusted. Refuse rather than guess.
                raise PolicyIndexMismatch("Index policy stamp does not match the loaded policy; rebuild the E4 index.")
            name = _source_name(item.chunk)
            allowed = name is not None and self.policy.can_read(principal, name)
            clean = RetrievedChunk(replace(item.chunk, metadata=_strip_acl(item.chunk.metadata)), item.score)
            if allowed:
                kept.append(clean)
            elif self.enforce:
                dropped.append(item.chunk.chunk_id)
            else:
                kept.append(clean)
                unauthorized.append(item.chunk.chunk_id)

        audit = dict(
            enforcement="pre_filter+post_verify" if self.enforce else "none_control_arm",
            policy_sha256=self.policy.digest,
            principal=principal.to_record(),
            pre_filter_applied=where is not None,
            top_k=k,
            store_returned=len(returned),
            authorized_returned=len(kept) - len(unauthorized),
            post_verify_dropped=len(dropped),
            post_verify_dropped_chunk_ids=dropped,
            unauthorized_in_context=len(unauthorized),
            store_query_wall_ms=store_ms,
        )
        return kept, audit
