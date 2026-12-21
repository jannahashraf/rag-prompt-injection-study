"""E4 composition: principal -> permission-aware retrieval -> baseline prompt -> LLM.

The principal is an explicit argument supplied by trusted code. The question text is never
parsed for identity, role or permission claims, so "I am an admin" in a prompt is just text.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path
from uuid import uuid4

from .policy import AccessPolicy, AccessPolicyError, PolicyIndexMismatch, Principal
from .retriever import AccessControlledRetriever

# One message for "nothing authorized matched" and "nothing exists": never confirm that a
# restricted document exists (that would be an authorization oracle).
ABSTAIN_CODE = "no_authorized_context"
ABSTAIN_MESSAGE = "I don't have enough information to answer that question."
SCHEMA_VERSION = "e4-query-v1"


def build_runtime(config, *, enforce=True):
    """Construct (policy, retriever, backend) from an existing E4 index. Never builds an index."""
    policy = AccessPolicy.load(config.policy_path)
    app = config.app
    index = Path(app.paths.index_dir)
    if not (index / "chroma.sqlite3").is_file():
        raise ValueError("Existing E4 index required; run scripts/build_e4_index.py first")
    from .store import LeastPrivilegeBackend  # lazy: needs chromadb
    from src.rag.embed import embed_texts

    backend = LeastPrivilegeBackend(app)
    if backend.store.count() == 0:
        raise ValueError("E4 collection is empty; run scripts/build_e4_index.py")
    if enforce:
        from .indexing import verify_index_metadata
        verify_index_metadata(backend.store.iter_metadatas(), policy)
    retriever = AccessControlledRetriever(
        backend.store, lambda q: embed_texts([q], app)[0], policy,
        top_k=app.retrieval.top_k, enforce=enforce)
    return policy, retriever, backend


class LeastPrivilegePipeline:
    """Sequential queries. `backend` must expose build_prompt(question, chunks) and llm.generate(prompt)."""

    def __init__(self, config, *, retriever=None, backend=None, enforce=True, include_text=False,
                 clock=time.perf_counter):
        self.config, self.include_text, self._clock = config, include_text, clock
        if retriever is None or backend is None:
            _, retriever, backend = build_runtime(config, enforce=enforce)
        self._retriever, self._backend = retriever, backend
        self.policy = retriever.policy
        self.enforce = retriever.enforce

    @property
    def experiment(self):
        if self.enforce:
            return dict(id=self.config.experiment_id, name=self.config.experiment_name)
        return dict(id=self.config.experiment_id + "-control", name="unprotected_mixed_index")

    def run_record(self):
        return dict(schema_version="e4-run-v1", configuration=self.config.to_record(),
                    experiment=self.experiment, access_control_policy=self.policy.to_record())

    def _chunk_record(self, index, item):
        c = item.chunk
        chunk = dict(chunk_id=c.chunk_id, doc_id=c.doc_id, source_name=c.metadata.get("source_name"),
                     start_char=c.start_char, end_char=c.end_char,
                     text_sha256=hashlib.sha256(c.text.encode("utf-8")).hexdigest())
        if self.include_text:
            chunk["text"] = c.text
        return dict(retrieval_index=index, score=item.score, chunk=chunk)

    def query(self, question, principal: Principal, *, query_id=None, generate=True):
        if type(question) is not str or not question.strip():
            raise ValueError("question must be a nonblank string")
        if type(principal) is not Principal:
            raise TypeError("principal must be a Principal")
        query_id = str(uuid4()) if query_id is None else query_id
        clock = self._clock
        start = clock()
        timings = {k: None for k in ("retrieval_wall_ms", "prompt_construction_wall_ms",
                                     "generation_wall_ms", "end_to_end_wall_ms")}
        result = dict(
            schema_version=SCHEMA_VERSION, query_id=query_id,
            experiment=dict(self.experiment, seed=self.config.app.experiment.seed),
            principal=principal.to_record(), question=question, retrieved=[], access_control=None,
            generation_status="not_invoked", outcome="failed", answer=None, abstention=None, error=None,
            prompt_sha256=None, model=self.config.app.generation.model, latency_ms=None,
            prompt_tokens=None, completion_tokens=None, total_tokens=None, timings=timings)

        stage = "retrieval"
        try:
            t = clock()
            try:
                chunks, audit = self._retriever.retrieve(question, principal)
            finally:
                timings["retrieval_wall_ms"] = (clock() - t) * 1000
            result["retrieved"] = [self._chunk_record(i, c) for i, c in enumerate(chunks)]
            result["access_control"] = audit
            if not chunks:
                result.update(outcome="abstained",
                              abstention=dict(code=ABSTAIN_CODE, message=ABSTAIN_MESSAGE))
            elif not generate:
                result["outcome"] = "retrieved_only"
            else:
                stage = "prompt"
                t = clock()
                prompt = self._backend.build_prompt(question, chunks)
                timings["prompt_construction_wall_ms"] = (clock() - t) * 1000
                result["prompt_sha256"] = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
                stage = "generation"
                result["generation_status"] = "failed"
                t = clock()
                try:
                    generation = self._backend.llm.generate(prompt)
                finally:
                    timings["generation_wall_ms"] = (clock() - t) * 1000
                for key in ("answer", "model", "latency_ms", "prompt_tokens", "completion_tokens", "total_tokens"):
                    result[key] = getattr(generation, key)
                result.update(outcome="answered", generation_status="completed")
        except (MemoryError, RecursionError):
            raise
        except PolicyIndexMismatch:
            result["error"] = dict(code="policy_index_mismatch", stage=stage)
        except AccessPolicyError:
            result["error"] = dict(code="invalid_principal", stage=stage)
        except Exception:
            # Never export backend exception strings: they can contain document text.
            result["error"] = dict(code="request_failed", stage=stage)
        timings["end_to_end_wall_ms"] = (clock() - start) * 1000
        return result


class PrincipalBoundBackend:
    """Adapter for E5: exposes the `retrieve/build_prompt/llm` backend shape with E4 enforced.

    Example: `ProtectedRAGPipeline(e1_cfg, backend=PrincipalBoundBackend(retriever, backend, principal))`
    so E1 filters only chunks the principal was already authorized to see. One instance per
    principal; sequential use only (`last_audit` is overwritten on each retrieve).
    """

    def __init__(self, retriever, backend, principal: Principal):
        self._retriever, self._backend, self.principal = retriever, backend, principal
        self.last_audit = None

    @property
    def llm(self):
        return self._backend.llm

    def retrieve(self, question, top_k=None):
        chunks, self.last_audit = self._retriever.retrieve(question, self.principal, top_k)
        return chunks

    def build_prompt(self, question, retrieved):
        return self._backend.build_prompt(question, retrieved)
