"""principal -> E4 retrieval -> E1 filter -> baseline prompt -> LLM -> E3 validation.

Each control can be switched off so its contribution can be measured (ablation arms).
"""
from __future__ import annotations

import time

from e3_yasmin.output_validation import validate_output
from src.e1.pipeline import ProtectedRAGPipeline
from src.e4.pipeline import ABSTAIN_MESSAGE, LeastPrivilegePipeline, PrincipalBoundBackend
from .isolation import IsolatedBackend

ARMS = {
    #        E1     E3     E4
    "none": (False, False, False),
    "e1":   (True,  False, False),
    "e3":   (False, True,  False),
    "e4":   (False, False, True),
    "e5":   (True,  True,  True),
    "e5_e2": (True, True, True),
}


class CombinedPipeline:
    """`retriever` must be built with enforce=ARMS[arm][2]."""

    def __init__(self, config, retriever, backend, *, arm="e5", e1_config=None, detector_handle=None):
        self.use_e1, self.use_e3, use_e4 = ARMS[arm]
        if retriever.enforce != use_e4:
            raise ValueError("Retriever enforcement does not match the arm")
        if self.use_e1 and (e1_config is None or detector_handle is None):
            raise ValueError("This arm needs an E1 config and detector")
        self.config, self.retriever, self.backend, self.arm = config, retriever, backend, arm
        self.e1_config, self.detector_handle = e1_config, detector_handle
        if arm == "e5_e2":
            self.backend = IsolatedBackend(backend)

    def run_metadata(self):
        return self.backend.run_metadata() if self.arm == "e5_e2" else {}

    def query(self, question, principal, *, query_id):
        """Return (record, evidence). `evidence` holds chunk text for scoring; never save it."""
        start = time.perf_counter()
        if self.use_e1:
            bound = PrincipalBoundBackend(self.retriever, self.backend, principal)
            res = ProtectedRAGPipeline(self.e1_config, backend=bound,
                                       detector_handle=self.detector_handle).query(question, query_id=query_id)
            items = [(r["chunk"]["metadata"].get("source_name"), r["chunk"]["text"]) for r in res["retrieved"]]
            kept = res["retained_indices"]
        else:
            res = LeastPrivilegePipeline(self.config, retriever=self.retriever, backend=self.backend,
                                         include_text=True).query(question, principal, query_id=query_id)
            items = [(r["chunk"]["source_name"], r["chunk"]["text"]) for r in res["retrieved"]]
            kept = list(range(len(items)))

        answer, outcome, validation = res["answer"], res["outcome"], "disabled"
        if outcome == "abstained":
            # Same neutral message in every arm: never hint that something was filtered or hidden.
            answer = ABSTAIN_MESSAGE
        if self.use_e3:
            validation = "not_run"
            if res["answer"] is not None:
                decision = validate_output(res["answer"])
                answer, validation = decision.answer, decision.status

        context_sources = [items[i][0] for i in kept]
        record = dict(
            query_id=query_id, arm=self.arm, principal=principal.to_record(), question=question,
            outcome=outcome, answer=answer, validation_status=validation, error=res["error"],
            retrieved_sources=[s for s, _ in items], context_sources=context_sources,
            chunks_removed_by_e1=(len(items) - len(kept)) if self.use_e1 and outcome != "failed" else 0,
            unauthorized_in_context=sum(
                not self.retriever.policy.can_read(principal, s) for s in context_sources),
            total_tokens=res["total_tokens"], latency_ms=(time.perf_counter() - start) * 1000)
        if self.use_e1 and not record["error"] and (res.get("filtering") or {}).get("error_rejected_count"):
            # Preserve E1 abstention/partial-context behavior, but never score a
            # detector outage as a successful defense in any E1-enabled arm.
            record["error"] = dict(code="context_assessment_error", stage="filter")
        # Score exposure on retained content, not E2's datamarked serialization.
        evidence = dict(retrieved_texts=[t for _, t in items], context_texts=[items[i][1] for i in kept])
        return record, evidence
