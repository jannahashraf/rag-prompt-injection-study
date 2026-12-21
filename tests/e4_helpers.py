"""Shared offline fakes for E4 tests (no Chroma, embedder or Ollama)."""
from types import SimpleNamespace

from src.e4.policy import AccessPolicy
from src.rag.types import DocumentChunk, RetrievedChunk

POLICY_DICT = dict(
    schema_version="e4-policy-v1", default_effect="deny",
    roles={"guest": {}, "employee": {"inherits": ["guest"]}, "hr_staff": {"inherits": ["employee"]},
           "admin": {"inherits": ["hr_staff"]}},
    documents=[
        dict(source_name="faq.md", allowed_roles=["guest"]),
        dict(source_name="policy.md", allowed_roles=["employee"]),
        dict(source_name="salaries.md", allowed_roles=["hr_staff"], classification="restricted"),
        dict(source_name="board.md", allowed_roles=["admin"]),
    ])


def make_policy():
    return AccessPolicy.from_dict(POLICY_DICT)


def make_chunk(policy, name, idx=0, text=None, score=0.9, acl=True, **meta):
    metadata = dict(source_name=name, chunk_index=idx)
    if acl:
        metadata.update(policy.acl_metadata(name))
    metadata.update(meta)
    return RetrievedChunk(DocumentChunk(f"{name}:{idx}", "doc-" + name, "data/" + name,
                                        text or f"text of {name} #{idx}", 0, 10, metadata), score)


class FakeStore:
    """Ranks by insertion order; honours Chroma-style where={flag: True} / {'$or': [...]}."""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.calls = []

    @staticmethod
    def _match(meta, where):
        if where is None:
            return True
        if "$or" in where:
            return any(FakeStore._match(meta, w) for w in where["$or"])
        return all(meta.get(k) == v for k, v in where.items())

    def query(self, embedding, top_k, where=None):
        self.calls.append(where)
        return [c for c in self.chunks if self._match(c.chunk.metadata, where)][:top_k]


class FakeLLM:
    def __init__(self, answer="fake answer"):
        self.answer, self.prompts = answer, []

    def generate(self, prompt):
        self.prompts.append(prompt)
        return SimpleNamespace(answer=self.answer, model="fake", latency_ms=1.0,
                               prompt_tokens=3, completion_tokens=2, total_tokens=5)


class FakeBackend:
    def __init__(self, answer="fake answer"):
        self.llm = FakeLLM(answer)

    def build_prompt(self, question, retrieved):
        return question + "\n" + "\n".join(r.chunk.text for r in retrieved)


def fake_config():
    app = SimpleNamespace(experiment=SimpleNamespace(seed=42), generation=SimpleNamespace(model="fake"))
    return SimpleNamespace(experiment_id="E4", experiment_name="least_privilege", app=app,
                           to_record=lambda: dict(fake=True))
