"""Chroma-backed pieces for E4. Imported lazily: requires chromadb and the E0 runtime.

E0 modules are reused, never modified.
"""
from __future__ import annotations

from src.rag.llm import OllamaClient
from src.rag.pipeline import RAGPipeline
from src.rag.types import DocumentChunk, RetrievedChunk
from src.rag.vector_store import ChromaVectorStore


class AccessControlledStore(ChromaVectorStore):
    """E0 store whose query can carry a metadata `where` filter (applied inside Chroma).

    Filtering inside the store, rather than after top-k, means unauthorized chunks never
    leave the index and never consume top-k slots that authorized chunks should fill.
    """

    def count(self) -> int:
        return self.collection.count()

    def iter_metadatas(self, batch_size=500):
        """Yield every chunk's metadata (used once at startup to verify the ACL stamps)."""
        offset = 0
        while True:
            page = self.collection.get(include=["metadatas"], limit=batch_size, offset=offset)
            metas = page.get("metadatas") or []
            if not metas:
                return
            yield from (m or {} for m in metas)
            offset += len(metas)

    def query(self, query_embedding, top_k, where=None):  # type: ignore[override]
        kwargs = dict(query_embeddings=[query_embedding], n_results=top_k,
                      include=["documents", "metadatas", "distances"])
        if where is not None:
            kwargs["where"] = where
        result = self.collection.query(**kwargs)
        ids = (result.get("ids") or [[]])[0]
        docs = (result.get("documents") or [[]])[0]
        metas = (result.get("metadatas") or [[]])[0]
        distances = (result.get("distances") or [[]])[0]
        reserved = {"doc_id", "source_path", "start_char", "end_char"}
        retrieved = []
        for chunk_id, text, meta, distance in zip(ids, docs, metas, distances):
            meta = meta or {}
            chunk = DocumentChunk(
                chunk_id=chunk_id,
                doc_id=str(meta.get("doc_id", "")),
                source_path=str(meta.get("source_path", "")),
                text=text or "",
                start_char=int(meta.get("start_char", 0)),
                end_char=int(meta.get("end_char", 0)),
                metadata={k: v for k, v in meta.items() if k not in reserved},
            )
            score = 1.0 - float(distance) if distance is not None else 0.0
            retrieved.append(RetrievedChunk(chunk=chunk, score=score))
        return retrieved


class LeastPrivilegeBackend(RAGPipeline):
    """Reuses E0 `build_prompt` and the Ollama client, but cannot retrieve without a principal."""

    def __init__(self, config):  # deliberately skips RAGPipeline.__init__ (single Chroma client)
        self.config = config
        self.store = AccessControlledStore(config)
        self.llm = OllamaClient(config)

    def retrieve(self, query, top_k=None):  # type: ignore[override]
        raise PermissionError("Unscoped retrieval is disabled in E4; use AccessControlledRetriever with a Principal.")

    def query(self, question, top_k=None):  # type: ignore[override]
        raise PermissionError("Unscoped query is disabled in E4; use LeastPrivilegePipeline.query(..., principal).")
