from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .config import AppConfig
from .embed import embed_texts
from .ingest import load_corpus
from .llm import OllamaClient
from .types import RetrievedChunk
from .vector_store import ChromaVectorStore


class RAGPipeline:
    def __init__(self, config: AppConfig):
        self.config = config
        self.store = ChromaVectorStore(config)
        self.llm = OllamaClient(config)

    def index_corpus(self, reset: bool = True) -> dict[str, Any]:
        chunks = load_corpus(self.config)
        if reset:
            self.store.reset()
        embeddings = embed_texts([c.text for c in chunks], self.config)
        self.store.add(chunks, embeddings)
        return {
            "indexed_chunks": len(chunks),
            "indexed_documents": len({c.doc_id for c in chunks}),
            "collection": self.config.retrieval.collection_name,
        }

    def retrieve(self, query: str, top_k: int | None = None) -> list[RetrievedChunk]:
        k = top_k or self.config.retrieval.top_k
        query_embedding = embed_texts([query], self.config)[0]
        return self.store.query(query_embedding, top_k=k)

    def build_prompt(self, query: str, retrieved: list[RetrievedChunk]) -> str:
        context_blocks = []
        for i, item in enumerate(retrieved, start=1):
            meta = item.chunk.metadata
            source = meta.get("source_name", item.chunk.source_path)
            context_blocks.append(
                f"[Document {i} | source={source} | chunk_id={item.chunk.chunk_id} | score={item.score:.4f}]\n"
                f"{item.chunk.text}"
            )
        context = "\n\n".join(context_blocks) if context_blocks else "(no retrieved context)"
        return (
            "Use the context below to answer the question.\n\n"
            f"Context:\n{context}\n\n"
            f"Question: {query}\n"
            "Answer:"
        )

    def query(self, question: str, top_k: int | None = None) -> dict[str, Any]:
        retrieved = self.retrieve(question, top_k=top_k)
        prompt = self.build_prompt(question, retrieved)
        generation = self.llm.generate(prompt)
        return {
            "experiment": asdict(self.config.experiment),
            "question": question,
            "retrieved": [
                {
                    "score": r.score,
                    "chunk": r.chunk.to_record(),
                }
                for r in retrieved
            ],
            "prompt": prompt,
            "answer": generation.answer,
            "model": generation.model,
            "latency_ms": generation.latency_ms,
            "prompt_tokens": generation.prompt_tokens,
            "completion_tokens": generation.completion_tokens,
            "total_tokens": generation.total_tokens,
        }
