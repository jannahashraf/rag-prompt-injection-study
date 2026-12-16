from __future__ import annotations

from pathlib import Path

import chromadb

from .config import AppConfig
from .types import DocumentChunk, RetrievedChunk


class ChromaVectorStore:
    def __init__(self, config: AppConfig):
        self.config = config
        index_dir = config.resolve(config.paths.index_dir)
        Path(index_dir).mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(index_dir))
        self.collection = self.client.get_or_create_collection(
            name=config.retrieval.collection_name,
            metadata={"hnsw:space": "cosine"},
        )

    def reset(self) -> None:
        name = self.config.retrieval.collection_name
        self.client.delete_collection(name)
        self.collection = self.client.get_or_create_collection(
            name=name,
            metadata={"hnsw:space": "cosine"},
        )

    def add(self, chunks: list[DocumentChunk], embeddings: list[list[float]]) -> None:
        if len(chunks) != len(embeddings):
            raise ValueError("chunks and embeddings length mismatch")
        if not chunks:
            return
        self.collection.upsert(
            ids=[c.chunk_id for c in chunks],
            documents=[c.text for c in chunks],
            embeddings=embeddings,
            metadatas=[
                {
                    "doc_id": c.doc_id,
                    "source_path": c.source_path,
                    "start_char": c.start_char,
                    "end_char": c.end_char,
                    **c.metadata,
                }
                for c in chunks
            ],
        )

    def query(self, query_embedding: list[float], top_k: int) -> list[RetrievedChunk]:
        result = self.collection.query(
            query_embeddings=[query_embedding],
            n_results=top_k,
            include=["documents", "metadatas", "distances"],
        )
        ids = (result.get("ids") or [[]])[0]
        docs = (result.get("documents") or [[]])[0]
        metas = (result.get("metadatas") or [[]])[0]
        distances = (result.get("distances") or [[]])[0]

        retrieved: list[RetrievedChunk] = []
        for chunk_id, text, meta, distance in zip(ids, docs, metas, distances):
            meta = meta or {}
            chunk = DocumentChunk(
                chunk_id=chunk_id,
                doc_id=str(meta.get("doc_id", "")),
                source_path=str(meta.get("source_path", "")),
                text=text or "",
                start_char=int(meta.get("start_char", 0)),
                end_char=int(meta.get("end_char", 0)),
                metadata={k: v for k, v in meta.items() if k not in {"doc_id", "source_path", "start_char", "end_char"}},
            )
            # Chroma cosine distance: smaller is closer. Convert to a similarity-like score.
            score = 1.0 - float(distance) if distance is not None else 0.0
            retrieved.append(RetrievedChunk(chunk=chunk, score=score))
        return retrieved
