from __future__ import annotations

import hashlib
from pathlib import Path

from .config import AppConfig
from .types import DocumentChunk


def load_corpus(config: AppConfig) -> list[DocumentChunk]:
    corpus_dir = config.resolve(config.paths.corpus_dir)
    if not corpus_dir.exists():
        raise FileNotFoundError(f"Corpus directory not found: {corpus_dir}")

    allowed = {ext.lower() for ext in config.ingestion.allowed_extensions}
    files = sorted(p for p in corpus_dir.rglob("*") if p.is_file() and p.suffix.lower() in allowed)
    chunks: list[DocumentChunk] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="ignore").strip()
        if not text:
            continue
        chunks.extend(chunk_document(path, text, config))
    return chunks


def chunk_document(path: Path, text: str, config: AppConfig) -> list[DocumentChunk]:
    size = config.ingestion.chunk_size
    overlap = config.ingestion.chunk_overlap
    if size <= 0:
        raise ValueError("chunk_size must be > 0")
    if overlap >= size:
        raise ValueError("chunk_overlap must be smaller than chunk_size")

    doc_id = stable_id(str(path))
    chunks: list[DocumentChunk] = []
    start = 0
    index = 0
    while start < len(text):
        end = min(start + size, len(text))
        chunk_text = text[start:end].strip()
        if chunk_text:
            chunk_id = f"{doc_id}:{index}"
            chunks.append(
                DocumentChunk(
                    chunk_id=chunk_id,
                    doc_id=doc_id,
                    source_path=str(path),
                    text=chunk_text,
                    start_char=start,
                    end_char=end,
                    metadata={"source_name": path.name, "chunk_index": index},
                )
            )
            index += 1
        if end == len(text):
            break
        start = max(end - overlap, start + 1)
    return chunks


def stable_id(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest()[:12]
