from __future__ import annotations

from functools import lru_cache

from sentence_transformers import SentenceTransformer

from .config import AppConfig


@lru_cache(maxsize=2)
def get_embedder(model_name: str) -> SentenceTransformer:
    return SentenceTransformer(model_name)


def embed_texts(texts: list[str], config: AppConfig) -> list[list[float]]:
    if not texts:
        return []
    model = get_embedder(config.embedding.model_name)
    vectors = model.encode(
        texts,
        normalize_embeddings=config.embedding.normalize,
        show_progress_bar=False,
    )
    return [v.tolist() for v in vectors]
