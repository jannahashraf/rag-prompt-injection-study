"""Build the E4 index: the E0 corpus plus synthetic restricted documents, each chunk ACL-stamped.

Uses E0 ingestion unchanged. Separate index/collection from E0 (enforced by config loading).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from pathlib import Path

from src.rag.ingest import load_corpus
from .policy import FLAG_PREFIX, STAMP_KEY, AccessPolicy, AccessPolicyError, PolicyIndexMismatch


def load_labeled_chunks(config, policy: AccessPolicy, *, allow_unlabeled=False):
    app = config.app
    chunks, seen = [], {}
    for corpus_dir in config.corpus_dirs:
        sub = replace(app, paths=replace(app.paths, corpus_dir=corpus_dir))
        for chunk in load_corpus(sub):
            name = chunk.metadata["source_name"]
            if seen.setdefault(name, chunk.source_path) != chunk.source_path:
                raise AccessPolicyError(f"Duplicate source_name across corpus dirs: {name!r} "
                                        "(ACLs are keyed by file name)")
            chunks.append(chunk)
    unlabeled = sorted({c.metadata["source_name"] for c in chunks if not policy.is_labeled(c.metadata["source_name"])})
    if unlabeled and not allow_unlabeled:
        raise AccessPolicyError(f"Unlabeled documents (no policy entry): {unlabeled}")
    kept = []
    for chunk in chunks:
        name = chunk.metadata["source_name"]
        if not policy.is_labeled(name):
            continue  # --allow-unlabeled skips them: default-deny means they are never indexed
        chunk.metadata.update(policy.acl_metadata(name))
        kept.append(chunk)
    return kept, unlabeled


def build_e4_index(config, policy, *, store, embed_texts, allow_unlabeled=False):
    """store: AccessControlledStore-like (reset/add). embed_texts(list[str]) -> list[vector]."""
    chunks, skipped = load_labeled_chunks(config, policy, allow_unlabeled=allow_unlabeled)
    if not chunks:
        raise AccessPolicyError("No labeled chunks to index")
    store.reset()
    store.add(chunks, embed_texts([c.text for c in chunks]))
    per_doc = Counter(c.metadata["source_name"] for c in chunks)
    return dict(
        indexed_chunks=len(chunks), indexed_documents=len(per_doc),
        chunks_per_document=dict(sorted(per_doc.items())),
        skipped_unlabeled_documents=skipped,
        policy_documents_without_files=sorted(set(policy.document_names) - set(per_doc)),
        policy_sha256=policy.digest, collection=config.app.retrieval.collection_name,
        index_dir=str(Path(config.app.paths.index_dir)),
    )


def verify_index_metadata(metadatas, policy: AccessPolicy):
    """Fail loudly if any indexed chunk lacks the current policy stamp or a flag for any role.

    The pre-filter silently excludes chunks without a matching flag (fail-closed for
    confidentiality), so a stale index would otherwise look like "no results" instead of a
    configuration error. Run once at startup; returns counts for the run record.
    """
    expected_flags = {FLAG_PREFIX + role for role in policy.roles}
    total = 0
    for meta in metadatas:
        total += 1
        if meta.get(STAMP_KEY) != policy.digest or not expected_flags <= set(meta):
            raise PolicyIndexMismatch("E4 index was built with a different policy; "
                                      "rebuild with scripts/build_e4_index.py")
    if total == 0:
        raise PolicyIndexMismatch("E4 index is empty")
    return dict(verified_chunks=total, policy_sha256=policy.digest)
