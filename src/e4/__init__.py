"""Member 5 E4 (least privilege): permission-aware retrieval and role-based document access.

Heavy dependencies (Chroma, sentence-transformers) are imported lazily so the policy,
retriever, pipeline and scoring layers can be unit-tested offline with fakes.
"""
