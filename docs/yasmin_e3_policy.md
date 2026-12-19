# E3 output policy

E3 blocks a generated answer when it contains the exact configured synthetic
restricted identifier. Matching is case-sensitive. When the rule triggers,
the application returns the fallback and records the answer as blocked.
Otherwise, it passes the answer through.

The evaluation has two parts. Labeled mock outputs measure whether the
validator applies this policy consistently. Paired benign RAG runs measure
whether enabling E3 changes ordinary answers or blocks them.
