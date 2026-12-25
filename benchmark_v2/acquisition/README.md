# Pinned acquisition

Run `python -m benchmark_v2.acquisition` from the repository root; add `--offline`
to verify cached files only. `configs/acquisition.lock.json` explicitly lists each
file with its immutable revision, expected SHA-256 and size. License evidence is
verified before content. No glob/snapshot downloads or upstream code execution.
Gated sources are skipped, never authenticated implicitly or accepted on behalf
of a user. A source failure is reported and the remaining sources continue.

`raw/` is ignored. Keep LICENSE/LICENCE notices, dataset cards and original author
URLs with any permitted redistribution. Public source records may include attack
instructions: treat them solely as text. The separate PIGuard snapshot is an
inspection-only training-provenance artifact, not an additional benchmark source.
