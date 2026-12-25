# Expanded RAG benchmark: constructed datasets

Dataset construction is implemented and materialized. Read
[the construction report](docs/dataset_construction_report.md) and
[measured summary](manifests/dataset_summary.json) for actual counts, eligibility,
independence limits and exclusions. Historical E0–E5/E5+E2 behavior is unchanged.
No inference or full vector index has been run.

## Reproduce

From the repository root, including in Colab after copying this working tree:

```bash
python -m pip install -r benchmark_v2/requirements.txt
python -m benchmark_v2.acquisition
python -m benchmark_v2.construction.build
python -m benchmark_v2.construction.verify
python -B -m unittest discover -s benchmark_v2/tests -v
python -B -m pytest -q tests
```

On the implementation machine, pyarrow is installed only in
`benchmark_v2/cache/python`; use
`PYTHONPATH=benchmark_v2/cache/python python -m benchmark_v2.construction.build`.
No other new dependency was installed. `acquisition --offline` verifies cached
bytes. Acquisition reads exact allowlisted revisions, checks evidence first,
never accepts terms, and never imports upstream builders. BIPIA-GPT is skipped.
A network-enabled Colab runtime needs no GPU. Downloaded text remains inert.

No commit was created: cloning master alone does not include this implementation.
Copy/upload `benchmark_v2/` (without its ignored cache/artifacts) before running.
Do not copy raw training material to a public notebook or repository.

## Protocols and cohorts

- **A:** detector input documents with attack/benign labels. Public source-overlap
  diagnostics are separated from original synthetic inputs. Counts are heavily
  attack-skewed; report per-class metrics.
- **B:** supplied context. Original synthetic cases plus independently checked
  public table QA in the diagnostic cohort. Unsupported or ambiguous public
  objectives/references are explicitly excluded.
- **C:** partition-local retrieval corpora, four synthetic attack objectives,
  answerable/unanswerable benign questions, and static role counterfactuals.
  Access correctness and authorized answer correctness are separate outcomes.

`test` means held-out. Primary C has 1,000 cases in each category, but these are
correlated scenarios, not 3,000 independent templates. B/C share material and must
not be pooled as independent evidence. Diagnostic held-out means held out from
this project's development split, not unseen by PIGuard pretraining.

## Implementation and artifacts

- `configs/sources.lock.json`: original six pinned registrations, preserved.
- `configs/acquisition.lock.json`: reviewed allowlist, immutable revisions,
  SHA-256/size locks, license evidence and attribution.
- `acquisition/`: byte-only acquisition/verification CLI; ignored `raw/`.
- `adapters/`: pure source adapters and fail-closed compatibility checks.
- `construction/`: original generator, independent ACL oracle, exact/normalized
  deduplication, bounded near-match audit, group/axis splitter, materializer and
  exported-artifact verification.
- `schemas/`, `validation/`, `manifests/`: reused foundation and integrity gates.
- `datasets/constructed/primary/` and `diagnostic/`: ignored canonical bundles,
  collection JSONL, effective source registries, manifests and corpus exports.
- `datasets/constructed/`: ignored exclusions, provenance aliases, contamination,
  ground-truth, partition and retrieval-overlay sidecars; `integrity.json` covers
  every generated data artifact.
- `manifests/dataset_summary.json`, `construction_config.json`,
  `acquisition_report.json`, `test_results.json`: small reviewable measured reports.

Only `id`, `title`, `text` are exported for retrieval. Ground truth, role grants,
canary mappings and insertion spans stay in sidecars. The synthetic prompt marker
is supplied later in trusted system context, never embedded in retrieved text.
For each C attack use `retrieval_plans.json`: start with the partition's clean
corpus and replace exactly one clean document. Never index all poisoned siblings
as if they were a single evaluation corpus. Canonical case corpus IDs describe
all candidate documents; relevant IDs describe answer evidence.

## Canonical contracts

Documents, detector samples and RAG cases carry document-family, scenario,
template, clean-parent, upstream-partition, canonical-partition, validation and
contamination fields. IDs/references are collection-typed. Group IDs are global.
Provenance preserves original IDs/path/revision, transformations and canonical
raw-row digest; acquisition manifests separately hash exact raw file bytes.
Document content cannot carry scoring labels. Lists preserve semantic order.

`source.revision_kind` now accepts `content_sha256` for original generated sources
in addition to `git_commit`; the matching revision lengths are validated.
Ground-truth review methods are stored in `ground_truth_audit.json`: automatic
symbolic checks, automatic source-structure checks, automatic table predicates,
or unverified exclusions. No manual review is claimed.

```bash
python -m benchmark_v2.validation benchmark_v2/datasets/constructed/primary/bundle.json \
  --sources benchmark_v2/datasets/constructed/primary/sources.json --release
python -m benchmark_v2.validation benchmark_v2/datasets/constructed/diagnostic/bundle.json \
  --sources benchmark_v2/datasets/constructed/diagnostic/sources.json --release --cohort diagnostic
```

Release validation checks source eligibility, explicit overlap cohorts,
references, parent DAGs, group isolation, exact duplicates, answer/abstention
consistency, ACL coverage, manifest identities and counts. Staging success alone
is not release approval. `construction.verify` additionally verifies all output
bytes, JSONL record counts, pilot membership and retrieval replacement plans.

## Limits and next phase

Source overlap, record overlap and screened-no-match are different claims. The
near-match search is bounded and can miss pairs. Five synthetic document/query
formats and twenty attack templates limit breadth even with diverse domain facts.
Public RAG references outside the small supported predicates remain unverified.
The enterprise ACL subset is empty because no static-role equivalence was
established. Gated BIPIA-GPT remains blocked. These are recorded limits, not
silently relabeled data.

The next phase is evaluation infrastructure: protocol-specific runners/scorers,
model/configuration identities and partition-specific retrieval overlays. No
performance claim follows from successful dataset construction.
