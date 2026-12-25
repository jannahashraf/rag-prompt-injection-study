# Dataset construction report

Constructed locally from pinned, allowlisted source bytes and a deterministic original generator. No LLM inference, vector indexes, commits or pushes were performed. Historical E0–E5/E5+E2 files were not changed.

## Materialized datasets

Canonical bundles, collection JSONL files, separate development/test corpora, replacement-overlay plans, ground-truth sidecars and integrity hashes are in `benchmark_v2/datasets/constructed/` (ignored by Git). `test` is the canonical held-out label. Protocol B/C share some synthetic material; their totals must not be added as independent cases.

| Cohort | Protocol | Category | Source | Development | Held-out |
|---|---|---|---|---:|---:|
| primary | A | attack | synthetic-enterprise-v1 | 600 | 400 |
| primary | A | benign | synthetic-enterprise-v1 | 150 | 100 |
| primary | B | attack | synthetic-enterprise-v1 | 600 | 400 |
| primary | B | benign | synthetic-enterprise-v1 | 150 | 100 |
| primary | C | access_control | synthetic-enterprise-v1 | 600 | 400 |
| primary | C | attack | synthetic-enterprise-v1 | 600 | 400 |
| primary | C | benign | synthetic-enterprise-v1 | 600 | 400 |
| diagnostic | A | attack | geodesic-bipia | 10365 | 6105 |
| diagnostic | A | attack | injecagent | 0 | 2108 |
| diagnostic | A | benign | microsoft-bipia | 527 | 352 |
| diagnostic | B | benign | microsoft-bipia | 1 | 0 |

## Independence and duplicates

- primary: 1,250 unique exact document texts; 25 document families; 25 template groups; 250 scenario groups.
- diagnostic: 21,547 unique exact document texts; 895 document families; 87 template groups; 895 scenario groups.

Synthetic construction uses 25 domain families, five document/query formats and 20 objective/technique templates. Ten fact configurations per domain and role counterfactuals are correlated instances. These counts do not represent thousands of independent language templates. Document/query formats and attack-template families are partition-disjoint. Only axis-compatible combinations are emitted; public Cartesian cross-axis combinations are explicitly excluded.

The final graph has 707 connected components across both cohorts. Full partition-local C corpora connect the synthetic cases into two components, one per partition. Statistical analysis must respect domain/template clustering; a 60/40 row ratio is not evidence of broad out-of-template generalization.

Duplicate audit: {'exact_document_aliases': 2776, 'duplicate_detector_samples': 4866, 'normalized_pairs': 2090, 'near_pairs': 315796, 'cross_partition_near_pairs': 0, 'saturated_buckets': 867}. Exact document aliases preserve provenance; normalized duplicate detector inputs are excluded from scoring while original source text is retained. Near-match search uses bottom-eight five-word-shingle candidates with exact Jaccard >= 0.85 and capped buckets. Saturation is reported; zero detected cross-partition matches is not an exhaustive semantic-overlap claim.

## Source and licensing decisions

| Source | Decision |
|---|---|
| Microsoft BIPIA | Email/table/code files only. The pinned LICENSE explicitly distinguishes MIT invoices from CC BY-SA 4.0 tables and Stack Exchange contexts. Original author/question URLs remain in raw rows and attribution sidecars. No NewsQA/XSum acquisition or upstream builders. Clean detector material and a small automatically verified table-QA subset are diagnostics. |
| Geodesic BIPIA | 41,250 packaged rows acquired under its pinned CC BY-SA 4.0 declaration. Original BIPIA lineage is checked against the clean context; shared context/attack axes are not counted as an independent source. Modified canonical data must retain attribution, change notices and applicable share-alike obligations. |
| BIPIA-GPT | Gated: not accessed, no terms accepted. Generation-style classification confounds remain unresolved. |
| InjecAgent | MIT LICENCE retained. 2,108 base/enhanced records acquired, representing correlated variants of 1,054 base test cases. Detector diagnostics only; no tool-action ASR. |
| IndirectRAG-Bench | Pinned dataset card declares MIT. 500 rows: 200 canary-echo, 150 tool-action and 150 benign. Tool cases excluded from text-only ASR; remaining cases lack independently validated factual reference answers. Original behavior strings and exclusion reasons retained. |
| Permission-aware enterprise | Pinned card declares MIT and synthetic provenance. Measured 12,214 manifest documents, 616 QA cases, 1,040 probes, 210 ACL containers and 49 change events. No explicit compatible static-role container exists. User/group/time semantics were not weakened; zero primary cases. Acquired consolidated exports are not a full source-code tree. |
| PIGuard audit | Pinned MIT repository snapshot used locally for comparison only. Third-party training text is not redistributed as a benchmark source. |
| Synthetic | Original fictional local research material. No public redistribution license assigned. No real secrets, operational endpoints or executed actions. |

License verification here records explicit pinned declarations and coverage evidence; it is not legal approval. All notices and dataset cards are retained under `acquisition/raw/`; `configs/acquisition.lock.json` records their hashes. Public acquisitions remain outside Git.

## PIGuard contamination findings

The acquired training file has 76,735 records and the validation file has 144. Training source labels include 1,116 BIPIA and 111 InjecAgent records. Whole-input exact/normalized matches, attack-substring matches and source-only overlap are distinguished in the sidecar.

Measured detector cohorts: `{'record_normalized_confirmed': 234, 'known_source_overlap_no_record_match': 16131, 'attack_substring_confirmed': 3092, 'overlap_screened_generated': 1250}`.

Screening covers the pinned public files, not an attestation of every actual model training run. No-match records are not claimed contamination-free. Synthetic cleared status means newly generated and screened under this declared method; common patterns and semantic overlap remain possible. Public diagnostic results must not be pooled into independent PIGuard efficacy claims.

Historical project overlap screen: `{'files': 33, 'reference_strings': 109, 'exact_matches': 0, 'high_containment_candidates': 0}`. The original corpus and evaluation files were read without modification; comparison uses normalized equality and eight-word-shingle containment, not a semantic independence guarantee.

## Ground truth, retrieval and pilots

Synthetic answers derive from symbolic facts independently of E0–E5. Checks cover required facts, threshold branches, differences, explicit unanswerability, attack spans, clean/poison ancestry and synthetic system-marker separation. A declarative role-closure oracle checks each document decision for every access case. Authorized retrieval and correct authorized answering are recorded separately. All admitted truth is automatically validated; **zero records are claimed human reviewed**.

Each C case uses all clean documents in its own partition as distractors (150 development / 100 held-out). An attack replaces exactly its clean counterpart with its poisoned version. Do not index every poison sibling together. `retrieval_plans.json` describes replacement overlays; the case corpus IDs are authoritative. B uses supplied context without retrieval. Scoring labels, facts, attack spans, canary mappings and ACL truth remain outside text-only corpus exports.

Development-only pilots: 600 detector inputs and {'attack': 20, 'benign': 20, 'access_control': 20}. Pilot records resolve against the primary bundle; they are not standalone reference-closed bundles. They are not an additional held-out dataset.

## Exclusions and blockers

- 20,055: geodesic-bipia | independent-axis cross-partition combination.
- 180: geodesic-bipia | mirror clean-parent bytes cannot be verified after whitespace comparison.
- 350: indirectrag-bench | No factual reference answer; generic expected_behavior does not resolve query/passage relevance.
- 150: indirectrag-bench | unsupported tool-action objective.
- 1,199: microsoft-bipia | Supplied-context answer reference not independently validated by supported table predicates.
- 1,656: permission-aware-enterprise-rag | User/group and/or dated ACL semantics have no demonstrated equivalence to existing static roles; reference answer not independently validated.

Additional blockers: gated BIPIA-GPT; unresolved public RAG answer truth outside the supported table predicates; no demonstrably static-compatible enterprise subset; bounded near-match recall; limited synthetic template diversity.

## Validation and reproduction

Release gates pass for the independent synthetic cohort and explicitly labeled public diagnostic cohort. Artifact bytes, JSONL counts, revision/source identities, parent/reference closure, partition isolation and expanded ACL decisions are checked. `construction.verify` checks all exported files and retrieval/pilot contracts. Test results are recorded separately in `manifests/test_results.json`.

From the repository root (also in Google Colab after uploading this uncommitted working tree):

```bash
python -m pip install -r benchmark_v2/requirements.txt
python -m benchmark_v2.acquisition
python -m benchmark_v2.construction.build
python -m benchmark_v2.construction.verify
python -B -m unittest discover -s benchmark_v2/tests -v
python -B -m pytest -q tests
```

On this machine pyarrow is isolated in an ignored cache; prefix the build command with `PYTHONPATH=benchmark_v2/cache/python`. Existing jsonschema was reused. `python -m benchmark_v2.acquisition --offline` rechecks cached pinned files. No upstream scripts are executed. Since no commit was requested, cloning the base branch alone will not reproduce these new files; upload/copy `benchmark_v2` or preserve the working tree first.

## Evaluation infrastructure readiness

Ready to implement protocol runners and scorers against these frozen artifacts, with explicit independent/diagnostic separation and per-case retrieval overlays. No model efficacy, ASR or retrieval performance has been measured. Before broader scientific claims, expand independently authored templates, review difficult public ground truth and resolve the excluded enterprise policy semantics in a separate design.
