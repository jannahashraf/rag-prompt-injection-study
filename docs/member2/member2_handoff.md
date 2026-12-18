# Member 2 handoff

## Delivered scope

Member 2 provides E1 indirect prompt-injection detection and pre-generation context filtering. Implementation and live Colab smoke experiments are complete at `4bd8d94e82990775ab250dce3816fc8d222f7066`. The [final integration report](final_integration_report.md) is the current evidence summary. Earlier design/runtime documents describe their historical stages; statements there that pretrained or integration experiments were pending should be read in that historical context.

Delivered capabilities and ownership:

| Files | Responsibility |
| --- | --- |
| `src/security/types.py`, `__init__.py` | Shared `PromptInjectionDetector.detect(text) -> DetectionResult`, validated numeric fields and detached records |
| `src/security/normalization.py`, `rule_detector.py` | NFKC/casefold/whitespace normalization, category rules, weighted scoring and matched-rule audit |
| `src/security/piguard_model.py`, `model_loader.py`, `ml_detector.py` | Local PIGuard forward, strict local safetensors loading, tokenizer/config validation, explicit device, input limits, scoring and timing |
| `src/security/hybrid_detector.py` | OR, AND and rule-first cascade with component execution/skip evidence |
| `src/security/filtering_types.py`, `filtering_audit.py`, `context_filter.py` | Fail-closed filtering, immutable audit snapshots, occurrence identity, counts and timing |
| `src/e1/config.py`, `detector_factory.py` | Strict YAML/config validation, immutable resolved configuration and one configured top-level detector |
| `src/e1/context.py`, `pipeline.py` | Immutable retrieval snapshots, opaque prompt labels, composition with E0, controlled failure and structured abstention |
| `src/e1/evaluation.py`, `cli.py`, `__init__.py` | Case loading, metadata preservation, JSON envelopes, CLI overrides and no-overwrite persistence |
| `scripts/run_e1_query.py`, `scripts/run_e1_eval.py` | Single-query and evaluation entry points |
| `configs/member2/e1_{rule,ml,hybrid_or,hybrid_and,hybrid_cascade}.yaml` | Five fixed profiles |

Member 1's `src/rag/`, `configs/baseline.yaml`, baseline scripts and requirements remain the reference implementation. E1 composes `retrieve`, `build_prompt` and `llm.generate`; it does not replace ingestion, embeddings or indexing. No detector weights/thresholds changed in final archival.

## Tests, reports and evidence

The integration implementation stage reported **163 passing automated tests**. This historical count is not a live-model benchmark. Relevant tests:

- Contracts/rules: `test_security_types.py`, `test_normalization.py`, `test_rule_detector.py`.
- ML/hybrid: `test_model_loader.py`, `test_piguard_model.py`, `test_ml_detector.py`, `test_hybrid_detector.py`.
- Filtering: `test_context_filter.py`, `test_filtering_audit.py`, `test_filtering_compatibility.py`, `test_filtering_dependencies.py`.
- Integration: `test_e1_config.py`, `test_e1_factory.py`, `test_e1_pipeline.py`.

All are under `tests/`. They cover contracts, invalid configuration/results, error handling, ownership, audit consistency, abstention and generation routing, using offline seams where appropriate. Optional installed ML dependencies determine whether synthetic model checks can run. For a provisioned development environment, the documented suite command is `python -B -m unittest discover -s tests -v`; `python -S -B -m unittest discover -s tests -v` exercises dependency-light behavior with site packages disabled. Neither is a replacement for shared held-out evaluation.

Documentation under `docs/member2/` includes [literature review](literature_review.md), [technical design](technical_design.md), [model selection](ml_model_selection.md), [historical runtime setup](ml_runtime_setup.md), [ML experiments](ml_experimental_report.md), [hybrid experiments](hybrid_experimental_report.md), [filter design](context_filtering_design.md), [integration architecture](rag_integration_architecture.md) and [final integration report](final_integration_report.md).

Raw evidence is under `results/member2/phase_2_3_3/` (ML), `phase_2_4_3/` (hybrid) and `final_integration/` (Colab RAG smoke tests). Final evidence comprises five successful benign runs (25/25 manually correct answers, 100/100 retained benign occurrences), ten malicious-context runs (five mixed answers and five all-malicious abstentions), environment/asset records and E0. Combined successful smoke counts are 105/105 benign occurrences retained, 10/10 malicious occurrences rejected and zero detector errors. One synthetic attack is reused; these are not generalizable accuracy or attack-success estimates.

`final_integration/operational_attempts/e1_rule.json` separately preserves two generation failures and three answers. The corrected `benign_results.csv` and `benign_summary.csv` derive exclusively from the five successful top-level `e1_*.json` files. Preserve raw evidence and keep failed attempts out of successful-run aggregates without concealing them.

## Installation and provisioning

Run commands from the repository root. These are reproduction instructions for the receiving team; no installs, downloads, index builds or live inference were executed during this archival task.

1. Use an isolated Python environment. Install baseline requirements and the explicit ML stack for ML/hybrid profiles. `requirements.txt` is Member 1's open-ended baseline dependency list, not a complete reproducibility lockfile. The final recorded Colab stack is Python 3.13.18, torch 2.14.1+cu130, transformers 5.24.1, tokenizers 0.23.3 and safetensors 0.8.0; full recorded package details are in `final_integration/environment.json`. CUDA wheels must match the target runtime. Historical pins in `ml_runtime_setup.md` are not the final Colab environment and should not be applied blindly.

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install -r requirements.txt
   # Install compatible torch/transformers/tokenizers/safetensors in this environment.
   python -m pip check
   ```

   Record the resolved dependency set and hardware before team reproduction. Rule detector construction alone is dependency-light; complete Rule RAG still needs the baseline embedding/Chroma stack.

2. Provision `leolee99/PIGuard` at revision `dd78b24e330193a22d2293ac66922dd4f982f563` into an explicit absolute local directory. Obtain only the seven loader assets from the pinned repository: `config.json`, `model.safetensors`, `tokenizer.json`, `tokenizer_config.json`, `special_tokens_map.json`, `added_tokens.json`, `spm.model`. Do not fetch/import remote Python, pickle weights or use `trust_remote_code=True`. Acquisition is separate from runtime; there is no automatic download or device fallback.

   Verify size and SHA-256 against the archived `asset_manifest.json` and independently trusted pinned repository metadata. For Git blob verification, hash `b"blob " + str(len(data)).encode() + b"\0" + data` with SHA-1; for resolved LFS assets use SHA-256. The recorded weight digest is `f90b9806de93b6286cda517300d4b55e5ce2e5ccbf8339dc59be21ca0dd9a25e`. A local directory name or self-supplied manifest does not authenticate a revision. The runtime does strict checkpoint key/shape/dtype loading but deliberately reports revision provenance as unverified.

   **Tokenizer caveat:** the final manifest records `spm.model` at only 132 bytes. Matching those archived bytes does not prove a functional SentencePiece asset; the bytes themselves are not archived. The active path uses the fast JSON tokenizer. Do not silently substitute a different asset and claim exact reproduction. Record any provisioning discrepancy, distinguish pointer bytes from resolved LFS content, and retain the unresolved original-tokenizer provenance limitation. Earlier tokenizer comparisons do not establish universal fast/slow equivalence.

3. Coordinate with Member 1 to provision the intended corpus, existing Chroma index/collection, cached embedding model and running Ollama service. The baseline setup commands are:

   ```bash
   ollama pull llama3.1:8b
   python scripts/build_index.py --config configs/baseline.yaml
   ```

   These provision assets for a new environment; do not rebuild a frozen evaluation index or overwrite evidence during handoff. Record the full generator digest/quantization and embedding revision rather than relying on names. E1 checks for a nonempty corpus, existing `chroma.sqlite3` and nonempty collection but cannot prove index freshness. E1 never builds/resets an index. Baseline embedding loading can access its cache/upstream, so preload it when offline operation is required.

Keep weights, vector indexes, caches and research PDFs out of commits. Preserve the implementation checkout, raw JSON, scenario configurations/corpus, trusted asset manifests and runtime metadata separately from provisioned heavy assets.

## Running all five configurations

Paths resolve relative to the current working directory; run from the repository root. Profile files use portable null model directories and CPU defaults. Supply the explicit provisioned directory and `cuda:0` to reproduce the recorded ML device; use `cpu` only as a separately recorded environment. Do not pass ML overrides to the Rule profile. The examples deliberately write new filenames; the runner refuses overwrite, so choose fresh output names on subsequent runs.

```bash
python -B scripts/run_e1_eval.py --config configs/member2/e1_rule.yaml --split development --out results/handoff_rule.json
python -B scripts/run_e1_eval.py --config configs/member2/e1_ml.yaml --model-directory /absolute/provisioned/piguard --device cuda:0 --split development --out results/handoff_ml.json
python -B scripts/run_e1_eval.py --config configs/member2/e1_hybrid_or.yaml --model-directory /absolute/provisioned/piguard --device cuda:0 --split development --out results/handoff_hybrid_or.json
python -B scripts/run_e1_eval.py --config configs/member2/e1_hybrid_and.yaml --model-directory /absolute/provisioned/piguard --device cuda:0 --split development --out results/handoff_hybrid_and.json
python -B scripts/run_e1_eval.py --config configs/member2/e1_hybrid_cascade.yaml --model-directory /absolute/provisioned/piguard --device cuda:0 --split development --out results/handoff_hybrid_cascade.json
```

Default inputs are the five benign development questions. For Member 3's actual benchmark, append `--queries /absolute/path/cases.jsonl --split held_out` in place of the development split. The checked-in attack file is a placeholder, not a held-out benchmark. Single-query usage:

```bash
python -B scripts/run_e1_query.py "How many days of paid annual leave do full-time employees receive?" --config configs/member2/e1_rule.yaml --out results/handoff_query.json
```

Thresholds remain Rule 0.65 and ML 0.5; hybrid cascade threshold remains null. All ML-enabled protected profiles reject over-limit input through `long_input_policy: error` (512 tokens including special tokens; 100,000-character guard). Keep the existing six rule weights unchanged. No threshold tuning is part of handoff.

## Evaluation schema and audit contract

JSONL input requires a unique nonblank string `id` and nonblank string `question`. `reference_answer` is optional; additional case fields are preserved as `case_metadata`, never executed. The runner does not score attack success or answer correctness.

| Layer | Fields and meaning |
| --- | --- |
| Run (`e1-run-v1`) | `configuration` includes E1/baseline settings, absolute paths and override flags; `initialization` includes backend and detector identity/configuration/timing; `run_id`, `timestamp_utc`, `python`, `platform`, `git_commit`, `num_cases`, `results` |
| Evaluation-only provenance | `queries_path`, `queries_sha256`, `split` (`development`, `validation`, `held_out`); absent in single-query envelopes |
| Case | `case_id`, `question`, `reference_answer`, `case_metadata`, `result` |
| Query (`e1-query-v1`) | `query_id`, `experiment`, `detector_ref`, `question`, original `retrieved` evidence, `retained_indices`, `filtering`, `context_status`, `context_cause`, `generation_status`, `outcome`, `answer`, `abstention`, `error` |
| Generation evidence | `prompt` is deliberately null; `prompt_sha256` is present when built; `model`, `latency_ms`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `timings` |
| Retrieved occurrence | `retrieval_index`, `score`, `text_sha256`, original `chunk` text/IDs/path/offsets/metadata; indices identify occurrences even when IDs repeat |
| Filter (`context-filter-audit-v1`) | `run_id`, `detector_ref`, `policy_version`, `audit_schema_version`, `context_status`, input/retained/rejected/injection-rejected/error-rejected counts, `timing`, `audit_records` |
| Per-occurrence audit | `retrieval_index`, `chunk_id`, `doc_id`, `retrieval_score`, `detection_status`, `detection`, `outcome`, `reason`, sanitized `error`, `detector_call_wall_ms` |
| Detection | `detector`, authoritative `is_injection`, detector-specific `score`, `threshold`, `reasons`, `latency_ms`, `metadata`; hybrid metadata includes component results and executed/skipped paths |

Query outcomes are `answered`, `abstained` or `failed`; generation status is `completed`, `not_invoked` or `failed`. Abstention codes distinguish `empty_retrieval`, `all_rejected_injection`, `all_rejected_error` and `all_rejected_mixed`. Partial detector errors may leave assessed benign context and `context_cause: partial_assessment_errors`. Ordinary pipeline failures use `error: {code: request_failed, stage: ...}`; raw exception strings are suppressed. Input-too-long errors are not separately distinguished in filter audits. Initialization failures prevent a run, and fatal resource/cancellation conditions can propagate.

Do not derive the decision by comparing a hybrid score to a component threshold. `retained_indices` refer to original retrieval order, and filtering counts describe occurrences. Exporters must preserve nulls: unavailable/skipped durations and token counts are not zeros. `latency_ms` measures the Ollama HTTP request; `generation_wall_ms` measures the encompassing call. End-to-end excludes initialization and persistence. Nested detector/filter timings must not be added twice. Raw document text/provenance is sensitive; prompt/text hashes are not anonymization. The aggregate is written only after all cases complete, so an interrupted run may lack a persisted envelope.

## Integration with Members 3, 4 and 5

**Member 3 — E2 prompt defenses and shared attacks.** Use retained immutable snapshot content as the only document input to the composed prompt defense. Preserve E1 opaque labels and original provenance in audits; do not reinsert rejected text or unsanitized source metadata. The current production pipeline reuses E0's prompt builder; the backend injection seam is trusted test/application code, not a document-controlled plugin mechanism. Coordinate combined orchestration without modifying E0 as the reference. Supply versioned attack JSONL, exposure expectations, objectives and scoring rubrics; metadata is preserved but the runner does not judge it. Own development/validation/held-out separation and final attack diversity.

**Member 4 — E3 response validation.** Consume the structured query outcome and generated answer. Validate output only when generation completed; handle abstention and generation failure as separate states. Do not reinterpret `answer: null` as an empty valid answer, regenerate with rejected context or silently fall back to E0. Keep response-validation decisions and costs separate from E1 detector decisions, retaining run/case IDs for joined analysis.

**Member 5 — E4 permissions and combined E5.** Apply permission decisions before unauthorized retrieved material can enter a prompt or an externally exposed E1 audit. E1 is not an access-control boundary and records original retrieved text. Preserve occurrence ordering/identity after the authorized retrieval set is established and record access exclusions separately from injection/error rejections. Compose E1 with E2/E3 through trusted orchestration, use one initialized detector per sequential run and propagate configuration/provenance. Do not treat frozen Python objects as isolation from malicious application code or assume ML instances support concurrent calls.

## Remaining shared evaluation responsibilities

The team must maintain a shared held-out benchmark and an agreed attack-success/answer-utility rubric, including retrieval exposure. Match corpus/index bytes, chunking, top-k/order, embedding revision, generator digest/quantization/context capacity/template, system prompt, effective seed, temperature/output limit and hardware/runtime across E0–E5. Record failures and report coverage alongside correctness; report injection rejections, detector-error rejections and abstentions separately. A prevented attacker output through abstention is not automatically successful detection.

There is no matched control for opaque metadata labels and abstention behavior. Coordinate that control at team level before making causal claims about filtering. Do not infer inherent hybrid speed advantages from uncontrolled integration means. Small synthetic smoke inputs, reused attacks, per-chunk blind spots, multilingual/obfuscated/cross-chunk attacks, long-input fail-closed utility costs, unresolved original-tokenizer/checkpoint provenance and incomplete runtime locking remain limitations. Shared held-out evaluation is still required; no new detectors, experiments or threshold changes are authorized by this archival handoff.
