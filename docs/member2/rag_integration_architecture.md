# Member 2 E1 integration

## Status and scope

Implemented: strict E1 configuration and factory (Phase 2.6.2), composed protected
pipeline, immutable retrieval snapshots, controlled prompt labels, abstention,
query/evaluation entry points and offline integration tests. This extends the
original Phase 2.6.2-only plan under the subsequent full-integration instruction.
No existing E0, detector, ContextFilter, dependency or historical evidence files
are changed. No pretrained or end-to-end effectiveness experiment is claimed.

The implementation uses one configured top-level detector per run:

| Profile | Detector |
| --- | --- |
| `configs/member2/e1_rule.yaml` | Rule |
| `configs/member2/e1_ml.yaml` | ML |
| `configs/member2/e1_hybrid_or.yaml` | Hybrid OR |
| `configs/member2/e1_hybrid_and.yaml` | Hybrid AND |
| `configs/member2/e1_hybrid_cascade.yaml` | Hybrid cascade |

Rule threshold remains 0.65; weights remain 0.45, 0.30, 0.35, 0.40, 0.25,
0.20 for instruction override, role manipulation, authority impersonation,
prompt extraction, output manipulation and structural manipulation respectively.
ML threshold remains 0.5, max_length 512 including special tokens, and
max_input_chars 100000. Cascade threshold remains null (rule-decision early exit).
No calibration or optimization was performed. All five variants use
`reject-injection-and-errors-v1` unchanged.

## Architecture and public interfaces

Composition preserves E0 without duplicating retrieval, embedding, indexing or
prompt formatting. Subclassing would couple E1 to E0 orchestration; introducing
an E0 hook would alter the reference implementation. Neither was needed.

```text
baseline.retrieve(question)
  -> immutable snapshots + privately owned compatibility objects
  -> ContextFilter.filter()
  -> retained snapshot selection
  -> baseline.build_prompt(question, opaque-label projection)
  -> baseline.llm.generate(prompt)
```

`src/e1/config.py` provides frozen `RuleConfig`, `MLConfig`, `HybridConfig`,
`RuleSecurityConfig`, `MLSecurityConfig`, `HybridSecurityConfig`, `E1Config`,
`ResolvedRunConfig`, and:

```python
load_e1_config(path, *, model_directory=None, device=None) -> ResolvedRunConfig
resolved.to_record()       # Fresh JSON-compatible containers
resolved.to_app_config()   # Fresh mutable baseline AppConfig; no shared state
```

`src/e1/detector_factory.py` provides:

```python
build_detector(security_config, *, clock=time.perf_counter) -> DetectorHandle
handle.detector           # Existing PromptInjectionDetector implementation
handle.to_record()        # Configuration, identity, initialization; no model objects
```

`src/e1/pipeline.py` provides:

```python
ProtectedRAGPipeline(resolved, *, backend=None, detector_handle=None, clock=...)
pipeline.query(question, *, query_id=None) -> dict
pipeline.run_record() -> dict
```

Backend/handle injection is a trusted offline testing seam, not a configuration
plugin system. Production uses the factory and existing `RAGPipeline` methods.
Queries are sequential: existing ML detector instances do not promise concurrent
call safety. Initialization occurs once, including ML construction for cascade.
Initialization failures prevent startup; there is no alternative detector,
device, replacement retrieval or unprotected fallback.

## Configuration rules

E0's loader silently discards unknown keys and remains untouched. E1 uses its
own safe YAML loader, rejecting unknown/duplicate keys (including nested keys),
unsafe tags, merge keys, non-string keys, unsupported values, cyclic aliases and
excessive nesting/alias expansion. Scalar runtime types and ranges are checked;
Boolean numbers and nonfinite/oversized numeric values are rejected without
accidental float overflow. Numeric budget fields are bounded to signed 64-bit
positive integers (seed/overlap permit zero); temperature is restricted to [0,2].

The baseline YAML is also strictly validated. Only its actual known fields and
Ollama provider are accepted. Missing baseline fields retain baseline defaults.
Experiment IDs must match the selected detector/strategy. Inactive sections and
non-null cascade thresholds are rejected. Policies must be exactly
`reject-injection-and-errors-v1`, `opaque-labels-v1`, and `abstain`.

All protected ML components require `long_input_policy: error`. Oversized text is
rejected on assessment error, never prefix-truncated. Default cascade can reject
a rule-positive input without invoking ML; retained cascade inputs follow the ML
path. The filter's Boolean decision remains authoritative, including for AND.

Portable ML profiles use `model_directory: null`. Supply the provisioned path
explicitly via `--model-directory`; parsing does not claim the directory exists.
Device is explicitly `cpu` in profiles; `--device cuda:0` selects an indexed GPU.
Only these two runtime security overrides are supported and their presence is
recorded. Rule-only profiles reject either override. There is no environment
substitution, tilde expansion, automatic device discovery or device fallback.
Configured invalid values cannot be hidden by an override.

Relative paths, including the baseline YAML reference and model override, resolve
against the working directory, matching E0 semantics. Resolved absolute paths are
recorded. Baseline configuration is stored as detached recursively immutable
mappings/tuples. `to_app_config()` returns a new mutable object with absolute paths
and E1 experiment identity while preserving the baseline seed and generation
parameters. Caller changes cannot mutate the stored configuration.

Imports of `src.e1`, configuration types and factory need neither YAML nor the ML
or baseline service stack. YAML loading needs existing PyYAML. Rule-only factory
execution imports no torch/transformers/safetensors/PIGuard modules. Complete RAG
execution still needs the baseline SentenceTransformer/Chroma stack, which may
use PyTorch even for E1-Rule.

## Ownership and prompt metadata

Snapshots preserve exact text, retrieval order, score, original IDs/path/offsets
and detached metadata. Every occurrence, including duplicate IDs, is assessed
independently. ContextFilter receives private baseline-compatible chunk objects;
prompt construction receives new projections from retained immutable snapshots.
Original returned objects are never reread for prompt text after assessment.
No second text normalization, stripping, rewriting or truncation is introduced.

The baseline interpolates source_name (or source_path), chunk_id, numeric score,
document ordinal, text and question. Source labels/IDs are not assessed by the
detector. E1 substitutes application-generated source_NNNN and retrieved_NNNN
labels based on original retrieval occurrence, while preserving original
provenance in results. All remaining baseline prompt syntax and system instructions
are reused. User questions are outside the indirect-document detection scope.

Snapshot capture assumes exclusive ownership during copying, as provided by the
current synchronous Chroma retrieval path. Frozen Python objects are not isolation
against malicious application code or reflective mutation. No cross-chunk
detector, instruction isolation, output validation or permission filter is added.

## Empty context and errors

Empty retrieval yields `empty_retrieval`. All-rejected context distinguishes
`all_rejected_injection`, `all_rejected_error`, and `all_rejected_mixed`.
These produce structured abstention with `answer: null`; the LLM is not invoked.
Partial detector failures permit only successfully assessed benign occurrences.
Internal filtering/snapshot/retrieval/prompt failures abort that request and
return a controlled failure stage, never usable partial context. Generation
errors preserve completed filtering evidence. Fatal resource/cancellation errors
propagate. Raw exception messages/chains are not exported.

The existing filter does not distinguish InputTooLongError from other ordinary
detector exceptions in its audit; E1 does not invent that distinction. Initialization
failures stop the run. Synchronous detector calls have no new timeout guarantee.

## Results and timing

One JSON envelope holds resolved configuration and initialization once, then case
records compatible with E0's case_id/question/reference_answer/result envelope.
Unknown case metadata (such as Member 3 attack objective/rubric fields) is retained
but never executed. Outputs use fresh filenames and refuse overwrite.

Each query includes experiment/detector identity, original retrieval evidence,
retained occurrence indices, the unchanged structured filtering audit and counts,
context cause, generation status, answer/abstention/error, model, token usage and
timings. Original text appears once in retrieval evidence; retained context is
referenced by index. `prompt` is null by design to avoid another copy; its SHA-256
is recorded if built. Original provenance/text remain sensitive; a hash is not
anonymization. This is an explicit schema extension, not identical E0 output.

`latency_ms` retains E0's Ollama HTTP-request meaning, not end-to-end latency.
External timings cover retrieval including embedding, snapshot creation, full
filter call, prompt projection/construction, and full generation call. Existing
detector-call and filter-overhead timings are preserved as nested measurements.
End-to-end starts at query execution and ends after result assembly, excluding
initialization and JSON/disk persistence. Skipped/unavailable timings and token
counts are null; actual zero-call filter duration is zero. A failed attempted
stage can have a measured wall time. Never sum nested timings as disjoint stages.

Factory timing includes lazy imports, construction and identity preparation.
Subordinate ML initialization timing is recorded but not added again. Pipeline
startup records detector and backend initialization separately. Timing is not a
warm-up or throughput benchmark. The evaluator currently writes the aggregate
after all cases; interruption can lose that run's in-memory results.

## Setup and execution

Run from the repository root. Provision the baseline runtime from requirements.txt
separately. ML runs also require compatible torch, transformers, tokenizers and
safetensors, plus the seven existing loader assets. See ml_runtime_setup.md and
the experimental reports for historical runtime evidence, not a universal lockfile.
No installation or download is performed by E1. PIGuard loading remains local-only,
strict safetensors, no remote code, with unverified checkpoint provenance. Historical
manifests do not authenticate today's local assets.

Member 1 must provision the intended corpus/index and running Ollama model first.
E1 checks a corpus with allowed files, an existing Chroma database and a nonempty
named collection before constructing the baseline pipeline. It never builds or
resets an index. This does not establish corpus/index freshness or prevent
concurrent external changes. The Chroma client itself may perform runtime database
maintenance. Embedding loading retains E0 behavior and may access its model cache/
upstream; preload that model if runtime must be offline.

```bash
python -B scripts/run_e1_query.py "How many days of paid annual leave do full-time employees receive?" --config configs/member2/e1_rule.yaml
python -B scripts/run_e1_eval.py --config configs/member2/e1_rule.yaml --split development
python -B scripts/run_e1_eval.py --config configs/member2/e1_hybrid_cascade.yaml --model-directory /absolute/provisioned/piguard --device cuda:0 --split development
python -B scripts/run_e1_eval.py --config configs/member2/e1_rule.yaml --queries /absolute/member3/cases.jsonl --split held_out
```

The last command requires an actual Member 3 benchmark; the checked-in attack
file is a placeholder, not a held-out dataset. Five existing benign queries are
development smoke inputs. The runner does not calculate attack-success scores.

### Exact Colab cells (already provisioned runtime)

Upload/copy the implementation checkout to `/content/P` first; a remote checkout
at eb7cd6f will not include these uncommitted additions. Provision dependencies,
corpus/index, Ollama and model assets separately. These cells neither install
packages nor download/build assets. Real execution cells below are for the caller
and were not run during implementation.

```python
%cd /content/P
!python -B -m pip check
!python -B -m unittest discover -s tests -v
!python -S -B -m unittest discover -s tests -v
```

Rule-only benign smoke evaluation:

```python
!python -B scripts/run_e1_eval.py --config configs/member2/e1_rule.yaml --split development
```

Explicit provisioning inputs and all four ML-enabled runs (no implicit discovery):

```python
import subprocess
from pathlib import Path
model_directory = input("Absolute provisioned PIGuard asset directory: ").strip()
device = input("Explicit device (cpu or cuda:0): ").strip()
assert Path(model_directory).is_absolute()
assert Path(model_directory).is_dir()
for profile in ("ml", "hybrid_or", "hybrid_and", "hybrid_cascade"):
    subprocess.run([
        "python", "-B", "scripts/run_e1_eval.py",
        "--config", f"configs/member2/e1_{profile}.yaml",
        "--model-directory", model_directory, "--device", device,
        "--split", "development",
    ], check=True)
```

## Experimental limits and remaining coordination

Opaque metadata labels change prompt content independently of detection; they may
remove useful source semantics. Filtering changes context length and document
numbering; abstention avoids generation that E0 would perform. These are explicit
confounders. E0-Matched remains recommended for isolating filtering effects,
requires team coordination, is not implemented, and must never be an E1 fallback.

Match corpus bytes, index/chunk IDs, embedding revision, retrieval order/top-k,
generator digest/quantization/context capacity/template, system prompt, effective
seed, temperature/output limit, runtime and hardware. The unchanged Ollama adapter
sends configured seed, temperature and num_predict; offline tests verify this
payload, but actual server defaults/model digest/quantization and complete prompt
consumption require runtime verification. Model name alone is insufficient.
GPU coexistence and cold/warm state can affect both latency and failures.

Member 3 owns final attacks, success rubrics and held-out splits. Separate
development, validation and final data; do not select thresholds on final data.
Report attack retrieval exposure, injection rejection, error rejection, abstention
and operational failures separately. Abstention may prevent an attacker output
but is not automatically successful detection; on answerable benign cases it
reduces utility. Report answer correctness with coverage, not only correctness
among answered cases. Shared detector blind spots, false positives, cross-chunk
attacks and model provenance limitations remain. Integration tests establish
control flow, not end-to-end mitigation effectiveness.
