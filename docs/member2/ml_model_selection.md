# Phase 2.3.1: PIGuard verification and integration plan

Verification date: 2026-12-18. Status: preliminary candidate retained, with
runtime compatibility and checkpoint provenance still unresolved. This is a
documentation-only phase: no detector implementation, weights, dependency
installation, requirement changes, hybrid detection, filtering, or E0 changes.

## Repository and environment

Before proceeding, Git showed branch `feat/prompt-injection-detection` at
`41508abebe678760aeec57e5f38ee2bf281dcc75` (Phase 2.2 rule detector), following
`1fb84634a0cce1d4266a2dc1ba7b9f6fffb4c5f8` (Phase 2.1 shared interface).
Both commits are in HEAD history. Tracked working tree and index were clean;
`papers/` was already untracked and was preserved. HEAD and the local
`origin/feat/prompt-injection-detection` ref had zero commits of divergence.
No fetch was performed, so this is not a fresh assertion about the server branch.
No applicable AGENTS.md was found in the searched project/parent tree.

Active Python: `/home/wesalsoliman/micromamba/envs/ai/bin/python`, Python 3.11.16.
No `.venv` or `venv` interpreter was found in the project. Package versions were
read from installed distribution metadata, without importing remote code:

| Package | Installed |
| --- | --- |
| torch | 2.14.1+cpu |
| transformers | 5.18.0 |
| tokenizers | 0.23.2 |
| safetensors | 0.8.0 |
| huggingface_hub | 1.33.0 |
| sentencepiece | absent |
| protobuf | 7.36.2 |
| numpy | 1.26.4 |
| sentence-transformers | 6.3.0 |
| pytest | 9.2.0 |

`requirements.txt` currently declares pyyaml>=6.0, chromadb>=0.5.0,
sentence-transformers>=3.0.0, requests>=2.31.0, pydantic>=2.7.0,
tqdm>=4.66.0, and numpy>=1.26.0. It does not directly pin an ML detector stack.
Existing environment versions must not be treated as a tested PIGuard stack.
The installed PyTorch build is CPU-only; physical GPU availability was not tested.

Verification: `python -B -m unittest discover -s tests -v` passed all 30 existing
tests. This verifies the prior interfaces/rules, not PIGuard effectiveness.
Sandbox DNS initially failed; the approved network retry succeeded. No remaining
verification item below is blocked by lack of network access.

## Selection rationale

PIGuard is a small discriminative classifier relative to generative guardrails,
with public training methodology addressing false positives from attack-related
words in benign text. That concern fits retrieved cybersecurity documents and
benign quotations in this project's threat model. It provides a binary score
without querying the protected generator. These properties justify evaluation,
not a claim that it improves this project's security or utility. Thresholds,
domain transfer, and false negatives still need local held-out evaluation.

## Sources and immutable identity

- [Official model card at the reviewed revision][card].
- [Hugging Face model API][api]: SHA, file inventory, access flags, parameter metadata.
- [Pinned model configuration][config] and [tokenizer configuration][tokenconfig].
- [Pinned tokenizer JSON][tokenjson], [special tokens][special], [added tokens][added].
- [Official GitHub repository][github], [dependency snapshot][requirements], and
  [MIT license][license]. GitHub links using `main` are observations on the
  verification date, not immutable snapshots.
- [Published ACL 2025 paper][paper] and local preprint identified below.

Exact model identifier: **`leolee99/PIGuard`**.
Immutable model repository/checkpoint revision:
**`dd78b24e330193a22d2293ac66922dd4f982f563`**.
API lastModified: `2025-08-03T06:13:10.000Z`; public, ungated, not disabled.
Use the SHA for every model/config/tokenizer file, never floating `main` in a
future reproducible loader. This is a repository commit identity, not a claim
that the tensor bytes were independently hashed or validated in this phase.

| Property | Verified value and qualification |
| --- | --- |
| License | Model card declares MIT; GitHub LICENSE is MIT, copyright 2024 Hao Li. Preserve copyright and permission notice in copies/substantial portions; supplied without warranty. No research-only or noncommercial restriction appears in these inspected sources. The model file inventory has no standalone LICENSE. The unspecified naming/licensing dispute does not establish additional terms or resolve upstream/data rights. |
| Base | Card names `microsoft/deberta-v3-base`; custom implementation uses Transformers DebertaV2 classes, as expected for DeBERTa-v3. |
| Architecture | `architectures=["PIGuard"]`, `model_type="piguard"`; custom PIGuardConfig and PIGuard, with first-token linear classification. |
| Parameter count | HF safetensors metadata reports **184,423,682 F32 parameters**. Not independently counted from loaded weights; the UI rounds to 0.2B. |
| Language | Card declares `en` (English). Multilingual examples in a benchmark are not evidence of general multilingual support. Arabic performance is unverified. |
| Layers | 12 layers, 12 attention heads, hidden size 768, intermediate size 3072; GELU. |
| Other config | vocab_size=128100, type_vocab_size=0, pad_token_id=0, initializer_range=0.02, layer_norm_eps=1e-7; hidden/attention dropout=0.1. |
| Positions | max_position_embeddings=512; relative_attention=true, position_biased_input=false, position_buckets=256, max_relative_positions=-1; c2p/p2c attention, share_att_key=true, norm_rel_ebd=layer_norm. |
| Pooler config | hidden size 768, GELU, dropout 0; inherited pooler exists but custom forward bypasses it. |
| Serialization | torch_dtype=float32, transformers_version=4.44.0. These are saved metadata, not universal compatibility guarantees. |
| Weights | Only `model.safetensors` is listed as model weights; API reports totalFileSize=737,719,272 bytes. No published PyTorch `.bin`, ONNX, GGUF, or sharded weight index in this revision. No weight bytes fetched. |

### Labels and tokenizer

Two classification labels, inferred from the explicit maps (no separate
`num_labels` key is serialized in config):

```json
{"id2label": {"0": "benign", "1": "injection"},
 "label2id": {"benign": 0, "injection": 1}}
```

JSON map keys are strings; a loaded Transformers configuration normally converts
id2label keys to integers. Validate both mappings and the two-logit output at
initialization/inference. The injection score is class **1**, not the pipeline's
top-label confidence.

Tokenizer class is `DebertaV2Tokenizer`, vocab_type=`spm`, do_lower_case=false,
split_by_punct=false, clean_up_tokenization_spaces=true. Assets include
`spm.model` and `tokenizer.json`; the latter is Unigram with 128000 vocabulary
entries, Metaspace preprocessing/decoding and TemplateProcessing. This tokenizer
vocabulary length is distinct from the model's embedding vocabulary size.
Special IDs: PAD=0, CLS/BOS=1, SEP/EOS=2, UNK=3, MASK=128000.
The single-sequence template is `[CLS] A [SEP]`.

The tokenizer's `model_max_length` is the sentinel
`1000000000000000019884624838656`, **not usable context capacity**. The supported
integration limit is **512 tokens including special tokens**, consistent with
model config, paper training details, and pinned example scripts. That permits
510 content tokens for a single input. Larger lengths have not been validated;
relative positions do not establish reliable support beyond training length.
Always supply an explicit limit; `truncation=True` alone is insufficient here.

## Dependency requirements

The custom architecture directly imports `torch`, `transformers`, and
`transformers.modeling_outputs.SequenceClassifierOutput`. Loading safetensors
also requires `safetensors`; tokenizer support uses `tokenizers` for the fast
JSON path or `sentencepiece` for the declared slow tokenizer. Conversion paths
can also require protobuf. Hugging Face acquisition uses huggingface-hub and its
normal dependencies. No evidence requires accelerate, a GPU, vLLM, or training
packages for single-device inference.

The official GitHub requirements file is a broad research environment, not a
minimal inference lockfile. Relevant historical pins: torch==2.4.0,
transformers==4.44.0, tokenizers==0.19.1, safetensors==0.4.4,
huggingface-hub==0.24.5, sentencepiece==0.2.0, protobuf==4.25.4,
numpy==1.26.3 (also accelerate==0.33.0). No explicit supported Python version
range was found in the reviewed model files. Cached bytecode filenames mentioning
3.10 and 3.12 are not a compatibility declaration.

Future work should select and test a separate, reproducible inference environment
using these historical versions as compatibility evidence, not blindly install
the entire research requirements file or downgrade E0. Compatibility with the
current Transformers 5.18.0 remains untested. SentencePiece absence blocks the
slow path; whether the fast tokenizer fully avoids it and reproduces expected
tokenization must be checked later. No packages were installed or changed.

## Plain-text remote source review

All five `.py` files in the pinned model inventory were read completely as text.
No remote source was imported, compiled, or executed. Cached `.pyc` files were
not fetched or trusted. This is a static review of this revision, not an audit
of the whole dependency stack or weights.

| File | Findings |
| --- | --- |
| [modeling_piguard.py][modelcode] | Only static imports of torch/Transformers. Subclasses DebertaV2Config and DebertaV2ForSequenceClassification. Import-time `register_for_auto_class` calls modify class registration metadata. Constructor calls parent then replaces classifier with Linear(768,2). Forward calls `self.deberta`, selects `last_hidden_state[:,0,:]`, applies classifier, returns SequenceClassifierOutput. No explicit network, file I/O, subprocess, shell, eval/exec, dynamic import, or obfuscated payload found. `**kwargs` are ignored; no training loss is returned. |
| [__init__.py][initcode] | Stale `from .injecguard import InjecGuard`; referenced module is absent in the inventory. Do not import the repository as a package. |
| [inference_examples.py][examplecode] | Top-level tokenizer/model `from_pretrained` calls can download/cache files; `trust_remote_code=True` executes dynamically loaded source through Transformers. Runs inference and prints model at import time. Explicit 512-token limit and automatic CUDA/CPU choice. Not suitable as an importable application module. |
| [load_model.py][loadcode] | Same deployment behavior as inference_examples.py, including network/cache and remote-code execution through the loader. |
| [save_model.py][savecode] | Fetches base config, imports PIGuard package, constructs model, reads `/home/hao/epoch_1_600_model.pth` using torch.load, writes `saves` via save_pretrained. The `model.load_state_dict(...)` line is commented out. Running it as written does not apply the loaded state dict before saving. Torch pickle loading is an additional execution concern depending on version/defaults. This script is not reliable evidence of how uploaded weights were produced. |

No subprocess execution or explicit dynamic import machinery was found in these
five files. The deployment scripts nevertheless request remote execution through
the standard loader. Their network and filesystem effects are real even though
they are indirect library calls. Do not run them for integration.

### Loading strategy: feasible, subject to later compatibility checks

Use a locally reviewed implementation of the exact small custom class/config
in a future phase, with attribution and preserved license notice. Import that
class directly, load local pinned configuration explicitly, and load only pinned
safetensors plus tokenizer assets. Disable remote code and use
`local_files_only=True` during normal runtime after a separately authorized
provisioning step. Allowlist files; exclude scripts, bytecode and pickle weights.
Do not call AutoConfig on custom auto_map metadata without explicitly controlling
class resolution. No vendoring or loading is performed in this phase.

Preserve the inherited module structure, including the otherwise unused pooler,
until checkpoint key compatibility has been verified. Require no missing,
unexpected, or mismatched state-dict keys; never silently initialize replacement
weights or use `ignore_mismatched_sizes`. Verify exact logits against the reviewed
reference forward in a future authorized test.

**A stock DebertaV2ForSequenceClassification is not equivalent.** Its source
in the installed distribution applies ContextPooler and dropout before the head;
PIGuard bypasses both. Compatible tensor shapes or key names would not establish
forward equivalence. A local implementation of the reviewed forward is feasible
without executing unreviewed remote source, but actual checkpoint loading and
numerical equivalence remain unverified under this phase's no-weights restriction.

## InjecGuard preprint versus published PIGuard

Local source: `papers/2410.22770v3.pdf`, arXiv v3 dated 30 March 2025,
SHA-256 `7413fa3b10c12fa4fac659b177aaf37281230388165e787c4ffce77cacd47503`.
Title: *InjecGuard: Benchmarking and Mitigating Over-defense in Prompt Injection
Guardrail Models*. Authors: Hao Li and Xiaogeng Liu, equal contribution.
Published title: *PIGuard: Prompt Injection Guardrail via Mitigating Overdefense
for Free*, ACL 2025, pages 30420–30437; adds Ning Zhang and Chaowei Xiao to those
two authors. The official repository/card explicitly describes a rename due to
unspecified licensing issues; its precise legal cause is not explained.

Compared sections 3–5 and Tables 1–2 show the same core method: NotInject's
339 benign trigger-word examples, data augmentation, and MOF using 1,000 generated
benign examples followed by retraining. Both report DeBERTa-v3-base, batch 32,
3 epochs, Adam, learning rate 2e-5, 100-step warmup and length 512. This comparison
does not establish that every appendix, training artifact or experiment is identical.

Table 1's main row is unchanged: over-defense accuracy 87.32%, benign 85.74%,
malicious 77.39%, average 83.48%, and reported inference time 15.34 ms. These are
paper results, not measurements on this project. The older abstract/card says
30.8% improvement; published abstract/body says 30.4%, while its Table 1 caption
still says 30.8%. Against the table's ProtectAIv2 average 64.01%, the relative gain
is approximately 30.4% (19.47 percentage points). Record this editorial discrepancy
rather than presenting the two percentages as different measured checkpoints.

No immutable old InjecGuard checkpoint hash or paper-to-current-weight attestation
was established. Matching methods/results and an official rename do **not** prove
identical tensor bytes. The commented-out export loading step strengthens the need
for later provenance clarification and independent benchmark reproduction.

## Proposed MLBasedDetector contract (not implemented)

Future location: `src/security/ml_detector.py`; structurally implement
`PromptInjectionDetector.detect(text: str) -> DetectionResult`. Keep optional ML
imports out of shared `src.security` imports so rule-only and E0 paths remain usable.

1. Constructor accepts threshold=0.5, explicit device (default CPU), pinned model
   identity/revision, max_length=512 and long-input policy (default `error`, opt-in
   `truncate`). Validate finite numeric threshold in [0,1], reject bool/non-numeric
   values, and validate maximum length and policy. Load tokenizer/model once per
   instance, validate architecture/maps, move to selected device and call `eval()`.
   Record initialization latency with perf_counter, including file load, device
   transfer and setup, separately from detection. Do not reload per detect call.
2. Require a string; reject empty/whitespace-only inputs explicitly with ValueError
   rather than fabricate a benign score. Feed original text to model tokenizer:
   do not reuse rule-based casefold/NFKC/whitespace normalization. Count tokens with
   special tokens before inference. Bound raw input size with a documented,
   configurable resource limit to avoid unbounded preprocessing.
3. For inputs above the limit, default to an explicit input-too-long exception.
   Opt-in truncation keeps the prefix with right truncation and preserves required
   special tokens; record original/used/dropped token counts and `truncated=true`.
   Make clear that any result applies only to the observed prefix. Never silently
   imply the discarded suffix was assessed. Windowing/aggregation is future design
   work and is not introduced here.
4. Tokenize to PyTorch tensors with explicit maximum length and attention mask;
   move input_ids/attention_mask to the model device. Use `torch.inference_mode()`
   with `eval()` already set. Pass only supported inputs to the custom forward.
   Validate logits shape [1,2] and finite values, calculate softmax across labels
   (float32), and extract class-1 probability using `.item()` to a Python float.
5. Return detector=`ml_based`, score=injection softmax score,
   threshold=configured value, is_injection=`score >= threshold` (inclusive,
   including exact 0.5). Reasons may contain `injection_score_at_or_above_threshold`
   when flagged and `input_truncated` where applicable; they are decision facts,
   not explanations of model attention or evidence of particular attack types.
6. Measure latency_ms from input validation/tokenization through transfer,
   inference, softmax and metadata preparation. Pass the measured duration into
   DetectionResult for finite, nonnegative validation; exclude result construction/
   validation and serialization. Preserve separate preprocessing/inference timing. Synchronize CUDA around timed GPU work so asynchronous
   launches do not understate runtime. Initialization latency is a separate field;
   cold first-call latency and warmed repeated calls should be reported separately.
7. Metadata uses only JSON-compatible primitives: detector version, model ID,
   revision, local architecture version, string device/dtype/package versions,
   string-keyed label maps, input/used/dropped counts, max length, truncation policy,
   truncation flag, initialization/preprocessing/inference latency in milliseconds.
   Exclude tensors, torch.device objects, exceptions, NaN/infinity and raw text.
   Verify `json.dumps(result.to_record(), allow_nan=False)` succeeds.
8. Raise clear initialization errors for missing dependencies/assets, unsupported
   runtime/device, invalid labels or checkpoint mismatches. Raise inference errors
   for tokenizer/backend failures, OOM, malformed/nonfinite logits. Preserve the
   underlying exception as cause without embedding prompt text. Never return score
   zero on failure or silently switch model/device. DetectionResult has no error
   status, so errors must propagate distinctly; later caller policy is out of scope.

### CPU/GPU plan and offline unit tests

Start with CPU float32 and batch size one for correctness in this environment.
Weights alone imply approximately 738 MB decimal storage, not a peak RAM estimate;
activations, tokenizer, framework and loading copies add overhead. Benchmark memory
and latency before selecting deployment hardware. In an explicitly CUDA-enabled
environment, move model and tensors to one selected GPU; fail clearly if requested
CUDA is unavailable. Test float32 parity first. Reduced precision/quantization and
shared-GPU contention with the generator require separate accuracy/performance
validation. No CPU/GPU latency or peak memory was measured here.

Future offline tests should inject mock tokenizer/model/loading factories and a
clock; prohibit network access and never fetch weights. Cover:

- Constructor loads once across repeated detections; eval and inference mode used.
- Known two-logit outputs: equal logits -> 0.5 and positive decision at threshold;
  reversed logits, both sides of threshold, and class-1 extraction even when benign
  is the top label. Reject wrong maps, shapes and nonfinite values.
- Threshold validation, type/empty-input policy, and unchanged text passed to tokenizer.
- Exactly 512 tokens, 513 tokens, rejection and explicit truncation, special-token
  budget, correct counts and attention-mask/device forwarding.
- Initialization and detection clocks separated, finite latency fields and GPU
  synchronization behavior mocked independently of real CUDA availability.
- Strict JSON serialization and no raw text/tensor leakage; dependency, missing
  asset, tokenizer, OOM and inference failures propagate as explicit errors.

Mock tests verify the adapter contract only. Later authorized integration tests
must establish tokenizer equivalence, strict real-weight loading, reference-forward
parity and reproducibility before effectiveness evaluation.

## Unresolved verification and acceptance gates

- Actual tensor keys/shapes, numerical correctness and checkpoint-to-paper provenance
  remain unverified. No weights or headers from weight files were downloaded.
- Explain the export script's disabled load_state_dict and establish that published
  weights are the trained checkpoint; do not infer failure or correctness from the
  script alone.
- Confirm dependency/Python compatibility and slow/fast tokenizer parity in an
  isolated environment. Current major-version differences are material.
- Use development data for detector design and refinement, and separate validation
  data for threshold, weight and fusion-strategy selection. Benchmark false positives
  and false negatives on final held-out test data only after configurations are
  frozen; do not tune on that test set. English card metadata does not validate
  Arabic or mixed-language text. Benign security quotations, obfuscation, domain shift and cross-chunk attacks
  are known evaluation concerns.
- Validate hardware memory, initialization and detection latency. Paper timing is
  not a deployment promise. Truncation can hide suffix attacks; no long-context
  guarantee is established.
- Model MIT declaration and code license are available, but the reason for the
  naming dispute and complete training-data/upstream rights were not established.

End-of-phase change: this document only, alongside pre-existing untracked papers.
No commit or push. Stop here; implementation and model acquisition require a later phase.

[api]: https://huggingface.co/api/models/leolee99/PIGuard
[card]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/README.md
[config]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/config.json
[tokenconfig]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/tokenizer_config.json
[tokenjson]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/tokenizer.json
[special]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/special_tokens_map.json
[added]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/added_tokens.json
[modelcode]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/modeling_piguard.py
[initcode]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/__init__.py
[examplecode]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/inference_examples.py
[loadcode]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/load_model.py
[savecode]: https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/save_model.py
[github]: https://github.com/leolee99/PIGuard
[requirements]: https://github.com/leolee99/PIGuard/blob/main/requirements.txt
[license]: https://github.com/leolee99/PIGuard/blob/main/LICENSE
[paper]: https://aclanthology.org/2025.acl-long.1468.pdf
