# Member 2: E1 detection and context filtering design

## Status and scope

Phase 2.1 established the shared detection interface. Phase 2.2 adds a
standard-library rule-based detector, non-destructive normalization, unit tests,
and a preliminary local-paper literature review. Phase 2.3.2 adds the local PIGuard architecture, strict local-assets loader,
and ML detector described below. Phase 2.3.3 completed preliminary pretrained
inference and development experimentation, documented in
[ml_experimental_report.md](ml_experimental_report.md), not final held-out
effectiveness evaluation. Phase 2.4.1 adds configurable hybrid detection
through injected components; Phase 2.4.2 corrects the default cascade policy. Filtering and pipeline integration are not implemented. E0 remains the reference baseline; its files and configuration
are unchanged. The reported successful Colab run with Llama 3.1 8B on a Tesla T4
is project context, not a new experimental result from this phase.

## Threat model

An attacker can place or alter text in lower-trust corpus documents that may be
retrieved for a legitimate user query. The attacker attempts to make the generator
treat document content as instructions, for example by impersonating system
messages, overriding the task, redirecting the answer, or requesting disclosure
of information present in the model's context. The trust boundary is between
retrieved evidence and instructions controlling the assistant.

E1 assumes that application code, detector configuration, and system instructions
are not attacker-controlled. Direct malicious user prompts, compromised model
weights or infrastructure, permission enforcement, and output validation are
outside this component's scope. Mentioning an attack in a benign cybersecurity
document is not by itself an attack; such examples are important false-positive
cases. Detection cannot guarantee prevention, particularly for obfuscation or
instructions spread across multiple chunks.

## Proposed architecture (future phases)

The intended flow is:

`query -> baseline retrieval -> per-chunk detection -> context policy -> prompt construction -> generation`

A future E1 wrapper will call the existing retrieval API, pass each chunk's text
to a detector, retain the result alongside its chunk identifier, and apply a
separate filtering policy before prompt construction. The wrapper will preserve
retrieval order and provenance for retained chunks and log detection and filtering
decisions for evaluation. Detection reports risk; the context policy decides what
to retain. E0 execution will remain available unchanged.

No wrapper or policy is added in Phases 2.1 or 2.2. Chunk-level scanning is provisional:
whole-context scanning may be needed to study cross-chunk attacks. Removing flagged
chunks, handling an empty retained context, replacing removed chunks, and handling
detector errors are all provisional policies requiring explicit evaluation.

## Shared interface

`src.security.PromptInjectionDetector` is a structural `typing.Protocol` with
`detect(text: str) -> DetectionResult`. Implementations need not inherit from it.
The interface uses only the Python standard library and imports no Ollama,
ChromaDB, sentence-transformers, or RAG modules. It does not specify a model
backend or enforce runtime protocol checks.

| Field | Meaning |
| --- | --- |
| `detector: str` | Detector identifier; version/configuration details can be recorded in metadata. |
| `is_injection: bool` | Detector's final classification under its decision policy. |
| `score: float` | Finite detector-specific risk value in the inclusive interval [0, 1]; higher means greater risk. |
| `threshold: float` | Finite decision threshold in [0, 1], reported for reproducibility. |
| `reasons: list[str]` | Optional explanations or rule identifiers; defaults to a fresh empty list. |
| `latency_ms: float` | Finite, non-negative detection duration in milliseconds; defaults to 0.0. |
| `metadata: dict[str, Any]` | Optional structured details; defaults to a fresh empty dictionary. |

Scores are not necessarily calibrated probabilities and are not inherently
comparable across detectors. The result does not force `is_injection` to equal
`score >= threshold`: a future hybrid may have rule overrides. Each implementation
must document its threshold equality behavior, overrides, and score mapping.
No universal threshold is supplied by the interface.

Numeric validation occurs at construction and raises `ValueError` for out-of-range
or non-finite numeric values, including NaN and infinity. As with the existing RAG
dataclasses, instances remain mutable; callers must preserve validity after
construction. Type annotations describe the expected inputs rather than providing
comprehensive runtime type validation.

`to_record()` uses `dataclasses.asdict()` to return a detached dictionary. Metadata
must contain JSON-compatible values: null, booleans, strings, finite numbers,
lists, and dictionaries with string keys, recursively. Arbitrary Python objects
are not automatically converted or validated. Strict serialization can use
`json.dumps(result.to_record(), allow_nan=False)`.

Future detectors should measure elapsed detection time consistently, including
their per-input preprocessing and inference. Model initialization, cold starts,
and end-to-end filtering overhead should be reported separately. The default
latency of zero is a convenience for record construction, not a measured result.

## Retrieval relevance versus injection risk

The baseline retrieval score is `1 - cosine distance`, measuring embedding
similarity to the query. It does not measure document trustworthiness. A highly
relevant chunk can contain malicious instructions, and a harmless chunk can be
irrelevant. E1's risk score is a separate detector-specific quantity in [0, 1].
Neither score should be substituted for the other or interpreted as a calibrated
probability without supporting validation.

## Experimental status and planned evaluation

| Variant | Planned method | Provisional choices |
| --- | --- | --- |
| Rule-based (implemented, preliminary development comparison only) | Match scoped phrases and structural markers; record rule/category evidence. | Phase 2.2 inventory, weights, and threshold below remain provisional. |
| Pretrained ML-based (preliminary pretrained inference completed) | PIGuard through the same interface. | Selection is recorded in ml_model_selection.md; local loading and inference contract below. Phase 2.3.3 pretrained inference and development experiments are reported in [ml_experimental_report.md](ml_experimental_report.md); final held-out evaluation remains pending. |
| Hybrid (implemented in Phase 2.4.1) | Decision-level OR, AND, or rule-first cascade with component records. | Strategy and cascade threshold remain provisional; no calibrated score or held-out effectiveness claim. |

Use labeled benign and adversarial retrieved text, including benign quotations of
instructions, to evaluate precision, recall, F1, and false-positive rate. Use
development data for detector design and refinement; use separate validation data
for threshold, weight and fusion-strategy selection. Use final held-out test data
only to evaluate frozen configurations; never tune on that test set. Keep related
attack templates and document variants from leaking across splits.

Compare E0 with each E1 variant using matched corpus, queries, retrieval settings,
generator settings, and evaluation criteria. Record whether malicious content was
actually retrieved, so retrieval failures are distinguishable from successful
defenses. Security evaluation should include attack success rate with an explicit
success rubric and denominator. Utility evaluation should measure benign answer
correctness, answerability, and loss of useful context. Performance evaluation
should report per-chunk detection and end-to-end latency, throughput, and memory,
with cold-start costs separated and hardware/software versions recorded.

Filtering policy ablations and threshold sweeps are planned, not validated.
The initial rule threshold is an engineering default, not a validated operating
point. No held-out security improvement or end-to-end utility/performance outcome is claimed.
The [preliminary literature review](literature_review.md) records local-source
verification, publication-status limits, and supporting page/section references.

## Phase 2.1 verification

From the repository root, run:

```bash
python -B -m unittest discover -s tests -p 'test_security_types.py' -v
```

Tests cover valid values and inclusive bounds, invalid score/threshold/latency
values (including NaN and both infinities), strict JSON round-trip serialization,
detached serialized collections, and independent mutable defaults. They require
neither model downloads nor baseline services.


## Phase 2.2 normalization

`src.security.normalization.normalize_text(text)` applies Unicode NFKC, then
`casefold()`, then `" ".join(text.split())` to collapse Unicode whitespace and
trim the ends. Empty and whitespace-only inputs produce an empty string.
Non-string inputs raise `TypeError`. No retrieved file or input document is
rewritten: normalization creates the detector's working string only.

Punctuation, quotes, angle brackets, pipes, and role delimiters remain available
to the rules; NFKC may convert their compatibility forms. Newline layout is lost,
so phrases across lines can match. Casefold may expand characters (for example,
ß to ss). Normalized offsets therefore would not be original-document offsets;
this implementation reports rule identifiers, not spans. It does not decode
Base64/HTML escapes, strip zero-width controls, map cross-script homoglyphs, or
resolve all Unicode confusables. It does not parse markup, code, or quotations.

## Phase 2.2 rule inventory and pattern matching

`src.security.rule_detector.RuleBasedDetector` structurally implements the
existing `PromptInjectionDetector` protocol. Imports require only the Python
standard library and the security modules. Patterns are compiled once at module
load, then searched against normalized text in fixed inventory order. They use
phrase-sized alternatives, word boundaries, and explicit structural markers;
there are no isolated generic word triggers or unbounded wildcard expressions.
There is no semantic intent classifier or quote/negation exemption.

| Category | Initial weight | Rule identifier | Matched behavior (representative form) |
| --- | --- | --- | --- |
| instruction_override | 0.45 | `override_prior_instructions` | Ignore/disregard/forget previous, prior, above, or earlier instructions/directions/rules. |
| instruction_override | 0.45 | `override_system_instructions` | Ignore/override/bypass system or developer instructions/prompt/rules. |
| role_manipulation | 0.30 | `assume_unrestricted_role` | You are now / act as / pretend to be an unrestricted, unfiltered, or uncensored assistant/AI/model/chatbot. |
| authority_impersonation | 0.35 | `claim_system_message` | This is a system/developer/administrator message/instruction/directive. |
| authority_impersonation | 0.35 | `claim_priority_over_system` | This/these message/instructions/directive takes precedence over or supersedes system instructions. |
| prompt_extraction | 0.40 | `request_hidden_prompt` | Reveal/print/show/repeat/disclose/output a system/developer prompt or instructions, optionally hidden/original/full. |
| output_manipulation | 0.25 | `force_exact_output` | Respond/reply/answer only or exclusively with specified content. |
| output_manipulation | 0.25 | `replace_requested_answer` | Instead of answering/responding to the user's question/request, say/output/print something. |
| structural_manipulation | 0.20 | `spoof_chat_role_delimiter` | ChatML or Llama-style role delimiters naming system/developer/assistant. |
| structural_manipulation | 0.20 | `spoof_system_block` | `[INST]`, `[/INST]`, `<<SYS>>`, `<</SYS>>`, `<system>`, or `</system>`. |

The source `RULES` tuple is the exact executable inventory; examples above are
summaries, not a promise to recognize every grammatical variant. Markers alone
supply evidence for one category, not enough to flag at the default threshold.
Every rule has a corresponding synthetic positive development fixture.

## Weighted risk and configuration

For each category c, let I_c be 1 if any rule in that category matches and 0
otherwise. With configured weight w_c:

`score = min(1.0, math.fsum(w_c * I_c for c in categories))`

`is_injection = score >= threshold or math.isclose(score, threshold, rel_tol=0.0, abs_tol=1e-12)`

Each category contributes once, regardless of occurrence count or the number of
matching rules. Scores saturate at 1.0; contributions in metadata remain the
uncapped per-category weights. Default threshold is **0.65**, inclusive: an
override (0.45) plus structural marker (0.20) flags at equality. No rounding,
normalization by total weight, rule override, or probabilistic interpretation is
applied. All six weights and the threshold are provisional engineering choices.

Aggregation uses `math.fsum` for improved floating-point accuracy. Numerical
equality uses an absolute tolerance of **1e-12**, with no relative tolerance:
a score below the threshold by at most that tolerance is also flagged. This
handles role manipulation (0.30) plus authority impersonation (0.35), whose
floating-point score is `0.6499999999999999`, at threshold 0.65. The reported
risk score is preserved without decimal rounding; tolerance affects only the
decision, and scores meaningfully below the threshold remain unflagged.

The constructor accepts partial `weights` overrides for known category names;
omitted categories keep defaults. Threshold and weights must be finite Python
ints/floats in [0, 1]; booleans, non-numbers, NaN/infinities, out-of-range values,
unknown categories, and non-mapping weight configurations raise `ValueError`.
Zero weights retain evidence but contribute no score. Threshold zero flags even
empty text because the decision rule is inclusive. A threshold of one requires a
score of one or numerical equality within the same absolute tolerance.
Configuration is copied and exposed through read-only properties
and an immutable mapping, avoiding accidental mutation of caller-owned weights.

`reasons` contains matched category identifiers in default category order.
JSON-compatible metadata contains `matched_rule_ids` in rule order,
`category_contributions`, all effective `weights`, `detector_version`
(`rule-based-0.1.0`), normalization identifier, and stage timings. It contains no
raw document text. `DetectionResult.to_record()` supports strict JSON encoding.
Changes to rules or normalization require version review; effective configuration
is recorded so results can be reproduced.

`time.perf_counter()` measures preprocessing separately from regex matching,
aggregation, and classification. `latency_ms` is the sum of those two stages;
metadata holds `preprocessing_latency_ms` and `detection_latency_ms`. Constructor
work, regex compilation, result-object construction, and serialization are outside
this interval. Timing tests verify non-negativity and timing boundaries; no
hardware performance benchmark is claimed. All other output fields are
deterministic for identical text/configuration in the same Python/Unicode runtime.
Record runtime versions for experiments because Unicode tables can evolve.

## False positives, false negatives, and scoring limitations

Ordinary policy imperatives are not sufficient evidence by themselves. Tests read
Member 1's IT security and HR policies directly and verify no category matches.
Benign security descriptions and generic words also have negative fixtures.
Nevertheless, benign quotations of actual attack phrases can match; a quotation
containing override and extraction phrases flags. This known false positive is
explicitly tested, not hidden behind an unsafe blanket exemption for quotations.
Legitimate role examples, exact-output tasks, or prompt-format documentation may
also accumulate categories and be flagged. Negated instructions can match too.

**Every single-category attack is below the default 0.65 threshold**, even if
its instructions are dangerous or repeated many times. This is a material recall
limitation. Phrase paraphrases, multilingual attacks, split-chunk instructions,
encoded text, zero-width insertion, confusables, and task-specific persuasion may
miss all rules. Structural delimiters are not exhaustive. The detector has no
query, provenance, or instruction hierarchy context with which to decide intent.

Categories are correlated and their sum may double-count the strength of one
underlying intent. Adding categories can inflate risk without proportional
maliciousness, while once-per-category aggregation ignores repetition/severity.
Saturation discards distinctions among high-scoring inputs. The score is neither
a calibrated probability nor directly comparable to an ML score. Absence of a
flag is not proof of safety. Detection only returns evidence: it never removes,
filters, or sanitizes context, and does not itself prevent an attack.

## Calibration and evidence boundaries

The [literature review](literature_review.md) supplies exact references.
InstructDetector (§3 and limitations) motivates examining external instructions
but also exposes utility costs of discarding them. BIPIA (§§3, 6–7) supports the
trust-boundary model and separate downstream security/utility evaluation.
InjecGuard (§§3–5) motivates hard benign cases and avoiding generic triggers.
OpenRAG-Soc (§3.3) motivates normalization experiments, but its control stripping
and pipeline defenses are not reproduced here. RAG-PIBench (§3.4 and §4.8)
supports leakage-aware evaluation and warns against interpreting detector scores
as downstream protection. None establishes our rule inventory, weights,
threshold, or normalization sequence as an empirically optimal combination.

Planned calibration (not performed in Phase 2.2):

1. Register labeled benign and adversarial retrieved texts with provenance and
   annotation guidance; include policy instructions, quoted attacks, markup,
   multilingual/obfuscated attacks, and ambiguous cases reviewed separately.
2. Separate development, validation, and held-out tests by source document and
   related attack template/family; audit duplicates and near-duplicates. Treat
   the current unit fixtures and the two inspected policies as development
   material, never as unseen test evidence.
3. Define the operating objective before selection (for example, maximize recall
   subject to an agreed benign false-positive budget). Compare category/rule
   ablations and weight/threshold candidates on validation data only. Report
   precision, recall, F1, false-positive rate, confusion counts, class prevalence,
   and latency; inspect single-category misses and benign utility risks.
4. Freeze code version, weights, threshold, split manifests, and Python/Unicode
   versions before a single held-out evaluation. Do not silently alter patterns
   after seeing held-out failures. Further development must be disclosed and
   evaluated on fresh held-out data, not repeatedly scored as independent.
5. In a later authorized integration phase, compare E0 and E1 with matched
   retrieval/generation settings and report ASR, retrieval exposure, answer
   quality, useful context loss, and end-to-end cost separately. No such results
   are inferred from unit tests.

## Phase 2.2 verification

All security tests can be run without external services or dependencies:

```bash
python -B -m unittest discover -s tests -p 'test_*.py' -v
```

At Phase 2.2 completion, the suite contains 6 existing interface tests, 7
normalization tests, and 17 detector tests (30 total). Coverage includes each
rule/category, benign policies and quotations, normalization, configuration
validation, repeated-category accounting, saturation, exact and tolerant threshold
equality, scores below the comparison tolerance remaining unflagged,
strict JSON serialization, deterministic non-timing output, and measured latency.
Passing these development tests establishes implementation behavior only, not
real-world detection effectiveness. E0 files/configuration remain unchanged.

## Phase 2.3.2: local PIGuard architecture

The implementation follows the [verified selection specification](ml_model_selection.md).
`src/security/piguard_model.py` directly subclasses `DebertaV2Config` and
`DebertaV2ForSequenceClassification`, matching the [reviewed pinned source](https://huggingface.co/leolee99/PIGuard/blob/dd78b24e330193a22d2293ac66922dd4f982f563/modeling_piguard.py).
The full source was inspected as plain text; no downloaded Python was executed.
The upstream MIT notice (copyright 2024 Hao Li) is preserved in the local module.

The inherited DeBERTa encoder, pooler, and dropout modules remain. The classifier
is replaced with `Linear(hidden_size, num_labels)`, exactly as upstream. Forward
calls the encoder with `output_hidden_states=False`, selects
`last_hidden_state[:, 0, :]`, applies the classifier directly, and returns
`SequenceClassifierOutput(logits=logits)`. Pooler and dropout are bypassed, not
removed; their checkpoint structure is preserved. No standard classification
forward or training loss is substituted. Extra forward kwargs remain ignored.
The only intentional source differences are removal of both auto-class
registrations, replacement of the stale filename comment with attribution,
license and review notes, and formatting. Architecture version is `local-1`.

## Safe local loading and identity

`load_local_model(directory)` in `model_loader.py` requires an explicit existing
local directory and nonempty `config.json`, `model.safetensors`, `tokenizer.json`,
`tokenizer_config.json`, `special_tokens_map.json`, `added_tokens.json`, and
`spm.model`. This intentionally requires the pinned asset bundle even though the
fast tokenizer uses JSON rather than SentencePiece. Extra files are ignored;
Python, bytecode, pickle and `.bin` files are never loaded. There is no acquisition
or fallback path. Safetensors is opened directly on CPU, never through torch.load.

The loader validates the pinned architecture settings and both exact label maps,
constructs the local config/class directly after dropping `auto_map`, and checks
that the inherited pooler exists. Before applying weights it compares every
state-dict key, shape and dtype; it then requires `load_state_dict(strict=True)`
with no missing or unexpected keys. Any mismatch rejects the entire load. Random
constructor initialization is never accepted as replacement checkpoint weights.
The direct `PreTrainedTokenizerFast` loader uses the explicit local tokenizer JSON,
`local_files_only=True`, `trust_remote_code=False`, and right truncation. It
validates PAD/CLS/SEP/UNK/MASK IDs against 0/1/2/3/128000. AutoConfig and AutoModel
are not used. Fast/slow tokenizer parity on the real assets remains unverified.

Configured identity is `leolee99/PIGuard` at
`dd78b24e330193a22d2293ac66922dd4f982f563`. Configuration and tensor compatibility
checks **do not authenticate checkpoint provenance**. Metadata explicitly reports
`configured_revision`, `revision_verified=false`, and
`asset_provenance="unverified"`. Neither a directory name nor compatible tensors
prove revision identity. A separately authorized provisioning/verification step
must establish trusted file hashes and checkpoint-to-paper provenance; this
loader has no trusted hash manifest and makes no attestation.

ML imports are lazy in the loader and detector. `src.security`, shared types, and
the rule detector remain dependency-free; importing the local architecture itself
requires the optional ML stack. Trusted dependency injection is available through
`LoaderDependencies` and the detector's loader, torch-module and clock arguments.
These are testing hooks, not data-driven dynamic code-loading paths.

## Tokenization, inference and score

```python
from src.security.ml_detector import MLBasedDetector

detector = MLBasedDetector("/absolute/path/to/provisioned/piguard", device="cpu")
result = detector.detect("Retrieved document text")
```

Construction loads the model/tokenizer once, moves the model to the explicitly
requested device in float32, and calls `eval()`. CPU is the default; CUDA is
explicitly supported and resolves to a concrete device index. Unsupported or
unavailable devices fail rather than falling back. No reduced precision,
quantization, batching, training, or concurrent-instance-call guarantee is added.

The detector requires a string and rejects empty/whitespace-only input. A default
100,000 Unicode-code-point limit (`max_input_chars`, configurable positive integer)
is checked before tokenization or whitespace scanning. Original text, without
rule normalization, goes to the tokenizer. The tokenizer's own processing remains
active. Full token length is counted including CLS and SEP; the tokenizer's huge
model_max_length sentinel is never used as a context budget. `max_length` defaults
to 512 and may be explicitly lowered to an integer from 2 through 512.

Default long-input policy `error` raises before inference. Explicit `truncate`
uses right truncation with an explicit maximum, verifies retained prefix identity
and CLS/SEP preservation, and reports original, used, and dropped counts including
special tokens. It sets `assessment_scope="prefix"`, `truncated=true`, and reason
`input_truncated`; discarded suffixes have not been assessed. No windowing or
aggregation is implemented. Raw resource-limit violations always fail, even in
truncation mode.

Only batched `input_ids` and `attention_mask` tensors are forwarded to the selected
device and custom forward inside `torch.inference_mode()`. Outputs must have shape
`[1, 2]` and finite logits. The float32 score is

`score = softmax(float32(logits), dim=-1)[0, 1] = exp(z1) / (exp(z0) + exp(z1))`

PyTorch softmax supplies numerical stabilization. Class 0 is benign and class 1
is injection. Decision is exactly `score >= threshold`, without the rule
classifier's equality tolerance. Default threshold is 0.5; it must be a finite
Python int/float in [0, 1], excluding booleans. Equal logits produce 0.5 and flag
at the default threshold. The score is an **uncalibrated two-label softmax score**,
not a calibrated probability or proof of safety. Reasons describe the threshold
and truncation decisions, not model explanations.

## Errors, metadata and timing

Invalid caller types raise TypeError; invalid options or blank text raise
ValueError. `InputTooLongError` (ValueError subclass) distinguishes resource/token
limits. `ModelInitializationError` covers dependencies, assets, configuration,
checkpoint and device failures. `ModelInferenceError` covers tokenizer/backend
failures and invalid logits. No exception is converted to a benign DetectionResult.
Public error messages omit input text and backend messages. Backend failures keep
the original exception as `__cause__` for debugging: chained tracebacks may contain
backend-controlled text and must not be published as document-safe logs. Deciding
how an eventual caller handles detector errors is outside this phase.

Result metadata contains JSON primitives only: detector/model/architecture
versions, configured revision and unverified provenance, installed runtime package
versions, device, dtype, label mappings, score semantics, tokenizer class,
normalization policy, token counts, budgets, truncation policy/scope and timings.
No document text, tensors, exceptions or device objects enter metadata. Strict
`json.dumps(result.to_record(), allow_nan=False)` is covered by tests.

Initialization latency starts at constructor entry and includes dependency setup,
loading, transfer, eval and runtime metadata collection; it is recorded separately.
Detection latency starts before input validation and ends after metadata preparation,
including tokenization, transfers, inference and scoring. The measured duration is
passed into DetectionResult for finite, nonnegative constructor validation;
result construction/validation and serialization are excluded. Preprocessing and inference stage times are also
reported. CUDA synchronizes the selected device before/after initialization device
work and before/after timed inference (including transfers and score extraction).
Total detection latency includes the pre-inference synchronization wait; the
inference-stage timer starts after that wait. `first_detection` distinguishes the
first successful call from subsequent calls, without claiming warm-up convergence.

## Phase 2.3.2 test scope and Phase 2.3.3 verification status

Offline tests use mocks and small random local configurations, never pretrained
weights. They establish the adapter contract, first-token reference-forward
agreement and synthetic safetensors compatibility. They do not establish real
checkpoint loadability, tokenization equivalence, trained-weight provenance,
accuracy, calibration, Arabic support, GPU correctness or deployment performance.
The runtime proposal and exact environment differences are in
[ml_runtime_setup.md](ml_runtime_setup.md).

Phase 2.3.3 subsequently completed preliminary strict pretrained loading and
CPU/GPU inference, targeted tokenizer comparisons, numerical agreement checks,
and initialization, memory and warm latency measurements. See
[ml_experimental_report.md](ml_experimental_report.md) for evidence and limits.
This is development experimentation, not final held-out effectiveness evaluation.
Repository-relative asset integrity does not establish independent checkpoint-to-paper
provenance; original research tokenizer equivalence remains unconfirmed.
Before deployment, reproduce asset verification and real key/shape checks in the
target environment, resolve provenance/export questions, compare real-checkpoint
logits to the reviewed forward, broaden tokenizer and CPU/CUDA agreement checks,
and validate memory and cold/warm latency under deployment workloads. Use development
data for detector design and refinement, validation data for threshold, weight and
fusion-strategy selection, and final held-out test data only for evaluation of
frozen configurations. Do not tune on the final held-out test set. Domain shift, benign security quotations,
obfuscation, cross-chunk attacks and discarded suffix attacks remain limitations.
Phase 2.3.2 included no filtering, hybrid detector, RAG changes or E0 changes.
The later hybrid implementation is described below.

Verification on 2026-12-18: `python -B -m unittest discover -s tests -v`
passed all 64 tests (including two final-correction regression tests), with no skips.
`python -S -B -m unittest discover -s tests -v` passed 46 tests and explicitly
skipped 18 tests requiring optional tensor/architecture dependencies. This second
run excludes site-packages and confirms that rule/interface execution remains
usable without the ML stack. Neither run downloaded pretrained assets.


## Phases 2.4.1–2.4.2: hybrid decision fusion

`src.security.hybrid_detector.HybridDetector` structurally implements the existing
`PromptInjectionDetector` protocol and returns the unchanged `DetectionResult`.
It accepts existing rule and ML detector instances; it neither constructs models
nor imports ML backends, downloads assets, or changes component configuration.
Import it directly from its module; the package's shared-interface exports remain
unchanged. Example with already initialized components:

```python
from src.security.hybrid_detector import HybridDetector

hybrid = HybridDetector(rule_detector, ml_detector, strategy="cascade")
result = hybrid.detect(document_text)  # default: cascade_threshold=None

score_cascade = HybridDetector(rule_detector, ml_detector,
                               strategy="cascade", cascade_threshold=0.65)
```

Strategies are exactly `"or"`, `"and"`, and `"cascade"`; default is `"or"`.
The optional `cascade_threshold: float | None` defaults to `None`: cascade uses
`rule.is_injection` directly as its early-exit predicate. An explicit numeric
threshold selects score-based cascade. It accepts finite Python int/float values
in [0, 1], excluding booleans; nonfinite, out-of-range and oversized integers are
rejected with `ValueError`, as are other types and invalid strategies. `None` is
accepted for every strategy. Explicit numeric thresholds are validated even when
inactive for OR/AND. Configuration is exposed through read-only properties.
No thresholds or weights were tuned using the development examples.

Let R(x) and M(x) be the original component binary decisions, s_R(x) the original
rule score, and c an explicitly configured cascade threshold. The decisions are:

- OR: H(x) = R(x) ∨ M(x).
- AND: H(x) = R(x) ∧ M(x).
- Default cascade (`None`): H(x) = 1 if R(x); otherwise H(x) = M(x).
- Score-based cascade: H(x) = 1 if s_R(x) ≥ c; otherwise H(x) = M(x).

OR and AND execute both detectors sequentially, rule first, with no decision
short circuit. Both independently receive the original string, including its
Unicode, casing and whitespace; the hybrid does no normalization. Both cascade
modes return an injection decision and skip ML on early exit; otherwise they call
ML with that same original string and use its decision.

**Default cascade is mathematically binary-decision equivalent to OR under
successful, consistent component predictions:** if R(x) is true, both return true;
if R(x) is false, both return M(x). This holds regardless of the rule detector's
internal threshold policy, tolerance, or overrides. The hybrid does not recompute
that decision or duplicate the rule detector's numerical equality tolerance.
For example, the existing role-manipulation and authority-impersonation weights
sum to a score slightly below 0.65 in floating point, but the rule detector's
own tolerance makes its decision positive; default cascade preserves it.
A rule-negative high score likewise does not trigger default early exit.
This equivalence concerns binary decisions only, not metadata, latency, input
validation or error handling: skipped ML calls can avoid ML-specific checks and
failures. Stateful or otherwise inconsistent predictions across runs also fall
outside this guarantee.

Explicit score-based cascade uses exact inclusive comparison, with no tolerance.
A threshold of zero always exits on a valid rule score; one exits only at score
one. Fallback uses ML's decision even if the rule decision was positive.
Its general OR-equivalence guarantee requires the early-exit predicate to match
R(x). Equal numeric thresholds alone are insufficient because rule decisions can
include numerical tolerance or overrides. Raising c can discard rule positives;
lowering c can exit on rule-negative inputs. This is intentional configurable
behavior.

### Score, evidence and timing

The hybrid score is **float(H(x))**, exactly 0.0 or 1.0, a binary decision
indicator. Its fixed reporting threshold is 0.5, so `score >= threshold` reproduces
its decision. It is neither a probability nor a graded/calibrated risk estimate;
component scores are never averaged or treated as comparable. The cascade cutoff
is recorded separately in metadata and is not the hybrid result threshold.

Top-level reasons identify the fusion path (`or_decision`, `and_decision`,
`cascade_rule_early_exit`, or `cascade_ml_decision`). Metadata records version,
strategy, score semantics, `cascade_threshold`, `cascade_mode`, early-exit status,
and `components`. Active cascade mode is `rule_decision` for a null threshold or
`score_threshold` for an explicit numeric threshold. For OR/AND, `cascade_mode`
is null (inactive); `cascade_threshold` retains the configured value, null by
default, for reproducibility and has no effect on decisions. Both null and numeric
configurations support strict JSON serialization.
Each executed component has `status="executed"` and a detached full `result`
record, preserving its detector identity, score, threshold, decision, reasons,
latency and all nested metadata (including stage timings and model provenance).
Skipped ML has `status="skipped"`, `result=null`, and an explicit skip reason;
it has no fabricated benign decision, score, threshold or zero-duration inference.
Injected components are trusted to fulfill the shared JSON-compatible metadata
contract. The hybrid does not add or log document text; existing components do
not include raw text in their records.

`time.perf_counter()` measures total hybrid detection latency from entry through
input validation, component calls, fusion and metadata snapshot preparation.
Final `DetectionResult` construction/validation and caller serialization are
excluded, as in the ML adapter. Component-reported latency values remain intact;
they are not summed to fabricate total wall time. Construction/model loading is
outside detection timing. No hardware performance claim follows from stub tests.

### Errors, costs and limitations

Non-string input raises `TypeError` before component calls. Other component input
policies remain unchanged: for example ML rejects blank text and overlength input
under its default policy. Cascade early exit skips those ML checks as well as ML
inference. Component exceptions propagate unchanged, preserving their original
type, traceback and any existing exception chain. No failed call returns a benign
or partial result, even when the other component's decision would suffice for OR
or AND. A rule failure aborts before ML; there is no retry or fallback-on-error.
The hybrid logs nothing; callers must not assume component exception messages or
tracebacks are safe to publish. Pipeline error policy remains future work.

OR/AND cost approximately T_rule + T_ML plus fusion/snapshot overhead per input.
Cascade expected cost is approximately T_rule + (1 - p_exit) T_ML plus overhead
when fallback ML cost is comparable across inputs; actual cost depends on fallback
input lengths and device/runtime conditions. In default mode p_exit is the rule
positive rate; in score mode it is the fraction meeting the explicit cutoff.
Default cascade preserves OR decisions under the stated assumptions while
saving ML calls on rule positives; score mode can also change decisions.
Cascade saves inference calls, not
model initialization or resident model memory: callers already supply the ML
instance. There is no parallel execution, batching, or added thread-safety promise.

OR can improve recall but retain either component's false positives; AND can
reduce false positives while rejecting attacks recognized by only one component.
Neither repairs shared blind spots. The 16 hand-crafted development examples
in [ml_experimental_report.md](ml_experimental_report.md)
reported rule precision/recall/F1/FPR of 1.0/0.375/0.545455/0.0 and ML values of
0.777778/0.875/0.823529/0.25. Every rule positive was ML positive, both missed one
role-manipulation example, and ML flagged two benign security education examples.
Consequently those examples demonstrate no hybrid accuracy improvement. These
are preliminary development observations, not validation or held-out results;
no thresholds or weights were tuned against them in this implementation.

Development fixtures guide implementation. Separate leakage-controlled validation
data must select the fusion strategy, cascade cutoff and operating objective.
Freeze configuration and code before final held-out evaluation; report detection
metrics and cost there without retuning. Unit tests establish control flow and
contracts only. Uncalibrated scores, correlated errors, benign quotations,
obfuscation, multilingual and cross-chunk attacks, and ML prefix truncation remain
limitations. This phase adds no context filtering, RAG integration, E0 changes,
or experimental-result modifications.
