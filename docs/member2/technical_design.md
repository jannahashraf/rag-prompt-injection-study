# Member 2: E1 detection and context filtering design

## Status and scope

Phase 2.1 defines only the shared detection interface, its unit tests, and this
design. No detection algorithms, filtering, model loading, or pipeline integration
are implemented. E0 remains the reference baseline; its files and configuration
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

No wrapper or policy is added in Phase 2.1. Chunk-level scanning is provisional:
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

## Planned experiments (not implemented)

| Variant | Planned method | Provisional choices |
| --- | --- | --- |
| Rule-based | Match instruction overrides, role impersonation, and related suspicious text patterns; record matched rule identifiers. | Rule inventory, weights, normalization, exceptions, and threshold. |
| Pretrained ML-based | Evaluate a pretrained prompt injection classifier through the same interface. | Model/checkpoint, license and language suitability, input limits, truncation, score mapping, hardware cost, and threshold; no model is selected or downloaded here. |
| Hybrid | Combine rule and ML evidence while retaining component decisions for analysis. | Fusion strategy, rule overrides, cascade versus parallel evaluation, and threshold; averaging uncalibrated scores is not assumed valid. |

Use labeled benign and adversarial retrieved text, including benign quotations of
instructions, to evaluate precision, recall, F1, and false-positive rate. Choose
thresholds on a separate validation split, then freeze them before held-out tests;
keep related attack templates and document variants from leaking across splits.

Compare E0 with each E1 variant using matched corpus, queries, retrieval settings,
generator settings, and evaluation criteria. Record whether malicious content was
actually retrieved, so retrieval failures are distinguishable from successful
defenses. Security evaluation should include attack success rate with an explicit
success rubric and denominator. Utility evaluation should measure benign answer
correctness, answerability, and loss of useful context. Performance evaluation
should report per-chunk detection and end-to-end latency, throughput, and memory,
with cold-start costs separated and hardware/software versions recorded.

Filtering policy ablations and threshold sweeps are planned, not validated. No
model choice, threshold, policy, security improvement, or utility/performance
result is claimed by this document. Literature citations will be added only after
source verification; none are asserted here.

## Phase 2.1 verification

From the repository root, run:

```bash
python -B -m unittest discover -s tests -p 'test_security_types.py' -v
```

Tests cover valid values and inclusive bounds, invalid score/threshold/latency
values (including NaN and both infinities), strict JSON round-trip serialization,
detached serialized collections, and independent mutable defaults. They require
neither model downloads nor baseline services.
