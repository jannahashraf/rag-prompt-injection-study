# Member 2: E1 detection and context filtering design

## Status and scope

Phase 2.1 established the shared detection interface. Phase 2.2 adds a
standard-library rule-based detector, non-destructive normalization, unit tests,
and a preliminary local-paper literature review. Filtering, model loading, ML,
hybrid detection, and pipeline integration are not implemented. E0 remains the reference baseline; its files and configuration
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

## Planned experiments (not implemented)

| Variant | Planned method | Provisional choices |
| --- | --- | --- |
| Rule-based (implemented, not effectiveness-evaluated) | Match scoped phrases and structural markers; record rule/category evidence. | Phase 2.2 inventory, weights, and threshold below remain provisional. |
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

Filtering policy ablations and threshold sweeps are planned, not validated.
The initial rule threshold is an engineering default, not a validated operating
point. No security improvement or utility/performance outcome is claimed.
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
