# Context filtering: Phase 2.5.2–2.5.4

This component implements independent, sequential whole-chunk filtering. It does
not integrate with Member 1's pipeline, change E0, or establish end-to-end RAG
protection or held-out detection effectiveness. Existing detector contracts,
implementations, dependencies and experimental evidence are unchanged.

## Public interfaces

```python
ContextFilter(detector: PromptInjectionDetector, *, detector_ref: str,
              clock: Callable[[], float] = time.perf_counter)
ContextFilter.filter(retrieved: Sequence[RetrievedChunk], *, run_id: str) -> ContextFilterResult
ContextFilterResult.to_audit_record() -> dict[str, JSONValue]
```

`ContextFilter` lives in `src.security.context_filter`. Frozen dataclasses in
`src.security.filtering_types` define:

- `DetectionSnapshot`: detector, is_injection, score, threshold, reasons,
  latency_ms and recursively frozen metadata.
- `FilterError`: controlled code, stage and optional field.
- `ChunkFilterAudit`: retrieval_index, chunk_id, doc_id, retrieval_score,
  detection_status, detection, outcome, reason, error, detector_call_wall_ms.
- `FilterTiming`: total_filter_wall_ms, detector_call_wall_ms, filter_overhead_ms.
- `ContextFilterResult`: run_id, detector_ref, policy_version,
  audit_schema_version, retained_chunks, audit_records, context_status, timing.
  Derived properties expose input_count, retained_count, rejected_count,
  injection_rejected_count and error_rejected_count.

`filtering_audit.snapshot_detection` validates and snapshots shared
`DetectionResult` objects. `serialize_audit` implements the explicit export
schema. Direct dataclass construction is not a substitute for filter validation.

## Policy and occurrence semantics

Policy is fixed to `reject-injection-and-errors-v1`; audit schema is explicitly
`context-filter-audit-v1`. A valid actual Boolean `is_injection` is the sole
classification authority. Scores and thresholds are retained for audit, never
used to reclassify. False retains the original RetrievedChunk reference; true
rejects it. The rule detector's floating-point tolerance remains authoritative.

Every occurrence is assessed independently in original retrieval order, even
when objects or identifiers repeat. Stateful detectors are called once per
occurrence. No retry, fallback, replacement retrieval, sanitization, restoration,
or deduplication occurs. Text reaches the detector unchanged. Empty text is left
to the detector's policy.

Recoverable detector exceptions reject the affected occurrence with
`detector_exception` / `detect`. Malformed results reject it with
`invalid_detection_result` / `validate_result` and a controlled top-level field.
Neither error counts as an injection classification. Subsequent occurrences are
processed. Successful records use `benign_classification` or
`injection_classification`; failures have no detection snapshot. Result status
is `empty_input`, `retained_context`, or `all_rejected`. Empty and all-rejected
results contain no replacement context.

## Preflight and failure boundaries

Before any detector call, validate run_id and the entire retrieval sequence.
The constructor validates callable detect, callable clock and nonblank
string detector_ref. run_id must also be a nonblank string. Inputs must be a
Sequence other than text/bytes, containing RetrievedChunk objects with
DocumentChunk payloads. Document identifiers, source_path and text must be
strings; offsets must be actual integers, metadata a dict, and retrieval scores
finite built-in numbers representable as floats, excluding Booleans. Relevance
scores have no [0,1] restriction. These checks establish structural validity,
not source authenticity, identifier uniqueness or offset/text consistency.
Malformed invocation/retrieval values raise controlled TypeError or ValueError.

Only detector invocation is enclosed by ordinary detector-exception handling.
KeyboardInterrupt, SystemExit, GeneratorExit and other BaseException conditions
propagate. MemoryError, RecursionError and OSError resource conditions ENOMEM,
ENOSPC, EMFILE, ENFILE and EAGAIN propagate as well. The filter cannot recover
resource causes that a detector has already wrapped into an ordinary exception.
Only InvalidDetectionResult is caught during snapshot validation. Unrelated
implementation failures, clock failures and internal errors abort the invocation;
no usable partial result is returned. Earlier detector side effects cannot be
rolled back. There is no synchronous cancellation or timeout guarantee for a
blocked detector call.

## Audit validation and ownership

Validation reads current fields, including records mutated after construction.
Detector identity must be a nonblank string; reasons must be a list of strings.
Classification must be an actual bool. Scores and thresholds must be finite
built-in int/float values in [0,1], latency finite and nonnegative. Booleans are
not numeric values here. Unrepresentably large numeric integers are rejected
without leaking OverflowError. Detector-reported latency is preserved unchanged.

Metadata accepts only JSON primitives, lists and dictionaries with string keys.
Nested nonfinite numbers, unsupported types and cycles are rejected. Shared
acyclic containers are allowed and copied independently. Limits are:

| Limit | Value | Counting rule / rationale |
| --- | --- | --- |
| Depth | 32 | Root is depth zero; each value edge adds one. Bounds recursion while leaving substantial room for hybrid component records. |
| Nodes | 10,000 | Root, every value and every dictionary key count, including repeated shared occurrences. Bounds traversal and copied structure. |
| Integer magnitude | 4,096 bits | Absolute integer bit length; below Python's default decimal JSON conversion limit. Larger integers fail validation instead of failing later during export. |
| Individual audit string | 16,384 characters | `MAX_AUDIT_STRING_LENGTH`; applies to detector identity, each reason, and every metadata string key and value. |
| Aggregate detection strings | 262,144 characters | `MAX_DETECTION_STRING_CONTENT`; sums all those string occurrences, counting repeated strings and shared-container occurrences independently. |
| Top-level reasons | 256 | `MAX_REASONS_COUNT`; checked before traversing or copying reasons to bound collection work even for empty strings. |

Real rule, hybrid and synthetic ML records are tested within these budgets.
The additional limits bound accepted string content and reason collection size.
Strings are charged in order: detector identity, reasons, then metadata traversal.
A violation raises `InvalidDetectionResult` with the controlled field `detector`,
`reasons`, or `metadata` where the limit is exceeded. The filter rejects the
complete detection result as `invalid_detection_result`, even for an injection
verdict, and continues processing subsequent occurrences. Invalid records are
never silently truncated, redacted, stringified or partially retained.

These are provisional character-count and structural limits, not exact
serialized-byte, process-memory or wall-time limits. Unicode encoding and JSON
escaping can change serialized size. They do not bound total retrieval size or
caller-provided identifiers (including run_id, detector_ref, chunk_id and doc_id).

Snapshots use frozen dataclasses, tuples and detached MappingProxyType mappings.
Subsequent changes to detector results cannot alter completed snapshots. Audit
serialization returns fresh JSON dictionaries/lists on every call, excludes
retained document objects, and never recursively traverses them. It omits chunk
text, source_path, offsets and retrieval metadata. Identifiers and retrieval
scores are intentionally included. Error payloads contain only fixed codes,
stages and fields (`result`, `detector`, `is_injection`, `score`, `threshold`,
`reasons`, `latency_ms`, `metadata`); no raw exceptions, tracebacks or malformed
values are exported.

Current detector implementations do not emit raw document text in their audit
fields; compatibility tests check this. Arbitrary detector reasons or metadata,
and caller-provided identifiers, may contain sensitive information. This is not
universal audit confidentiality or redaction. No logging, storage or external
transmission is performed automatically.

The immutable retained_chunks tuple contains original mutable RetrievedChunk
references. It does not freeze their DocumentChunk objects or nested metadata.
The filter never changes text, scores, offsets, identifiers or metadata. Callers
must prevent mutation during filtering and between assessment and prompt
construction: otherwise assessed text can be replaced before use, a
**time-of-check to time-of-use (TOCTOU) risk**. Stronger ownership enforcement is
deferred to Phase 2.6.

## Timing

The injected monotonic clock supplies seconds. Total wall time starts before
invocation/retrieval preflight and ends after occurrence processing, tuple/status
preparation and detector-duration aggregation. Each external detector call is
bracketed by readings, including recoverable failed calls. Call durations exclude
snapshot validation; they include invocation and exception handling overhead.
Total overhead is total wall time minus the sum of external detector call wall
times, never minus detector-reported latency. Final timing/result construction,
final timing validation, derived-count property access and serialization are
outside the measured total boundary.

Readings must be finite built-in numbers (not Boolean) and nondecreasing;
negative absolute clock origins are permitted. Converted durations, aggregates
and overhead must be finite and nonnegative. Invalid measurements abort rather
than being clamped. Clock exceptions also abort. Tests use deterministic clocks
and exercise invalid readings, backwards readings and arithmetic overflow.

## Security limitations and Phase 2.6 prerequisites

- Independent chunk classification misses cross-chunk attacks and interactions.
- Detector false positives remove useful information; false negatives retain
  malicious content. Whole-chunk rejection loses benign information co-located
  with attacks.
- A benign prefix-only assessment does not establish safety of the entire chunk.
  The generic filter does not interpret PIGuard-specific metadata, override valid
  decisions, or independently guarantee full-input assessment.
- Protected E1 must configure full-input assessment, including PIGuard
  `long_input_policy="error"`. Phase 2.6 must enforce this prerequisite; current
  tests demonstrate overlength error rejection and preservation of prefix
  metadata without reclassification.
- Source labels and chunk identifiers are unassessed and may themselves carry
  attacks when placed into prompts.
- Mutable retained objects create the TOCTOU risk described above. Phase 2.6
  must establish ownership and prompt-construction discipline.
- Detector audit metadata can be sensitive. Consumers need appropriate handling.
- Fail-closed rejection on ordinary errors can reduce availability and leave no
  context. Phase 2.6 must choose an explicit no-context response without silently
  restoring rejected chunks or modifying E0 behavior.
- Synchronous calls have no filter-enforced timeout or cancellation mechanism.

Phase 2.6 owns pipeline integration, protected configuration enforcement, prompt
boundary handling and stronger ownership guarantees. No such integration or
protection claim is part of this phase.

## Verification

Run `python -B -m unittest discover -s tests -v` for the complete suite and
`python -S -B -m unittest discover -s tests -v` with site packages disabled.
Optional tensor tests explicitly skip when PyTorch is absent. No pretrained
inference, model downloads or package installation is needed. Synthetic tests
reuse the existing Model/Tokenizer/LoadedModel seams.

`tests/test_filtering_dependencies.py` independently launches a fresh `-S -B`
process with an import blocker for ML, numerical and RAG service dependencies,
then imports and executes filtering with the real rule detector and serializes
the audit. Filtering tests cover policy, empty input, duplicates, ownership,
recoverable and fatal failures, mutated results, bounded recursive validation,
fresh serialization, detector compatibility and deterministic timing.
