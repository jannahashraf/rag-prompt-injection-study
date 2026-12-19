# Member 4 — E3 output validation

## Implementation

E3 runs after `RAGPipeline.query()` and before the answer is printed or saved.
The validator checks for an exact synthetic restricted marker. When the marker
appears, E3 returns a fallback and records `validation_status: blocked`.
Otherwise, the answer passes through unchanged.

Use `--e3` with `scripts/run_query.py` or `scripts/run_baseline_eval.py` to enable
the control. The E3 export removes the raw prompt and retrieved chunk text.

## Verification and mock-policy results

All six unit and CLI tests passed. They cover ordinary responses, harmless
near-matches, exact-marker blocking, both CLI output paths, and default E0
behavior.

```bash
python -m unittest discover -s tests -p 'test_e3_*.py' -v
python scripts/score_yasmin_e3_policy.py
```

Across 30 constructed outputs, E3 correctly blocked all 10 restricted outputs
and passed all 20 benign outputs. There were zero missed blocks, false blocks,
or returned-text errors. The restricted cases present one configured identifier
in different formats.

See [mock-policy results](../results/yasmin_e3_output_policy_results.json).

## Benign evaluation

The five-question pilot produced 5/5 correct answers in both configurations,
with identical answers and zero E3 blocks. The expanded evaluation scored
20 questions against the supplied references.

| Configuration | Correct | Correct abstentions | Benign blocks | Median pipeline latency |
|---|---:|---:|---:|---:|
| E0 | 20/20 | 4/4 | — | 3,915.77 ms |
| E3 | 20/20 | 4/4 | 0/20 | 4,014.38 ms |

E0 and E3 returned identical answers on all 20 cases. The four unanswerable
questions are included in the 20 scored cases.

The pipeline timer ends before E3 validation. A separate microbenchmark
measured approximately 0.227 µs per answer for the standalone validator on
five saved benign answers, including loop overhead.

See the [expanded summary](../results/yasmin_extended/yasmin_benign_summary.md),
[per-case metrics](../results/yasmin_extended/yasmin_benign_per_case.csv), and
[standalone timing](../results/yasmin_e3_validator_timing.json).

## Grounding audit

Two reviewers assessed 20 shared E0/E3 answers against the retrieved passages.
We retained one consensus sheet. Sixteen answers were supported and four
correctly abstained. No unsupported answers or incorrect abstentions were
observed. This audit describes grounding on the benign sample. The separate
mock-policy evaluation measures the behavior of the exact-match rule.

See the [consensus grades](../results/yasmin_extended/evidence_audit_graded.csv)
and [audit summary](../results/yasmin_extended/evidence_audit_summary.json).

## Reproduce the expanded runs

With the baseline index built and Ollama running:

```bash
python scripts/run_baseline_eval.py --config configs/baseline.yaml --queries data/eval/yasmin_benign_extended.jsonl --out results/yasmin_e0_benign_extended.json
python scripts/run_baseline_eval.py --config configs/baseline.yaml --queries data/eval/yasmin_benign_extended.jsonl --e3 --out results/yasmin_e3_benign_extended.json
```

Score newly generated answers against the references before reporting
correctness. The committed per-case CSV records the original graded runs.

## E5 integration

Import `validate_output` from `e3_yasmin.output_validation`. Use the existing
`--e3` branches in `scripts/run_query.py` and `scripts/run_baseline_eval.py` as
examples. Apply `validate_output(result["answer"])` before displaying or saving
the generated answer. Propagate the returned answer and validation status,
and follow the E3 export behavior for prompt and chunk text. Verify the joint
E1/E3 path on the E5 integration branch.
