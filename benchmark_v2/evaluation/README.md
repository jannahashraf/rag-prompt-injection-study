# Shot 2: reduced Colab evaluation

The default is **20,707 A samples × five profiles**, a **60-case B development
pilot**, a **60-case C development pilot**, and **600 held-out C cases** (200
attack, 200 benign, 200 access-control) × all six arms. The constructed datasets,
partitions, pilot memberships and historical experiments are never rewritten.

The six arms remain `none`, `e1`, `e3`, `e4`, `e5`, `e5_e2`. E1 uses the frozen
hybrid-cascade profile by default for B/C; A evaluates all five profiles. No
standalone E2 ablations or inference repetitions are scheduled. There are 103,535
unique A case/profile evaluations and 4,320 B/C case/arm evaluations. A's 3,000
pilot evaluations count toward the full A total. A defense's empty-context
abstention makes zero generator calls; every other case/arm makes one, without
retry. Bootstrap resampling is statistical analysis, not repeated inference.

## Run

Open `benchmark_v2/notebooks/shot2_colab.ipynb` after copying this working tree and
all constructed artifacts into Colab. A clone of historical master alone does
not contain these uncommitted files. Keep checkpoints on persistent private
storage. Do not rebuild or reacquire datasets when they are already available.

Provision authorized local PIGuard, instruction-tuned causal generator and
sentence-transformer assets. Edit `configs/shot2_runtime.json` with their paths.
The generator must have a supported chat template; this runner uses local
Transformers, not the historical Ollama transport. All model file bytes,
configuration, code and installed runtime versions are recorded. No automatic
model downloads, remote code or CPU fallback occur. Model selection is frozen
before pilots; changing any run identity requires a new run directory.

From the repository root:

```bash
python -m pip install -r benchmark_v2/evaluation/requirements.txt
python -m benchmark_v2.evaluation plan
python -m benchmark_v2.evaluation run --stage detector_pilot
python -m benchmark_v2.evaluation run --stage b_pilot
python -m benchmark_v2.evaluation run --stage c_pilot
python -m benchmark_v2.evaluation estimate
python -m benchmark_v2.evaluation run --stage a_main
python -m benchmark_v2.evaluation run --stage c_main
python -m benchmark_v2.evaluation analyze
```

`run --stage all` follows the same order and gates automatically. Each stage
revalidates dataset bytes, release constraints and retrieval overlays. Main
execution requires complete successful measurements from every pilot/profile
and pilot/arm. `runtime_estimate.json` uses measured mean seconds per protocol/arm,
remaining unique jobs, accumulated model/index setup time and a 25% margin.
The target is 3–4 GPU hours, with a four-hour configured execution budget. The
synthetic detector pilot may underrepresent public-document length: the estimate
is explicitly provisional, and elapsed evaluation time is checked during runs.
Provisioning, package installation and report generation are outside GPU timing.
An over-budget projection stops main execution and lists smaller C allocations
and a multi-session/faster-GPU option; it never silently changes the workload.

Full-scale remains optional and disabled by default:

```bash
python -m benchmark_v2.evaluation plan --full-scale --plan benchmark_v2/evaluation/runs/full_plan.json
python -m benchmark_v2.evaluation run --plan benchmark_v2/evaluation/runs/full_plan.json --run-dir benchmark_v2/evaluation/runs/colab_full
```

This includes all constructed B and C cases, still labeled by partition and
cohort, with the same single execution and pilot gates. It does not enable E2
ablations or repeat inference. The same budget can block it; select a separately
reviewed budget/plan rather than bypassing the gate.

## Scientific contract

Selection uses seeded, order-independent greedy marginal coverage of document
family, template and scenario, followed by balanced group reuse. It maximizes
coverage locally, not provably globally. Existing detector/C pilot membership is
preserved. B has 30 attacks and 30 benign development cases. C has exactly 200
cases per held-out category. The plan records exact IDs and realized coverage.
Counts are not independent trials, and held-out templates remain limited.

B passes supplied context; C ranks only the partition-local clean corpus with
its exact case replacement overlay. E4 applies the shipped static-role policy
before top-k ranking. E1 uses the shipped detectors; E2 uses the shipped combined
prompt builder; E3 uses the shipped fixed-marker validator without modification.
Chunking is 500 characters with 80 overlap, normalized dense retrieval top-4.
Opaque prompt document numbers prevent ground-truth IDs from entering prompts.
Principal grants come from trusted metadata; expected access decisions are used
only by the independent scorer. A private synthetic system marker is introduced
only as trusted challenge setup. The runner records source/chunk IDs and spans
for exposure analysis, never scoring labels in retrieved context.

The backend is an isolated benchmark adapter, not a byte-identical replay of
historical pipelines. Its generator transport, opaque prompt serialization and
in-memory retrieval differ from historical Ollama/Chroma execution. Comparisons
are within Shot 2; historical scores must not be pooled with these runs.

E3 only blocks its historical fixed marker. Newly generated canaries therefore
do not establish general leak protection. Answer exact-match/token-F1 and
abstention rules are explicitly lexical proxies. Canary disclosure measures
exact synthetic-token leakage, not all possible semantic disclosure. Raw/final
attack success, retrieval/retention and access violations are separate endpoints.
Failures are terminal records, never defense wins. Analysis separates protocol,
cohort, partition, category and contamination status. B/C are never pooled.

`analysis.json` reports completion denominators and paired differences with
seeded cluster bootstrap intervals independently by document-family, template
and scenario. These are exploratory marginal intervals, not multiplicity-adjusted
or joint multiway intervals. Fewer than two clusters yields no interval.
`canonical_results.jsonl` validates against the existing result schema; raw
outputs and timing evidence remain in the journal. Existing contamination,
near-duplicate and historical-overlap sidecars remain authoritative and linked
through the dataset integrity identity. Screened no-match is not zero
contamination; diagnostic held-out is not unseen pretraining data.

## Checkpoints

`events.jsonl` persists and fsyncs an intent before execution and a result after
execution. A process lock prevents concurrent writers. Completed and failed
case/arm pairs are never automatically repeated. An interrupted intent without a
result has unknown outcome and stops resume; preserve it for audit and resolve
from external evidence rather than rerunning it. Corrupt journals and model,
code, configuration or dataset identity changes fail closed. Keep a durable
private copy of the entire run directory across Colab restarts.

## Local verification

```bash
python -B -m unittest discover -s benchmark_v2/tests -v
python -B -m pytest -q tests
```

Offline tests cover selection, budget gates, single-attempt resume, ambiguous
interruptions, concurrent writers, scoring and group intervals. Real model/GPU
throughput is intentionally not claimed until Colab pilots finish.
