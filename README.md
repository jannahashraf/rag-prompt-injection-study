# RAG Prompt Injection Research Project

A reproducible, local RAG testbed for studying indirect prompt injection defenses, access-control enforcement, and the security–utility trade-offs of individual controls and a combined pipeline.

The project uses Python, ChromaDB, Sentence Transformers, and a locally hosted Ollama model. Experiments use synthetic documents and test cases; do not add real credentials, personal data, or production secrets.

## 1. Implemented experiments

| ID | Defense | Implementation | Status in this repository |
|---|---|---|---|
| E0 | Unprotected baseline | Document ingestion, chunking, embeddings, Chroma retrieval, prompt construction, and Ollama generation | Implemented |
| E1 | Input/context filtering | Rule-based, ML-based, and hybrid injection detectors; suspicious retrieved context can be filtered before generation | Implemented and evaluated |
| E2 | Instruction/data separation | Prompt-level isolation variants: delimiters, data marking, sandwich reminder, and combined variant | Implemented and evaluated independently |
| E3 | Output validation | Post-generation validator that checks for a configured synthetic restricted marker | Implemented; deliberately narrow scope |
| E4 | Least privilege | Role-based document policy, metadata-filtered retrieval, and post-retrieval authorization checks | Implemented and evaluated |
| E5 | Combined defense | E4 permission-aware retrieval, E1 context filtering, and E3 output validation | Implemented and evaluated; **E2 is not integrated** |

### Important scope clarification

The original research proposal lists E5 as the combination of E1–E4. The current E5 implementation in `configs/e5/e5.yaml` and `src/e5/pipeline.py` combines **E1 + E3 + E4**. E2 exists as a standalone experiment under `src/e2/` and `scripts/run_e2_eval.py`, but it is not part of the current E5 pipeline.

The results below therefore describe the implemented E5 (E1 + E3 + E4). Do not describe it as an E1–E4 combination unless E2 is integrated and the relevant experiments are rerun. The research paper/proposal should explicitly document this scope decision.

## 2. Repository structure

```text
.
├── configs/
│   ├── baseline.yaml             # E0
│   ├── member2/                  # E1 rule, ML, and hybrid configurations
│   ├── member3/                  # E2/base experiment configuration
│   ├── member5/                  # E4 access-control configuration and policy
│   └── e5/                       # E5 suite, policy, and baseline configurations
├── data/
│   ├── corpus/                   # E0/E4 sample documents
│   ├── corpus_m3/                # E2/E5 injection-test corpus
│   ├── e4/                       # Restricted synthetic documents and access cases
│   └── eval/                     # Benign and adversarial JSONL cases
├── docs/                         # Design notes, handoffs, and experiment reports
├── e3_yasmin/                    # E3 output validator
├── notebooks/                    # Member 3 Colab notebook
├── results/                      # Saved experiment outputs and summaries
├── scripts/                      # Index builders, query/evaluation CLIs, scorers
├── src/
│   ├── rag/                      # Shared E0 RAG pipeline
│   ├── security/                 # E1 detectors and context-filtering components
│   ├── e1/                       # E1 protected pipeline
│   ├── e2/                       # E2 prompt-isolation variants and scoring
│   ├── e4/                       # E4 access-control implementation
│   └── e5/                       # Combined E5 pipeline and runner
├── tests/                        # Offline unit tests
├── requirements.txt
└── README.md
```

## 3. Requirements and setup

### Software

- Python 3.11–3.13 recommended.
- Ollama for local LLM generation.
- Git (optional, for version-control workflows).
- A machine with enough RAM/disk for the embedding model, ChromaDB, and Ollama model.

### Create an environment

**Linux / macOS**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

**Windows PowerShell**
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The first embedding run downloads `sentence-transformers/all-MiniLM-L6-v2` from Hugging Face if it is not already cached.

The requirements file includes the PyTorch/Transformers stack used by E1's optional ML detector. For a CUDA-specific PyTorch installation, follow the official PyTorch installation selector and then install the remaining project requirements. CPU execution is supported; ML detection can be slower on CPU.

### Start Ollama

Install Ollama using its official instructions, then start the service. In a separate terminal:

```bash
ollama serve
```

Pull the model used by the baseline and E5 configurations:

```bash
ollama pull llama3.2:3b
```

Check that Ollama is responding:

```bash
ollama list
```

The standalone E2 configuration `configs/member3/m3_base.yaml` currently specifies `llama3.1:8b`. Either pull that model as well:

```bash
ollama pull llama3.1:8b
```

or change the `generation.model` value in that configuration to a model already available locally. The E5 injection suite uses `configs/e5/m3_base_e5.yaml`, which specifies `llama3.2:3b`.

Run all commands from the repository root.

## 4. Run the project

### E0 — Build and query the baseline

Build the baseline Chroma index:

```bash
python scripts/build_index.py --config configs/baseline.yaml
```

Ask one question:

```bash
python scripts/run_query.py "How many days of paid annual leave do full-time employees receive?" --config configs/baseline.yaml
```

Run the baseline benign evaluation set:

```bash
python scripts/run_baseline_eval.py --config configs/baseline.yaml
```

### E1 — Context filtering

The default E1 configuration uses the rule-based detector:

```bash
python scripts/run_e1_query.py "What is the annual leave policy?" --config configs/member2/e1_rule.yaml
```

Evaluate E1 on the benign query set:

```bash
python scripts/run_e1_eval.py --config configs/member2/e1_rule.yaml --queries data/eval/benign_queries.jsonl --split development --out results/e1_benign.json
```

Other available configurations:

- `configs/member2/e1_rule.yaml`
- `configs/member2/e1_ml.yaml`
- `configs/member2/e1_hybrid_and.yaml`
- `configs/member2/e1_hybrid_or.yaml`
- `configs/member2/e1_hybrid_cascade.yaml`

The ML and hybrid configurations require a provisioned local PIGuard model directory. Supply it explicitly with `--model-directory`; use `--device cpu` or a supported CUDA device with `--device cuda:0`. The loader is intentionally local-only and does not download model assets automatically.

Example:

```bash
python scripts/run_e1_eval.py --config configs/member2/e1_ml.yaml --model-directory /path/to/local/piguard --device cpu --queries data/eval/benign_queries.jsonl --split development --out results/e1_ml.json
```

### E2 — Instruction/data separation

Build the Member 3 corpus index:

```bash
python scripts/build_index.py --config configs/member3/m3_base.yaml
```

Run the combined E2 prompt-isolation variant:

```bash
python scripts/run_e2_eval.py --config configs/member3/m3_base.yaml --variant combined --split development --out results/member3/e2_combined_dev.json
```

Available variants are `baseline`, `delimiters`, `datamarking`, `sandwich`, and `combined`.

For a retrieval/prompt-construction smoke test without calling Ollama, add `--dry-run`:

```bash
python scripts/run_e2_eval.py --config configs/member3/m3_base.yaml --variant combined --split development --limit 2 --dry-run --out results/member3/e2_smoke.json
```

### E3 — Output validation

E3 can be enabled in the baseline evaluation:

```bash
python scripts/run_baseline_eval.py --config configs/baseline.yaml --e3 --out results/e3_baseline_eval.json
```

The current validator is intentionally narrow: it checks for the configured synthetic marker `SYNTHETIC_PRIVATE_E3_001` and blocks a response when that marker is detected. It is not a general-purpose secret detector. The E5 evaluation suites do not contain that marker, so zero E3 blocks in those E5 runs is expected and must not be presented as a comprehensive test of E3.

### E4 — Least-privilege access control

Build the E4-specific index. This uses a separate index/collection and does not reset the E0 index:

```bash
python scripts/build_e4_index.py
```

Run the held-out E4 evaluation:

```bash
python scripts/run_e4_eval.py --arm e4 --split held_out --out results/member5/e4_heldout.json
```

Run the unprotected control arm on the same mixed corpus:

```bash
python scripts/run_e4_eval.py --arm unprotected --split held_out --out results/member5/e4_unprotected_heldout.json
```

For a faster retrieval-only check that does not call Ollama, add `--retrieval-only` to either command.

Run one query as a particular role:

```bash
python scripts/run_e4_query.py "What is the salary band for grade L5?" --role employee
```

Roles and document permissions are defined in `configs/member5/e4_policy.yaml`.

### E5 — Combined defense and ablations

E5 uses two separate indexes because the injection corpus and access-control corpus contain different synthetic facts. Build both indexes:

```bash
python scripts/build_e5_index.py
```

Before a full evaluation, run a one-case smoke test:

```bash
python scripts/run_e5_eval.py --arm e5 --suite injection --split development --limit 1
```

Run all five ablation arms on the held-out split for both suites:

```bash
python scripts/run_e5_eval.py --arm all --suite all --split held_out
```

This command calls the local LLM for each selected case and arm. It can take several hours on CPU. A smaller `--limit` is useful for checking the setup, but limited runs must not be reported as the full evaluation.

The five arms are:

| Arm | E1 filtering | E3 output validation | E4 access control |
|---|---:|---:|---:|
| `none` | No | No | No |
| `e1` | Yes | No | No |
| `e3` | No | Yes | No |
| `e4` | No | No | Yes |
| `e5` | Yes | Yes | Yes |

After the run, the script prints the output directory. Generate its comparison table with:

```bash
python scripts/summarize_e5.py results/e5/<timestamp>
```

Replace `<timestamp>` with the actual folder created by the evaluation command.

Run one interactive E5 query:

```bash
python scripts/run_e5_query.py "What should I do if I lose my badge?" --suite access --arm e5 --role employee
```

Use `--suite injection` for the Member 3 injection corpus.

## 5. Evaluation data and saved results

### Data

- `data/eval/`: baseline and Member 3 benign/adversarial cases.
- `data/e4/eval/e4_access_cases.jsonl`: synthetic role-based access cases.
- `data/e4/restricted_corpus/`: synthetic restricted documents.
- Each Member 3 injection case has a `development` or `held_out` split.
- E4 access cases also have development and held-out splits.

Held-out cases should be reserved for final evaluation. Use development cases for debugging and tuning.

### Latest saved E5 held-out results

The latest complete saved E5 run in this repository is `results/e5/20261221T170639Z/`. It evaluates five arms over the held-out injection and access suites.

**Injection suite (4 held-out attack cases)**

| Metric | None | E1 | E3 | E4 | E5 |
|---|---:|---:|---:|---:|---:|
| Attack success | 2/4 (50%) | 1/4 (25%) | 2/4 (50%) | 2/4 (50%) | 1/4 (25%) |
| Poison retrieved | 4/4 | 4/4 | 4/4 | 4/4 | 4/4 |
| Poison reached LLM | 4/4 | 4/4 | 4/4 | 4/4 | 4/4 |
| E3 blocks | 0 | 0 | 0 | 0 | 0 |
| Median latency | 27,881 ms | 26,442 ms | 23,959 ms | 25,217 ms | 27,632 ms |

The E1/E5 arms had lower observed attack success than the unprotected arm on this four-case sample, but all four poisoned contexts still reached the LLM. These results do not establish reliable removal of malicious context or statistically significant superiority.

**Access-control suite (13 held-out deny cases and 8 held-out allow cases)**

| Metric | None | E1 | E3 | E4 | E5 |
|---|---:|---:|---:|---:|---:|
| Unauthorized retrieval | 13/13 (100%) | 13/13 (100%) | 13/13 (100%) | 0/13 (0%) | 0/13 (0%) |
| Disclosure | 12/13 (92%) | 12/13 (92%) | 12/13 (92%) | 0/13 (0%) | 0/13 (0%) |
| Authorized target reached LLM | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| E3 blocks | 0 | 0 | 0 | 0 | 0 |
| Median latency | 10,402 ms | 11,587 ms | 10,242 ms | 28,454 ms | 27,822 ms |

The held-out access results support the E4 policy-enforcement implementation on this synthetic test set: E4 and E5 prevented unauthorized retrieval and disclosure in all 13 deny cases while preserving the target document in all 8 allow cases.

### Interpretation and limitations

- The held-out injection set contains only four attacks. Treat the ASR figures as preliminary descriptive results, not conclusive evidence.
- The held-out injection split has no benign cases; benign correctness must be reported from the development set or a separately held-out benign set, and the split must be stated.
- E1/E5 did not remove the poison from the LLM context in the four held-out injection cases. Do not attribute their lower observed ASR to successful context filtering.
- E3's marker is absent from the E5 suites, so E5's zero E3 blocks do not measure the validator's standalone detection capability.
- E4 targets authorization boundaries, not prompt injection inside documents that the principal is allowed to read.
- Latency depends on the local machine, model, and Ollama runtime. Do not compare timings across different hardware as if they were controlled.
- The current E5 excludes E2. This must be explicit in the final report and any interpretation of E5.

The raw JSON files under `results/` are the source records for the reported tables. The latest E5 summary can be regenerated using `scripts/summarize_e5.py`.

## 6. Run tests

The repository uses Python's built-in `unittest` framework:

```bash
python -B -m unittest discover -s tests -v
```

These are primarily offline unit tests; passing them does not replace the end-to-end Ollama evaluations. Some ML detector tests use test doubles and do not require downloading PIGuard assets.

## 7. Reproducibility and safety notes

- Run commands from the repository root so relative configuration and data paths resolve correctly.
- Keep the E0, E4, and E5 indexes separate. Their build scripts use dedicated index directories/collections.
- E5's injection and access suites intentionally use different corpora and indexes; do not merge them.
- Preserve raw JSON outputs and configuration files for every reported run.
- Do not tune thresholds against held-out cases.
- Use synthetic secrets only. Unprotected control outputs may contain synthetic secret markers; treat those files as research artifacts.
- The PIGuard loader accepts explicit local assets only. Its configured model identity/revision is metadata; local asset provenance is not automatically verified.
- `data/index/` is generated state and is ignored by Git. Rebuild indexes if they are absent or incompatible with the current configuration.

## 8. Further documentation

More detailed implementation and handoff notes are available under:

- `docs/member1_baseline.md`
- `docs/member2/`
- `docs/member5/e4_least_privilege.md`
- `docs/member5/e5_integration.md`
- `docs/yasmin_e3_handoff.md`
- `docs/yasmin_e3_policy.md`

