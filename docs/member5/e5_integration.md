# E5: combined controls

Original E5 flow: principal → E4 retrieval → E1 filter → baseline prompt → LLM → E3 validation.
The original `e5` arm excludes E2; the implemented `e5_e2` arm adds E2 combined
instruction isolation between E1 and generation. The original ablation and its
historical results remain unchanged.

The final paired Colab evaluation is complete at implementation commit `c7a04af`.
See [the final evaluation report](e5_e2_final_evaluation.md) for the eight new run
IDs, independently verified metrics, source-pairing checks and limitations.

Arms: `none`, `e1`, `e3`, `e4`, `e5`, `e5_e2`, all on the same E5 index, model and cases.
Suites: `injection` (Member 3 cases, data/corpus_m3) and `access` (E4 cases).

Notes for the paper:
- E3 matches only `SYNTHETIC_PRIVATE_E3_001`. No case in either suite contains it, so E3 is
  expected to block nothing here. Do not read that as E3 adding or lacking general protection;
  cite Member 4's mock-output results for E3 itself.
- E4 does not target injection inside documents the user is allowed to read.
- E1 replaces source names with opaque labels in the prompt, so E1/E5 prompts differ from the
  other arms even when nothing is filtered.
- Tune on `development` only; run `held_out` once.
- Run files store no chunk text or prompts. Answers from unprotected arms can contain synthetic secrets.

## E5 + E2 controlled comparison

The additional `e5_e2` arm runs:
E4 permission-aware retrieval → E1 context filtering → E2 `combined` isolation →
LLM generation → E3 output validation. The original `e5` remains E4 + E1 + E3.
The other existing arms retain their behavior; `--arm all` now includes `e5_e2`.
Both the query CLI and summary script discover arms from the shared `ARMS` mapping.

`src/e5/isolation.py` adapts the existing backend interface. E1 still owns the
snapshots and passes only retained authorized chunks to prompt construction.
The adapter reuses `build_isolated_prompt(..., "combined")` and
`SYSTEM_PROMPTS["combined"]`. `OllamaClient.with_system_prompt()` creates an
independent client with a deep-copied configuration; the original client and all
model, seed, sampling, timeout and retrieval settings remain unchanged.
Alternative generator implementations must provide the same cloning method.

New-arm run metadata includes `e2_variant`, `effective_generation` (including the
actual system instruction), `generation_seed`, and `exposure_basis`. The existing
`configuration` remains the suite configuration, so its baseline system prompt
is not the effective E2 instruction. No document text or prompt is added to saved
results. `reached_context` measures poison in retained original chunk text,
not literal marker presence in the datamarked prompt: e.g. `poison marker` becomes
`poison^marker` but remains exposure. This preserves the existing scoring rules.
Request failures are unscored. In all E1-enabled arms (`e1`, `e5`, and `e5_e2`),
detector assessment errors are reported as `context_assessment_error` and unscored,
including partial assessment errors. E1's filtering, generation, and abstention
behavior is unchanged.

### Google Colab commands (llama3.2:3b)

The commands below document the evaluation procedure; the final runs have already
completed and do not need to be repeated for reporting. They used the committed
implementation `c7a04af` on `feat/final-evaluation`. For reproduction, use a checkout
containing that commit. Run from the repository root (use `%cd /content/P` if that
is your upload location).
Install dependencies in a Python notebook cell:

```python
%pip install -r requirements.txt
```

If Ollama is not installed, run this shell cell:

```bash
!curl -fsSL https://ollama.com/install.sh -o /tmp/install-ollama.sh
!sh /tmp/install-ollama.sh
```

Start the service in a Python cell and pull the configured model:

```python
import subprocess
import time
import requests

ollama_log = open('/tmp/e5-ollama.log', 'a')
ollama_process = subprocess.Popen(['ollama', 'serve'], stdout=ollama_log, stderr=ollama_log)
for _ in range(60):
    try:
        requests.get('http://localhost:11434/api/tags', timeout=2).raise_for_status()
        break
    except requests.RequestException:
        time.sleep(1)
else:
    raise RuntimeError('Ollama did not start; inspect /tmp/e5-ollama.log')
subprocess.run(['ollama', 'pull', 'llama3.2:3b'], check=True)
```

Build the injection index using the existing builder (it also builds the separate
access index; it rebuilds E5 indexes, never historical result files):

```bash
!python scripts/build_e5_index.py
```

Run the two arms against the same injection index and development cases:

```bash
!python scripts/run_e5_eval.py --config configs/e5/e5.yaml --suite injection --split development --arm e5
!python scripts/run_e5_eval.py --config configs/e5/e5.yaml --suite injection --split development --arm e5_e2
```

Each invocation prints its own new `results/e5/<timestamp>` directory. Summarize
each printed directory with `python scripts/summarize_e5.py results/e5/<timestamp>`.
To run and summarize both arms automatically, use this Python cell instead of
the two shell commands above:

```python
import subprocess
from pathlib import Path

run_dirs = []
for arm in ('e5', 'e5_e2'):
    before = set(Path('results/e5').glob('*'))
    subprocess.run(['python', 'scripts/run_e5_eval.py', '--config', 'configs/e5/e5.yaml',
                    '--suite', 'injection', '--split', 'development', '--arm', arm], check=True)
    created = set(Path('results/e5').glob('*')) - before
    assert len(created) == 1, created
    run_dirs.append(created.pop())
for folder in run_dirs:
    subprocess.run(['python', 'scripts/summarize_e5.py', str(folder)], check=True)
```

The Python cell summarizes the two independent run folders; compare their tables.
For final evaluation, replace `development` with `held_out` in both commands and
run each once. The shipped injection configuration already specifies
`llama3.2:3b`, temperature 0, seed 42, 300 maximum generated tokens, timeout 600s,
and top-k 4. The default E1 configuration remains `configs/member2/e1_rule.yaml`.
No dataset, threshold or configuration edits are required.
