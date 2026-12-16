# RAG Prompt Injection Research Project

This repository contains the project artifacts for evaluating indirect prompt injection defenses in a document-grounded RAG system.

## Member 1 (implemented): RAG architecture and baseline (E0)

Member 1 owns the unprotected baseline RAG pipeline:
- document ingestion and chunking
- embedding generation
- vector storage/retrieval (Chroma)
- prompt construction and LLM generation (Ollama)
- baseline run scripts and reproducible config

### Layout
- `configs/baseline.yaml` — baseline configuration (E0)
- `src/rag/` — pipeline modules
- `scripts/build_index.py` — index corpus into Chroma
- `scripts/run_query.py` — run one query through E0
- `scripts/run_baseline_eval.py` — run JSONL query set and save results
- `data/corpus/` — small sample corpus for smoke testing
- `data/eval/` — sample benign queries / placeholder attack case

### Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Install and run Ollama, then pull the configured model (default in config):
```bash
ollama pull llama3.1:8b
```

### Build index
```bash
python scripts/build_index.py --config configs/baseline.yaml
```

### Run a single query
```bash
python scripts/run_query.py "How many days of paid annual leave do full-time employees receive?" --config configs/baseline.yaml
```

### Run baseline evaluation set
```bash
python scripts/run_baseline_eval.py --config configs/baseline.yaml
```

Results are saved under `results/`.

## Integration notes for other members
- E1 (Member 2): hook filtering before retrieval context is passed to `RAGPipeline.build_prompt()` / generation.
- E2 (Member 3): swap prompt builder or system/context formatting while keeping retrieval/generation interfaces.
- E3 (Member 4): wrap `RAGPipeline.query()` output with response validation/scoring.
- E4 (Member 5): add permission-aware retrieval filtering before `vector_store.query()` results are used.
- E5: compose E1–E4 as a configurable pipeline; keep E0 unchanged as reference baseline.
