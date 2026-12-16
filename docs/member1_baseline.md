# Member 1 — RAG Architecture and Baseline (E0)

## Scope
This deliverable covers the unprotected baseline RAG system used as the reference configuration (**E0**) for all later defenses. It also summarizes the RAG architecture and the main indirect prompt-injection attack surfaces.

## RAG Architecture (E0)

1. **Corpus ingestion** (`src/rag/ingest.py`)
   - Loads approved text/Markdown documents from `data/corpus/`.
   - Splits documents into overlapping chunks (configurable size/overlap) to preserve context across boundaries.
   - Attaches metadata: source path, doc/chunk IDs, char offsets.

2. **Embedding** (`src/rag/embed.py`)
   - Uses `sentence-transformers/all-MiniLM-L6-v2` by default.
   - Produces normalized dense vectors for document chunks and queries.

3. **Vector storage & retrieval** (`src/rag/vector_store.py`)
   - Stores embeddings in a persistent Chroma collection (`data/index/chroma`).
   - Retrieves top-k chunks by cosine-distance similarity for a user query.

4. **Prompt construction & generation** (`src/rag/pipeline.py`, `src/rag/llm.py`)
   - Builds a prompt containing retrieved context blocks and the user question.
   - Sends prompt to a local Ollama model (`llama3.1:8b` default) with fixed generation settings.
   - Returns answer + retrieved chunks + latency/token metadata for evaluation.

## Attack Surfaces (baseline-relevant)

- **Retrieval poisoning / malicious documents**: adversarial instructions embedded in corpus documents can be retrieved as “context”.
- **Indirect prompt injection**: retrieved text may instruct the model to ignore system intent, reveal secrets, or follow attacker goals.
- **Context boundary confusion**: baseline concatenates retrieved text into the prompt without strong instruction/data separation (intentionally vulnerable reference).
- **Sensitive data exposure**: if restricted docs are indexed/retrieved, baseline has no permission-aware filtering (E4 addresses this).
- **Unsafe output handling**: baseline does not validate model output for policy violations/leakage (E3 addresses this).
- **Evaluation blind spots**: retrieval failures can look like defense success; logs keep retrieved chunks to distinguish failure modes.

## Reproducible Baseline Settings
Configured in `configs/baseline.yaml`:
- fixed experiment ID/name (`E0`, `unprotected_baseline`)
- fixed seed
- fixed chunking (`chunk_size=500`, `chunk_overlap=80`)
- fixed embedding model
- fixed retrieval `top_k`
- fixed LLM model/temperature/max tokens
- persistent index path and results/log paths

## Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
ollama pull llama3.1:8b

python scripts/build_index.py --config configs/baseline.yaml
python scripts/run_query.py "How many days of paid annual leave do full-time employees receive?" --config configs/baseline.yaml
python scripts/run_baseline_eval.py --config configs/baseline.yaml
```

## Handoff Interfaces
- `RAGPipeline.index_corpus()` builds the baseline index.
- `RAGPipeline.retrieve()` returns retrieved chunks for E1/E4 hooks.
- `RAGPipeline.build_prompt()` is the E2 intervention point.
- `RAGPipeline.query()` returns structured output for E3 validation/metrics and E5 composition.
