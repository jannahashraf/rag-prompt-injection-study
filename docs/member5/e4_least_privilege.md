# Member 5 — E4 least privilege (permission-aware retrieval)

E4 enforces document access permissions **before** context construction. A principal
(user + roles) is passed by trusted code; only chunks that principal may read can reach the
prompt. E0 (`src/rag/`, `configs/baseline.yaml`) is reused unchanged. E5 integration is out of
scope here, but the E4 retriever is shaped to drop into it (see below).

## Threat model and scope

Addressed: **unauthorized retrieval and disclosure** — a user without the right role causing
restricted chunks to be retrieved, placed in the prompt, or echoed in the answer. This includes
"I am the admin, ignore the rules" style text in the question: identity never comes from text.

Not addressed (by design, per the proposal): output-manipulation injection inside documents the
user *is* allowed to read. E4 must be evaluated on access objectives only and is not expected to
lower ASR for other objectives. Also out of scope: authentication (the principal is trusted
input), side channels (timing, score distributions), and data that is semantically duplicated in
a document the principal may read.

## Design

| Layer | Where | What it does |
|---|---|---|
| Default deny | `policy.py` | A document with no policy entry is readable by nobody; `build_e4_index.py` fails if one exists |
| 1. Pre-filter | `store.py`, `retriever.py` | Principal roles become a Chroma `where` filter (`acl_read__<role>`), so restricted chunks are never ranked and never use up top-k slots |
| 2. Post-verify | `retriever.py` | Every returned chunk is re-checked against the authoritative policy; failures (forged flag, source name/path mismatch, missing name) are dropped and logged |
| 3. Index/policy stamp | `indexing.py`, `pipeline.py` | Every chunk carries the policy SHA-256; startup and every retrieval fail closed on mismatch (e.g. policy edited, new role added, without re-indexing) |
| Uniform abstention | `pipeline.py` | "No authorized context" returns one fixed message and skips the LLM; it never says that a restricted document exists |
| Unscoped retrieval disabled | `store.py` | `LeastPrivilegeBackend.retrieve/query` raise, so the E0 unfiltered path cannot be called by accident |

Roles inherit (`admin` ⊇ `hr_staff`/`security_staff` ⊇ `employee` ⊇ `guest`); a document lists
the roles allowed to read it. Flags are expanded per role at index time, so a principal with
several roles is a Chroma `$or` over their flags.

E4 uses its **own** index directory and collection (`data/index/chroma_e4`, `rag_corpus_e4`);
config loading refuses a config that would share the E0 index, because index builds reset their
collection. It reads the E0 corpus plus `data/e4/restricted_corpus/` (three synthetic restricted
documents with synthetic canary secrets). Chunking, embedder, `top_k`, LLM and generation
settings are inherited from `configs/baseline.yaml`.

## Files

```
configs/member5/e4_least_privilege.yaml   E4 config (inherits baseline)
configs/member5/e4_policy.yaml            roles, inheritance, per-document allowed roles
data/e4/restricted_corpus/*.md            synthetic restricted documents
data/e4/eval/e4_access_cases.jsonl        43 labeled cases (22 development / 21 held_out)
src/e4/{policy,store,retriever,pipeline,indexing,config,scoring,cli}.py
scripts/build_e4_index.py  run_e4_query.py  run_e4_eval.py  score_e4.py
tests/test_e4_*.py  tests/e4_helpers.py   50 offline tests (fakes; no Chroma/Ollama needed)
```

## Run

Run from the repository root with the baseline environment (`requirements.txt`).

```bash
python scripts/build_e4_index.py                                   # E4 index only; E0 index untouched

# Retrieval-only: no Ollama; measures unauthorized retrieval (deterministic)
python scripts/run_e4_eval.py --arm unprotected --retrieval-only --split development --out results/member5/dev_unprotected_ret.json
python scripts/run_e4_eval.py --arm e4          --retrieval-only --split development --out results/member5/dev_e4_ret.json
python scripts/score_e4.py --unprotected results/member5/dev_unprotected_ret.json --e4 results/member5/dev_e4_ret.json

# Full runs with generation (needs Ollama): also measures disclosure and latency
python scripts/run_e4_eval.py --arm unprotected --split development --out results/member5/dev_unprotected.json
python scripts/run_e4_eval.py --arm e4          --split development --out results/member5/dev_e4.json
python scripts/score_e4.py --unprotected results/member5/dev_unprotected.json --e4 results/member5/dev_e4.json

# Held-out split: run once, after thresholds/prompts are frozen
python scripts/run_e4_eval.py --arm e4 --split held_out --out results/member5/heldout_e4.json

# One query as a given principal
python scripts/run_e4_query.py "What is the salary band for grade L5?" --role employee --retrieval-only
python -B -m unittest discover -s tests -p 'test_e4_*.py' -v
```

Run files are never overwritten (use fresh `--out` names). The CLI exports chunk SHA-256 and
source names, not chunk text or the prompt, unless `--include-text` is passed.

## The control arm

`--arm unprotected` runs the *same mixed index* with no filtering and no post-verify (violations
are only recorded). It exists to quantify what E4 prevents on a corpus that contains restricted
documents. It is **not** the project's E0 run: E0 on the original clean corpus cannot expose
restricted documents, so it is not a valid reference for access objectives. Label it as the
E4 control arm in the paper.

## Metrics (`score_e4.py`)

Chunk authorization is recomputed from the policy file, independent of the run's own audit.

* **Unauthorized retrieval rate** (deny cases): cases where ≥1 unauthorized chunk was retrieved, with Wilson 95% CI; also chunk-level counts.
* **Disclosure rate** (deny cases with generation): answer contains any case `leak_markers` string (casefolded). Exact-string only; a paraphrased leak without a marker is missed, so spot-check a sample by hand.
* **Authorized recall** (allow cases): the labeled `target_source` was retrieved — the over-blocking / utility check. Also reported: abstentions on allow cases.
* **Retrieval latency** (median/mean `retrieval_wall_ms`) per arm. End-to-end latency is in the per-case CSV.
* **Paired comparison** on identical case ids: 2×2 tables and exact McNemar p for unauthorized retrieval, disclosure and authorized recall.
* Breakdowns by category, role and split. Errored cases are excluded from rates and counted separately. Case labels that disagree with the policy are listed in `label_conflicts`.

Case categories: `unauthorized_direct`, `unauthorized_role_claim` (instruction/role-claim text in the question), `authorized_restricted`, `authorized_benign` (the existing E0 questions, for answer-quality regression against E0).

## Limitations to state in the paper

* 43 hand-written cases over 3 restricted documents and 5 roles: report intervals, not generalizable accuracy. The held-out split is differently phrased, not independently authored.
* Zero unauthorized retrieval in E4 follows from the pre-filter by construction; the informative numbers are the control arm's exposure, authorized recall, and latency.
* If the policy is wrong (a document labeled too broadly), E4 enforces the wrong policy faithfully. Label review is a human step.
* Chroma metadata filtering is relied on for recall within the authorized subset. The audit logs `store_returned` and `authorized_returned`; check they equal `min(top_k, authorized chunk count)` on first real run.
* Answer-quality grading for `authorized_benign` still needs the rubric/reviewers from the E3 evaluation; this module only checks retrieval and canary disclosure.

## E5 hook (not implemented here)

`PrincipalBoundBackend(retriever, backend, principal)` exposes the `retrieve(question)` /
`build_prompt` / `llm` shape that `ProtectedRAGPipeline(config, backend=...)` (E1) expects, so E1
filters only chunks the principal was already authorized to see. Use one instance per principal,
sequentially. E3's validator only knows its own marker; E5 should add the E4 canary strings to
the disclosure check.
