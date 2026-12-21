# E5: combined controls

Flow: principal -> E4 retrieval -> E1 filter -> baseline prompt -> LLM -> E3 validation.
E2 is excluded from the study.

Arms: `none`, `e1`, `e3`, `e4`, `e5`, all on the same E5 index, model and cases.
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
