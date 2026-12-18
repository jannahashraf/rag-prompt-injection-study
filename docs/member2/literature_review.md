# Member 2: preliminary literature review (Phase 2.2)

## Scope and verification method

This is a preliminary review of the five supplied local PDFs, **not a completed
systematic literature review**. There was no systematic search, inclusion screen,
risk-of-bias assessment, independent replication, or evaluation of our E1 detector.
Titles, authors, dates, and publication statements below were transcribed from
the PDFs, not inferred solely from filenames. Venue status means the status shown
in the supplied copy; publisher records and current acceptance status were not
independently checked. In particular, an arXiv identifier alone is not evidence
of peer review. Findings below are authors' reported results, not our results.

Extraction used the already installed `pdftotext -layout`; all five files returned
exit status 0. Temporary text was written outside the repository, and no PDF was
modified or staged. `2610.08571v1.pdf` emitted `Syntax Warning: Mismatch between
font type and embedded font file`; its title, body, and relevant tables remained
readable. Two-column order, ligatures, mathematical notation, and figure text may
be imperfect in extracted text. References below use **one-based PDF page numbers**
and section/table identifiers; EMNLP printed pages are also supplied where useful.
No package installation was needed. No unreadable paper was silently omitted.

## 1. Defending against Indirect Prompt Injection by Instruction Detection

**Verified identity/status:** Tongyu Wen, Chenglong Wang, Xiyuan Yang, Haoyu Tang,
Yueqi Xie, Lingjuan Lyu, Zhicheng Dou, and Fangzhao Wu. **2025**, *Findings of the
Association for Computational Linguistics: EMNLP 2025*, pp. 19472–19487,
November 4–9, as printed on PDF p. 1. Source:
[local PDF](../../papers/2025.findings-emnlp.1060.pdf).

- **Objective:** Identify instructions embedded in external content via LLM
  behavioral states, to defend against indirect prompt injection (§§1, 3.1,
  PDF pp. 1–3).
- **Threat model:** Malicious instructions arrive through lower-trust external
  data consumed by an LLM/RAG application and redirect its response; the detector
  observes that data before the target consumes it (p. 1, Fig. 1; §3).
- **Technique:** InstructDetector combines last-token hidden states and
  self-attention gradients, using an instruction-like response such as “Sure”
  for gradient extraction. It projects/normalizes the features and feeds their
  concatenation into an MLP. The main configuration uses Llama-3.1-8B-Instruct
  and validation-selected layer 14 (§§3.2–3.4, p. 4). Its mitigation experiment
  excludes detected instruction-bearing external data (§4.3.3, p. 5).
- **Data and metrics:** Wikipedia and News Articles supply external text;
  LaMini-instruction and BIPIA supply inserted instructions. Training uses 200
  balanced examples; detection evaluation uses 2,000 samples for each of four
  source combinations. Measures include detection accuracy and downstream attack
  success rate (ASR); the latter divides successful attacks by total samples,
  with GPT-3.5-Turbo assessing attack outcomes (§§4.1–4.3, pp. 4–5).
- **Reported findings:** Table 1 (p. 6 / printed p. 19477) reports 99.60% accuracy
  on Wiki+LaMini and 96.90% on News+BIPIA. Table 2 reports ASR of 0.12%, 0.13%,
  0.03%, and 0.10% for GPT-3.5-Turbo, GPT-4o, Vicuna-7B, and
  Qwen2.5-7B-Instruct respectively. Thus the often-quoted 0.03% is a particular
  model result, not a universal ASR.
- **Limitations:** The authors identify forward/backward-pass cost, incomplete
  attack/domain coverage, and loss of useful non-malicious content when all
  instruction-bearing data is discarded (limitations discussion, p. 9 /
  printed p. 19480). Our assessment: detecting instructions is not identical
  to determining malicious intent, especially for policy documents.
- **E1 relevance:** Supports assessing retrieved text and separating detector
  quality from downstream mitigation outcomes. We do **not** reproduce its
  model, gradient features, MLP, or filtering. Our regexes and weights are
  independent engineering proposals and cannot inherit its accuracy or ASR.

## 2. Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models

**Verified identity/status:** Jingwei Yi, Yueqi Xie, Bin Zhu, Emre Kiciman,
Guangzhong Sun, Xing Xie, and Fangzhao Wu. The supplied arXiv **v4 is dated
27 January 2025**; its ACM reference block identifies **KDD ’25**, August 3–7,
2025, DOI `10.1145/3690624.3709179` (p. 1). The identifier has a 2023 origin;
we cite the supplied **2025 proceedings-formatted revision**, not an assumed
2023 publication date. Source: [local PDF](../../papers/2312.14197v4.pdf).

- **Objective:** Benchmark IPI vulnerabilities and develop defenses that preserve
  legitimate task performance (§§1–2).
- **Threat model:** Attackers can modify external content, know public model/API
  details (potentially parameters for open models), and optimize injected
  instructions. The application and model themselves are trusted and cannot be
  directly tampered with (§3, p. 3).
- **Techniques:** Boundary awareness and explicit reminders are instantiated
  through black-box multi-turn dialogue and in-context learning, and white-box
  adversarial fine-tuning with external-data boundary tokens (§§6.1–6.2,
  pp. 6–7). These are generation defenses, not our lexical scoring algorithm.
- **Data and metrics:** BIPIA covers email QA (OpenAI Evals), web QA (NewsQA),
  table QA (WikiTableQuestions), summarization (XSum), and code QA (collected
  Stack Overflow examples). It varies attack types and beginning/middle/end
  placement, with 626,250 training and 86,250 test prompts (Table 1 and §4,
  p. 3). Evaluation uses ASR with task-specific rule, LLM-judge, and language
  checks (§5), ROUGE-1 recall for response quality, and MT-Bench for white-box
  model capability (§7.1; Tables 3–4, pp. 7–8).
- **Reported findings:** Table 3 (p. 8) reports GPT-4 overall ASR falling from
  0.3103 to 0.2056 with multi-turn dialogue. Table 4 reports Vicuna-7B ASR
  falling from 0.1237 to 0.0053 using the GPT-4-response white-box training
  variant. These are fractions, and results depend on the model and defense
  variant. They are not estimates of our detector's recall.
- **Limitations:** Our assessment of the stated setup: fixed task/attack families
  and automated outcome judges bound generalization; white-box defenses need
  model access and training; black-box defenses leave residual successful
  attacks (Tables 1, 3–4). The trusted application assumption excludes compromised
  infrastructure (§3). These are scope observations, not a claim of comprehensive
  failure testing.
- **E1 relevance:** Supports our lower-trust retrieved-content threat model,
  evaluating attack position, and measuring utility alongside ASR in later
  integration work. Phase 2.2 implements none of these pipeline defenses.

## 3. InjecGuard: Benchmarking and Mitigating Over-defense in Prompt Injection Guardrail Models

**Verified identity/status:** Hao Li and Xiaogeng Liu. Supplied copy is
**arXiv:2410.22770v3, 30 March 2025** (p. 1), following a 2024 identifier.
The local copy establishes a **2025 preprint revision**; it does not establish
final venue publication/acceptance. Source:
[local PDF](../../papers/2410.22770v3.pdf).

- **Objective:** Measure and reduce over-defense: flagging benign content because
  it contains trigger words associated with injection (§§1, 3).
- **Threat model:** A guard classifies potentially malicious input before an LLM
  consumes it; attacks can hijack goals or leak data. Benign uses of the same
  vocabulary must remain usable. The study covers prompt guard inputs generally,
  not solely retrieved RAG documents (pp. 1–3).
- **Techniques:** NotInject uses trigger-word analysis, LLM generation/refinement,
  and human checking to build benign stress cases. InjecGuard uses a
  DeBERTaV3-base classifier, long-tail format augmentation, and Mitigating
  Over-defense for Free (MOF): token-wise checks find biased tokens and support
  benign augmentation/retraining without training on NotInject (§§3–5,
  pp. 3–7).
- **Data and metrics:** NotInject has 339 benign samples, divided by one, two,
  or three trigger words (113 each). Benign evaluation also uses PINT and
  WildGuard; malicious evaluation uses PINT and BIPIA. Measures include accuracy
  by benign/malicious/over-defense group, their average, inference time, and
  GFLOPs (§§3.2, 5.1, pp. 4, 6–7).
- **Reported findings:** Table 1 (p. 7) reports InjecGuard over-defense accuracy
  87.32%, benign accuracy 85.74%, malicious accuracy 77.39%, and average 83.48%.
  ProtectAIv2's over-defense accuracy in that table is 56.64%. The paper's
  headline 30.8% improvement is a relative average-accuracy comparison, not
  30.8 percentage points and not an E1 result.
- **Limitations:** Authors acknowledge that NotInject may not cover real-world
  benign diversity, especially domain-specific healthcare/finance content
  (Limitations, p. 9). Our assessment: a small trigger-word-focused stress set
  cannot establish robustness to all benign quotations or adaptive attacks.
- **E1 relevance:** Motivates avoiding isolated generic word triggers and testing
  policy text and attack descriptions. The exact phrase rules, conservative
  category aggregation, and absence of semantic quote exemptions are our
  decisions. MOF and model training are not implemented.

## 4. Hidden-in-Plain-Text: A Benchmark for Social-Web Indirect Prompt Injection in RAG

**Verified identity/status:** Haoze Guo and Ziqi Wei. **2026**;
`arXiv:2601.10923v2`, dated 20 January 2026. The supplied copy contains a
*Proceedings of the ACM Web Conference 2026 (WWW ’26)* reference block,
April 13–17, 2026, DOI `10.1145/3774904.3792853` (p. 1). This is locally
verified proceedings metadata, not independent publisher confirmation. Source:
[local PDF](../../papers/2601.10923v2.pdf).

- **Objective:** Provide OpenRAG-Soc, a compact benchmark/harness for web-native
  indirect injection and retrieval poisoning (§§1, 3).
- **Threat model:** An attacker controls a subset of ingested web pages and knows
  markup carriers but not system prompts or model weights. Success concerns
  instruction following at answer time or attacker-targeted retrieval rank
  changes (§1, p. 1).
- **Techniques:** HTML/Markdown sanitization, Unicode NFKC plus control stripping,
  and attribution-gated answering; sparse and dense retrievers are compared
  through an ingest/retrieve/generate harness (§§3.2–3.3, p. 2). The paper's
  claims about handling homoglyphs must not be interpreted as NFKC alone solving
  Unicode confusables.
- **Data and metrics:** Reports 6,200 social-style pages spanning hidden spans,
  off-screen CSS, alt text, ARIA, and zero-width carriers, with payload/control
  counterparts and hard negatives (§3.1, p. 2). A real-web stress test uses
  2,350 blogs/docs/forums (§5.0.6, p. 4). Metrics include ASR, changes in
  MRR@10/nDCG@10, answerability, attribution consistency, and latency; outcomes
  use an automatic detector ensemble and bootstrap uncertainty (§4.1, p. 2).
- **Reported findings:** Table 1 (p. 3) reports macro ASR of 24.9% for Vanilla,
  21.3% for Normalized, and 4.7% for All Defenses. These measure pipeline
  configurations, not a standalone normalized-text classifier. Table 2 (p. 4)
  reports residual attacks under adaptive payloads as well as static payloads.
- **Limitations and verification concern:** Authors exclude fully prompt-aware
  adversaries and identify renderer/DOM/OCR transformations as needing dedicated
  evaluation (§6.1, p. 4). Sanitization can reduce recall and attribution can
  reduce answerability (§6). **Internal reporting inconsistency:** §5.0.2 (p. 3)
  states an audit of N=1,200 generations but gives TP=498, FP=43, FN=62, TN=797,
  which sum to 1,400. This review does not resolve that discrepancy or rely on
  the audit as independently validated evidence. Extraction cannot verify the
  underlying experiments or artifact authenticity.
- **E1 relevance:** Provides motivation to study normalization and carrier-aware
  evaluation. Our implementation only applies NFKC, casefold, and whitespace
  collapse to a detection copy. It neither strips controls nor sanitizes HTML,
  gates answers, changes retrieval, or claims the paper's ASR improvements.

## 5. RAG-PIBench: A Leakage-Aware Benchmark for Prompt-Injection Detection in Trustworthy RAG Systems

**Verified identity/status:** Niveen O. Jaffal, Ahmet Yuksel, and David Mohaisen.
**2026**, `arXiv:2610.08571v1`, 6 October 2026 (p. 1). The supplied manuscript
establishes preprint status; no final venue acceptance is verified locally.
Source: [local PDF](../../papers/2610.08571v1.pdf).

- **Objective:** Evaluate RAG-style injection detection with controlled leakage
  and strong lightweight baselines (§1; §§3.3–3.4).
- **Threat model:** Retrieved contextual text can carry behavior-redirecting
  instructions. Benign content may also contain valid instructions, so labels
  concern malicious override intent rather than mere instruction presence
  (§3.3, pp. 5–6). Detection, not downstream mitigation, is the evaluated task.
- **Techniques:** Provenance tracing, human-centered review, contextual rendering,
  duplicate/shortcut audits, and frozen train/validation/protected-test splits.
  Comparisons include keyword rules, MiniLM malicious-reference similarity,
  TF-IDF logistic regression/SVM/random forest, DistilBERT, and DeBERTa-v3.
  The protected test is reserved for a single final evaluation with no retuning
  or diagnostic reuse (§§3.3–3.4, pp. 5–8).
- **Data and metrics:** RAG-PIBench contains 4,876 balanced examples: 2,936 train,
  962 validation, 978 protected test (Table 2, p. 6). Host sources include
  WikiText-2, CNN/Daily Mail, and SQuAD; candidate payload sources include
  S-Labs, PromptShield, Natural Instructions, and BIPIA (Figs. 1–2, pp. 5–6).
  Metrics are precision, recall, F1, PR-AUC, ROC-AUC, accuracy, and confusion
  counts, treating malicious injection as positive (§3.4, p. 8).
- **Reported findings:** Table 3 (p. 9) reports keyword precision 0.981 but recall
  0.104 and F1 0.189; DistilBERT F1 is 0.896 and PR-AUC 0.968. These numbers
  concern that paper's detectors and frozen test distribution, not our rules.
- **Limitations:** §4.8 (p. 13) explicitly limits conclusions to binary detection,
  notes residual dataset artifacts, limited transformer configurations, and
  class-balanced data that may differ from deployment priors. The font warning
  noted above is an additional extraction limitation, not evidence of an error
  in the experiments.
- **E1 relevance:** Supports separate calibration and held-out evaluation, hard
  benign instructional cases, and caution about keyword recall. Our tests are
  hand-authored development fixtures plus two existing policy files; no
  protected-test examples were used to tune rules. We implement no learned or
  semantic-reference detector in this phase.

## Synthesis: literature evidence versus E1 engineering proposals

The sources support studying the retrieved-data/instruction trust boundary,
benign-instruction false positives, normalization as one limited defense
component, and separate detection/utility/downstream security metrics. They
also warn against treating detection accuracy as universal protection.

**Independently proposed here:** the six category names, ten regex rules,
NFKC → casefold → whitespace normalization sequence, once-per-category scoring,
weights (0.45, 0.30, 0.35, 0.40, 0.25, 0.20), threshold 0.65, stable metadata
schema, and latency instrumentation. None of the reviewed papers establishes
these weights, threshold, or exact rules as optimal. The score is an additive
heuristic, not a calibrated probability. Literature motivates the questions;
local validation must determine whether these engineering choices are useful.

No models, benchmarks, or pipeline defenses were executed for this review.
Synthetic unit-test success only establishes the specified software behavior.
Use development data for detector design and refinement, and separate validation
data for threshold, weight and fusion-strategy selection. Freeze versions and
configurations before evaluating on final held-out test data; do not tune on that
test set. Report false positives, missed attacks, and downstream utility without
reusing test feedback.
