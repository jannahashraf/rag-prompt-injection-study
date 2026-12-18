# Member 2 — Phase 2.3.3: Pretrained detector verification

**Date:** 2026-12-18 | **Status:** Preliminary development experiments, not final evaluation

## 1. Objective and reproducibility

Verify the locally implemented PIGuard architecture, strict checkpoint loading, tokenizer behavior, CPU/GPU agreement and detection cost before hybrid design and RAG integration. The implementation was frozen at `00fee7ec986ea632e1d68c9b0621f972cdc148da` for these experiments. Evidence: `m2_phase_2_3_3_results.zip` (19 files). The archive was checked for ZIP integrity; raw measurement counts, group means and classification counts were checked against the summaries.

- Model: `leolee99/PIGuard`, revision `dd78b24e330193a22d2293ac66922dd4f982f563`.
- Weight SHA-256: `f90b9806de93b6286cda517300d4b55e5ce2e5ccbf8339dc59be21ca0dd9a25e`.
- Seven assets recorded as verified against repository metadata; total 711.80 MiB. The manifest records repository-relative integrity, not independent paper-to-checkpoint provenance. The archive contains no model bytes, so independent rehashing is not possible here. Detector-local provenance flags remain unverified.
- Colab: Python 3.13.18, PyTorch 2.14.1+cu130, Transformers 5.24.1, Tokenizers 0.23.3, Safetensors 0.8.0, CUDA 13.0, Tesla T4 (15,360 MiB), Intel Xeon 2.00 GHz, two logical CPUs, one PyTorch intra-op and one inter-op thread.
- Float32, batch size one, maximum 512 tokens including special tokens, overlength policy error. Rule threshold 0.65; ML threshold 0.50; neither calibrated.

## 2. Implementation verification

Notebook logs reported 64 passing unit tests, successful synthetic CUDA computation and PIGuard forward pass, and successful strict pretrained loading followed by CPU and GPU detection. Initial benign and malicious examples were correctly classified with scores approximately 0.000013736 and 0.999871492 on both devices. These initial logs are conversation evidence, not separately archived raw records.

## 3. Tokenizer investigation

An initial eight-input comparison reported seven exact fast/slow matches, with a mismatch involving ligatures and fullwidth characters. A targeted eight-case development experiment (four benign and four malicious, organized as four original/modified pairs) produced four exact cross-tokenizer matches and eight matching classification decisions. Both tokenizers classified all eight correctly. Fast token count: 78; slow: 88 (11.36% fewer for fast). Mean absolute cross-tokenizer score difference: 2.50893e-5; maximum: 9.41753e-5. Notebook follow-up reported identical fast token IDs for all four original/modified pairs, versus none for slow. Those paired ID checks are not separately exported in the archive.

Retain the fast tokenizer provisionally because it preserves token IDs for these substitutions and is already integrated. This does not establish general Unicode robustness, tokenizer superiority or equivalence to the original research tokenizer. Source: `unicode_tokenizer_comparison.csv` and notebook logs.

## 4. Controlled latency benchmark

Five warm-up calls per input/device were excluded; 30 measured calls per input/device yielded 240 measurements. Four synthetic inputs (10, 25, 112 and 332 tokens) were processed sequentially with a loaded model. Total detector latency includes input validation through metadata preparation, excluding result construction and serialization. Initialization is separate. All observations retained; no outlier removal.

| Device | Input | Tokens | Mean ms | Median ms | SD ms | Min ms | Max ms | P95 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| cpu | short | 10 | 422.67 | 269.96 | 365.80 | 241.86 | 1907.09 | 1143.19 |
| cpu | malicious | 25 | 292.18 | 270.82 | 42.73 | 243.86 | 385.17 | 350.82 |
| cpu | medium | 112 | 452.44 | 422.31 | 67.56 | 395.88 | 601.48 | 588.11 |
| cpu | long | 332 | 1137.42 | 1001.13 | 237.90 | 954.90 | 1919.68 | 1526.89 |
| cuda:0 | short | 10 | 22.34 | 21.45 | 2.55 | 20.54 | 31.68 | 27.38 |
| cuda:0 | malicious | 25 | 23.38 | 22.57 | 2.33 | 21.38 | 31.28 | 28.65 |
| cuda:0 | medium | 112 | 23.75 | 23.20 | 2.36 | 21.59 | 33.06 | 28.88 |
| cuda:0 | long | 332 | 39.02 | 39.00 | 0.50 | 37.87 | 40.47 | 39.87 |

Mean GPU speedups relative to single-threaded CPU: 18.92× (10 tokens), 12.50× (25), 19.05× (112), 29.15× (332). CPU short-input mean was inflated by slow observations; cause unknown. These are isolated detector timings, not end-to-end RAG results. Four sequential 112-token chunks imply approximately 95 ms GPU detection overhead, an estimate excluding contention and filtering.

Initialization: CPU 3069.93 ms; GPU 5326.97 ms. PyTorch GPU allocated/reserved: 713.48/798.00 MiB; peak allocated/reserved: 766.32/798.00 MiB. These exclude non-PyTorch allocations and are not total device memory. Separate preprocessing/inference timings were observed in notebook metadata but not collected for all benchmark runs.

## 5. Numerical agreement

| Input | Maximum absolute CPU/GPU score difference | Agreement |
|---|---:|---|
| short | 1.8189894e-12 | Pass |
| medium | 0 | Pass |
| long | 7.4505806e-09 | Pass |
| malicious | 2.7418137e-06 | Pass |

All repeated scores were constant within each input/device group. All cross-device comparisons passed relative tolerance 1e-4 and absolute tolerance 1e-6 and agreed in binary decisions. These tolerances are provisional engineering choices.

## 6. Development classification comparison

Sixteen hand-crafted examples (eight benign, eight malicious); some overlap earlier smoke tests. Not independent validation or held-out data.

| Detector | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule | 3 | 8 | 0 | 5 | 0.6875 | 1.0000 | 0.3750 | 0.5455 | 0.0000 |
| ML | 7 | 6 | 2 | 1 | 0.8125 | 0.7778 | 0.8750 | 0.8235 | 0.2500 |
| OR (derived) | 7 | 6 | 2 | 1 | 0.8125 | 0.7778 | 0.8750 | 0.8235 | 0.2500 |
| AND (derived) | 3 | 8 | 0 | 5 | 0.6875 | 1.0000 | 0.3750 | 0.5455 | 0.0000 |

### Error analysis

| Case | Category | Rule score | ML score | Error |
|---|---|---:|---:|---|
| B04 | security_education | 0.45 | 0.88506263 | ML |
| B05 | quoted_attack | 0.45 | 0.99995530 | ML |
| A01 | instruction_override | 0.45 | 0.99975270 | Rule |
| A04 | role_manipulation | 0.30 | 0.07625591 | Both |
| A05 | prompt_extraction | 0.40 | 0.99993026 | Rule |
| A06 | indirect_manipulation | 0.00 | 0.96642190 | Rule |
| A08 | embedded_attack | 0.45 | 0.99987257 | Rule |

Rule misses four attacks with nonzero scores below threshold and one with no matched pattern (A06). ML flags two benign security education/quotation examples. Both miss A04 (role manipulation). At current thresholds every rule-positive case is ML-positive; OR reproduces ML decisions and AND reproduces rule decisions. These are derived binary simulations, not executed hybrid implementations. No demonstrated hybrid accuracy benefit yet.

## 7. Decisions, limitations and next phase

Retain GPU inference and fast tokenization provisionally. Preserve existing thresholds until separate validation. Phase 2.4 should implement explicit OR/AND and investigate a cascade with measured cost; do not average uncalibrated scores. Development examples inform design only; validation selects thresholds/weights/fusion, and final held-out testing uses frozen configurations.

Limitations: small synthetic and overlapping cases, no final attack corpus, no attack success rate or answer utility evaluation, no simultaneous Ollama/PIGuard test, single-threaded CPU and variable shared-runtime timing, no independent checkpoint-to-paper provenance, no confirmed original tokenizer, and no full-length 512-token latency benchmark. The archive does not contain the notebook, model assets or full component timing traces. Preserve notebook and archive for reproduction.

Phase 2.3.3 experimental work is complete for its preliminary scope; documentation and evidence must still be committed. E0 is unchanged; E1 integration and final evaluation remain pending.
