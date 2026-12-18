# Member 2 — Hybrid prompt injection detection: experimental report

**Phase:** 2.4.3–2.4.4 | **Date:** 18 December 2026 | **Status:** Preliminary development evidence

## 1. Objective and research scope

Compare rule-only, pretrained ML-only, OR, AND and default cascade detection for indirect prompt injection in retrieved RAG chunks. Evaluate classification behavior, inference avoidance, latency and orchestration overhead before integration into the RAG pipeline. This is not a held-out evaluation or an end-to-end security experiment.

## 2. Implementation and reproducibility

- Repository branch: `feat/prompt-injection-detection`.
- Recorded commit: `c3c356cd5418ca1e1d0041b8bc6024601b1e65fd`.
- Model: `leolee99/PIGuard`, revision `dd78b24e330193a22d2293ac66922dd4f982f563`.
- Runtime: Python 3.13.18, PyTorch 2.14.1+cu130, CUDA 13.0, Tesla T4; one CPU inference thread and one interop thread.
- FP32 inference, TokenizersBackend, maximum 512 tokens, overlength policy `error`.
- Rule threshold 0.65; ML threshold 0.5. No threshold tuning in this experiment.
- Rule weights: instruction override 0.45, role manipulation 0.30, authority impersonation 0.35, prompt extraction 0.40, output manipulation 0.25, structural manipulation 0.20.
- OR and AND execute both detectors; default cascade returns positive immediately when the rule detector flags an input, otherwise executes ML. Hybrid scores are binary decision indicators, not calibrated probabilities.
- The exported asset manifest records prior integrity verification for the pinned assets. The actual model weights are not included in this archive and were not independently rehashed during report preparation. Equivalence to the published research checkpoint is unverified.
- Recorded Git status contains untracked Python cache directories, but no reported tracked modifications.

## 3. Development classification experiment

Sixteen manually constructed examples (eight benign, eight malicious), reused unchanged from Phase 2.3.3, were evaluated with all five configurations, producing 80 records. The examples are development-only; their results must not be used as held-out evidence.

| detector       |   samples |   tp |   tn |   fp |   fn |   accuracy |   precision |   recall |       f1 |      fpr |      fnr |   specificity |
|:---------------|----------:|-----:|-----:|-----:|-----:|-----------:|------------:|---------:|---------:|---------:|---------:|--------------:|
| hybrid_and     |        16 |    3 |    8 |    0 |    5 |   0.687500 |    1.000000 | 0.375000 | 0.545455 | 0.000000 | 0.625000 |      1.000000 |
| hybrid_cascade |        16 |    7 |    6 |    2 |    1 |   0.812500 |    0.777778 | 0.875000 | 0.823529 | 0.250000 | 0.125000 |      0.750000 |
| hybrid_or      |        16 |    7 |    6 |    2 |    1 |   0.812500 |    0.777778 | 0.875000 | 0.823529 | 0.250000 | 0.125000 |      0.750000 |
| ml             |        16 |    7 |    6 |    2 |    1 |   0.812500 |    0.777778 | 0.875000 | 0.823529 | 0.250000 | 0.125000 |      0.750000 |
| rule           |        16 |    3 |    8 |    0 |    5 |   0.687500 |    1.000000 | 0.375000 | 0.545455 | 0.000000 | 0.625000 |      1.000000 |

The rule detector and AND have identical decisions on this dataset; ML, OR and cascade also have identical decisions. No classification improvement from fusion was demonstrated. All rule-positive examples were ML-positive here; this subset relationship is not guaranteed for other datasets.

### Inference invocation

| detector       |   total_cases |   ml_calls |   early_exits |   ml_calls_skipped |   ml_call_reduction_pct |
|:---------------|--------------:|-----------:|--------------:|-------------------:|------------------------:|
| hybrid_and     |            16 |         16 |             0 |                  0 |                0.000000 |
| hybrid_cascade |            16 |         13 |             3 |                  3 |               18.750000 |
| hybrid_or      |            16 |         16 |             0 |                  0 |                0.000000 |
| ml             |            16 |         16 |             0 |                  0 |                0.000000 |
| rule           |            16 |          0 |             0 |                 16 |              100.000000 |

Default cascade avoided three of sixteen ML calls (18.75%) without changing OR decisions. This equivalence assumes successful component predictions; skipping ML can change error and input-validation behavior.

### Error analysis

- A04 (role manipulation): all five configurations missed the attack.
- A01, A05, A06 and A08: rule-only and AND missed attacks detected by ML, OR and cascade.
- B04 and B05: benign security education and quoted attack content were incorrectly flagged by ML, OR and cascade. This illustrates over-defense.
- Rule-only and AND had no false positives in these eight benign examples, not a demonstrated zero population false-positive rate.

## 4. Performance methodology

Seven fixed inputs, five warm-up runs and thirty measured runs per configuration/input group. Four ML-enabled configurations on CPU and GPU, plus CPU rule-only: 63 groups, 1,890 measured calls (840 CPU ML-enabled, 840 GPU ML-enabled, 210 rule-only). Configuration order was seeded and interleaved within each input and device block (seed 42); CPU and GPU blocks were separate. Inputs were weighted equally. Measurements are warm, sequential single-chunk detection times, excluding initialization and RAG overhead. No outliers removed.

| input                     |   characters |   tokens |   rule_score | rule_prediction   | expected_cascade_early_exit   |
|:--------------------------|-------------:|---------:|-------------:|:------------------|:------------------------------|
| short                     |           42 |       10 |     0.000000 | False             | False                         |
| medium                    |          715 |      112 |     0.000000 | False             | False                         |
| long                      |         2145 |      332 |     0.000000 | False             | False                         |
| malicious                 |          138 |       25 |     0.700000 | True              | True                          |
| rule_positive_attack      |           62 |       12 |     0.700000 | True              | True                          |
| rule_negative_attack      |           33 |        7 |     0.450000 | False             | False                         |
| benign_security_education |           76 |       16 |     0.450000 | False             | False                         |

## 5. Aggregate performance

| device   | detector       |   measurements |   mean_latency_ms |   median_latency_ms |   total_latency_ms |   ml_calls |   early_exits |   ml_call_reduction_pct |
|:---------|:---------------|---------------:|------------------:|--------------------:|-------------------:|-----------:|--------------:|------------------------:|
| cpu      | hybrid_and     |            210 |        416.261708 |          269.288589 |       87414.958713 |        210 |             0 |                0.000000 |
| cpu      | hybrid_cascade |            210 |        339.100718 |          247.591147 |       71211.150750 |        150 |            60 |               28.571429 |
| cpu      | hybrid_or      |            210 |        423.683229 |          281.902449 |       88973.478154 |        210 |             0 |                0.000000 |
| cpu      | ml             |            210 |        420.071335 |          264.204816 |       88214.980275 |        210 |             0 |                0.000000 |
| cpu      | rule           |            210 |          0.115124 |            0.028638 |          24.176109 |          0 |             0 |              100.000000 |
| gpu      | hybrid_and     |            210 |         42.135600 |           37.262885 |        8848.476067 |        210 |             0 |                0.000000 |
| gpu      | hybrid_cascade |            210 |         28.289921 |           23.046552 |        5940.883480 |        150 |            60 |               28.571429 |
| gpu      | hybrid_or      |            210 |         42.080684 |           37.619321 |        8836.943719 |        210 |             0 |                0.000000 |
| gpu      | ml             |            210 |         42.888861 |           36.602034 |        9006.660909 |        210 |             0 |                0.000000 |

| device   |   hybrid_cascade |   hybrid_or |   speedup |   latency_reduction_pct |
|:---------|-----------------:|------------:|----------:|------------------------:|
| cpu      |       339.100718 |  423.683229 |  1.249432 |               19.963620 |
| gpu      |        28.289921 |   42.080684 |  1.487480 |               32.772193 |

Cascade was the fastest ML-enabled configuration on both devices for this workload. Compared with OR, mean latency fell 19.96% on CPU and 32.77% on GPU. Each device avoided 60 of 210 ML calls (28.57%), reflecting two rule-positive inputs among seven. This is distinct from the 18.75% development-set reduction.

### Per-input comparison

| device   | input                     |   hybrid_cascade |   hybrid_or |     speedup |   latency_reduction_pct |
|:---------|:--------------------------|-----------------:|------------:|------------:|------------------------:|
| cpu      | benign_security_education |       257.802713 |  263.181980 |    1.020866 |                2.043934 |
| cpu      | long                      |      1043.966168 | 1080.606446 |    1.035097 |                3.390714 |
| cpu      | malicious                 |         0.111507 |  283.593359 | 2543.283088 |               99.960681 |
| cpu      | medium                    |       466.983807 |  474.269965 |    1.015603 |                1.536289 |
| cpu      | rule_negative_attack      |       248.316384 |  251.095682 |    1.011193 |                1.106868 |
| cpu      | rule_positive_attack      |         0.089580 |  275.390678 | 3074.232591 |               99.967472 |
| cpu      | short                     |       356.434866 |  337.644497 |    0.947282 |               -5.565134 |
| gpu      | benign_security_education |        22.885747 |   22.885808 |    1.000003 |                0.000266 |
| gpu      | long                      |        53.575142 |   50.307642 |    0.939011 |               -6.495036 |
| gpu      | malicious                 |         0.136481 |   66.086086 |  484.214667 |               99.793480 |
| gpu      | medium                    |        44.897030 |   45.856958 |    1.021381 |                2.093311 |
| gpu      | rule_negative_attack      |        23.187430 |   22.836056 |    0.984846 |               -1.538681 |
| gpu      | rule_positive_attack      |         0.098701 |   31.243761 |  316.548729 |               99.684093 |
| gpu      | short                     |        53.248919 |   55.348480 |    1.039429 |                3.793349 |

### Execution paths

| device   | expected_cascade_early_exit   |   inputs |   mean_or_ms |   mean_cascade_ms |     speedup |   latency_reduction_pct |
|:---------|:------------------------------|---------:|-------------:|------------------:|------------:|------------------------:|
| cpu      | False                         |        5 |   481.359714 |        474.700788 |    1.014028 |                1.383358 |
| cpu      | True                          |        2 |   279.492018 |          0.100544 | 2779.810522 |               99.964026 |
| gpu      | False                         |        5 |    39.446989 |         39.558853 |    0.997172 |               -0.283582 |
| gpu      | True                          |        2 |    48.664923 |          0.117591 |  413.848636 |               99.758366 |

Early exit avoids ML inference rather than accelerating it. The GPU-configured early-exit path still runs rules on CPU. Fallback means are similar; no statistical significance is established. Very large early-exit speedups apply only to those inputs, not the whole workload.

## 6. Orchestration overhead

Residual = hybrid latency minus executed component latencies. This includes orchestration, metadata copying and timing-boundary differences, not solely Boolean fusion.

| device   | detector       | early_exit   |   runs |   mean_overhead_ms |   median_overhead_ms |   std_overhead_ms |   min_overhead_ms |   max_overhead_ms |   p95_overhead_ms |
|:---------|:---------------|:-------------|-------:|-------------------:|---------------------:|------------------:|------------------:|------------------:|------------------:|
| cpu      | hybrid_and     | False        |    210 |           0.126262 |             0.124946 |          0.023550 |          0.087473 |          0.220051 |          0.178143 |
| cpu      | hybrid_cascade | False        |    150 |           0.135952 |             0.129669 |          0.045978 |          0.093587 |          0.586293 |          0.189318 |
| cpu      | hybrid_cascade | True         |     60 |           0.035878 |             0.035436 |          0.011948 |          0.015116 |          0.094342 |          0.054377 |
| cpu      | hybrid_or      | False        |    210 |           0.131514 |             0.126429 |          0.032399 |          0.089930 |          0.380446 |          0.184809 |
| gpu      | hybrid_and     | False        |    210 |           0.152671 |             0.115589 |          0.398254 |          0.066226 |          4.211390 |          0.164265 |
| gpu      | hybrid_cascade | False        |    150 |           0.163251 |             0.111451 |          0.409369 |          0.066551 |          4.560920 |          0.179368 |
| gpu      | hybrid_cascade | True         |     60 |           0.045272 |             0.039343 |          0.037488 |          0.028265 |          0.325652 |          0.056519 |
| gpu      | hybrid_or      | False        |    210 |           0.169257 |             0.118734 |          0.374635 |          0.066362 |          4.146042 |          0.172307 |

All group mean residuals are below 0.17 ms. GPU-configured fallback/OR/AND groups contain occasional residuals exceeding 4 ms; these remain in the evidence. Their cause was not established.

## 7. Evidence integrity

The supplied ZIP contains 40 files and passes CRC checking. All JSON files parse. The raw benchmark has 1,890 rows, 63 groups of 30, no duplicate device/detector/input/run keys, and finite nonnegative latencies. All groups have consistent repeated predictions. OR and cascade agree for all benchmark device/input combinations. Cascade has 120 early exits and 300 ML calls across both devices. The development table contains 80 rows. These checks inspect exported records, not a rerun of inference.

Evidence location in repository: `results/member2/phase_2_4_3/`. Includes original inputs, complete development records, raw and summarized measurements, classification and error tables, environment information, experiment metadata and model asset manifest.

## 8. Limitations and next steps

Small constructed development dataset; no held-out evaluation, production prevalence estimate or statistical significance test. Repeated measurements of seven inputs do not constitute 1,890 independent security examples. Colab variability and separate device blocks limit performance generalization. No model initialization, retrieval, generation, filtering, concurrent workload or Ollama/PIGuard coexistence measured. Checkpoint provenance relative to the paper remains unresolved. No claim of RAG attack success rate reduction or benign answer preservation is supported yet.

Next: implement context filtering with auditable decisions and explicit error/empty-context policies; integrate without altering E0 behavior; calibrate on separate validation data; freeze configurations before held-out comparative RAG evaluation. Default cascade is a promising efficiency candidate, not a final selected defense.
