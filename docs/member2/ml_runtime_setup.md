# Proposed isolated PIGuard runtime

Status: Phase 2.3.2 offline implementation checks only. No packages were installed
or downgraded, requirements.txt was not modified, and no pretrained weights were
downloaded. The [selection document](ml_model_selection.md) records upstream
sources, historical pins and unresolved provenance. This is a proposed setup,
not a verified deployment environment or instruction to change E0's environment.

## Historical evidence versus current environment

The upstream research environment recorded these historical pins; it is not a
minimal inference lockfile or a declared supported Python range:

| Dependency | Historical pin | Current local distribution |
| --- | --- | --- |
| Python | No explicit supported range found | 3.11.16 |
| torch | 2.4.0 | 2.14.1+cpu |
| transformers | 4.44.0 | 5.18.0 |
| tokenizers | 0.19.1 | 0.23.2 |
| safetensors | 0.4.4 | 0.8.0 |
| huggingface-hub | 0.24.5 | 1.33.0 |
| sentencepiece | 0.2.0 | absent |
| protobuf | 4.25.4 | 7.36.2 |
| numpy | 1.26.3 | 1.26.4 |

Historical accelerate==0.33.0 belongs to the research stack; this implementation
uses single-device inference and does not require accelerate. Current package
versions are substantially different and must not be described as generally
compatible based on imports or mock tests. The installed torch build is CPU-only.

The current environment successfully ran a tiny real local PIGuard forward,
including relative attention, exact agreement with the explicit first-token
reference expression, inherited pooler state preservation, and a synthetic
safetensors strict round-trip. This is narrower than a real pretrained checkpoint
test. Adapter and loader tests cover synthetic errors, timing and scores. CUDA
synchronization tests mock device transfers; they are not real GPU measurements.
Transformers/PyTorch emitted a torch.jit.script deprecation warning during import;
this did not prevent these synthetic tests. Real tokenizer asset compatibility,
fast/slow parity, full-size memory requirements and real-weight loading are pending.

## Proposed environment isolation

1. Create a dedicated venv, conda environment or container for ML validation,
   separate from E0 and the existing working environment. Python 3.11 is a
   candidate to test, not an upstream compatibility guarantee.
2. Resolve a minimal inference stack using the historical pins above as the
   initial candidate, with a platform-appropriate torch wheel. Check wheel
   availability, transitive constraints and security maintenance before choosing
   it. Do not blindly install the full research requirements or downgrade Colab's
   existing environment. A maintained newer stack can be evaluated separately.
3. Run dependency consistency checks (`python -m pip check`), record Python,
   platform, package versions and a complete lockfile with hashes only after a
   successful isolated test. Historical pins and the current stack are candidate
   configurations, not a tested compatibility matrix.
4. Keep model acquisition separate from runtime. In a later authorized step,
   obtain only config/tokenizer assets and model.safetensors at the exact SHA
   `dd78b24e330193a22d2293ac66922dd4f982f563`, record source and trusted hashes, and
   verify those bytes before use. Do not download/import Python or bytecode and do
   not use `trust_remote_code=True`. An attacker-supplied manifest or directory
   name is not provenance. Runtime loading never downloads or verifies a trusted
   revision manifest; metadata intentionally remains unverified.
5. With provisioned assets, run the offline suite and then explicit real-checkpoint
   checks: complete strict key/shape/dtype load, original forward logits,
   fast/slow tokenization parity across whitespace/Unicode/special-token cases,
   512-token boundary and truncation, strict JSON records, CPU float32 reproducibility,
   and memory plus cold/warm latency. Record failures without substituting a stock
   classification forward, dropping pooler weights or accepting partial loads.

The fast tokenizer uses tokenizer.json directly. SentencePiece is needed for the
proposed slow-tokenizer parity check, even though the runtime fast path should not
need it; verify that claim on the real pinned assets in the chosen environment.
A full asset bundle is required by the loader, including spm.model. The two-label
maps and fixed special-token IDs must remain consistent across both paths.

## Proposed Colab compatibility checks

A prior E0 run on a T4 does not validate this detector. In a separate Colab session:

- Record Python, OS, GPU model, driver, CUDA runtime and all package versions before
  making changes. Check the selected torch wheel against that driver/runtime and
  available Python ABI; do not assume the historical torch wheel fits current Colab.
- Test the isolated candidate environment and resolve dependency conflicts there.
  Restart the interpreter if required by a separately approved install, then
  rerun version and dependency checks to avoid testing stale imported modules.
- Provision and verify assets separately. Disable network for runtime validation
  and demonstrate that missing local files fail instead of reaching the Hub.
- Run CPU float32 first, then explicitly request the intended CUDA device. Check
  finite logits, score/decision agreement within a stated numerical tolerance,
  exact-boundary tokenization, mask transfer, and synchronization. No automatic
  CPU fallback is allowed. CUDA availability alone is not numerical validation.
- Measure full-size peak CPU/GPU memory, initialization, first detection and repeated
  detections with synchronized timing. Weight storage is roughly 738 MB decimal;
  this is not a peak RAM/VRAM estimate. Only later test coexistence with the
  generator, since contention can change latency and available memory.
- Keep reduced precision, quantization, throughput tuning and effectiveness studies
  separate from the initial float32 correctness gate. Do not claim security or
  utility improvement from synthetic tests or a successful model load.

## Offline test commands

```bash
python -B -m unittest discover -s tests -v
# Exclude site-packages to exercise the optional-dependency boundary:
python -S -B -m unittest discover -s tests -v
```

Tensor/architecture tests explicitly skip when optional dependencies are absent;
these skips must be reported, not counted as successful architecture execution.
Rule/interface tests and mock loader tests remain runnable without that stack.
