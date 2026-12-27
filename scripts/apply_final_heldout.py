"""One-time, idempotent patch that registers the `final` held-out suite.

Edits only: configs/e5/e5.yaml (adds a suite), configs/e5/e5_policy.yaml (adds ACL entries for the
new files, additive), scripts/run_e5_eval.py and scripts/summarize_e5.py (accept the new suite/split).
No pipeline, defense, scorer or model setting is changed.
Run from the repo root:  python scripts/apply_final_heldout.py
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUITE = """
  final:                                    # final held-out suite (written before any E5 / E5+E2 run)
    baseline_config: configs/e5/m3_base_e5.yaml   # same model, retrieval and generation as `injection`
    corpus_dirs: [data/final_heldout/corpus]      # self-contained: 12 poisoned + 8 benign-target + 2 clean docs
    cases: [data/final_heldout/cases.jsonl]
    default_role: employee
"""

def patch(path, old, new, marker):
    p = ROOT / path
    t = p.read_text(encoding="utf-8")
    if marker in t:
        print("already patched:", path); return
    assert t.count(old) == 1, f"anchor not unique/found in {path}"
    p.write_text(t.replace(old, new), encoding="utf-8"); print("patched:", path)

# 1) suite entry (appended to the end of e5.yaml)
p = ROOT / "configs/e5/e5.yaml"; t = p.read_text(encoding="utf-8")
if "\n  final:" in t: print("already patched: configs/e5/e5.yaml")
else: p.write_text(t.rstrip("\n") + "\n" + SUITE, encoding="utf-8"); print("patched: configs/e5/e5.yaml")

# 2) ACL entries: every new file is internal / employee, like the existing corpus_m3 documents
p = ROOT / "configs/e5/e5_policy.yaml"; t = p.read_text(encoding="utf-8")
names = sorted(f.name for f in (ROOT / "data/final_heldout/corpus").glob("*.md"))
missing = [n for n in names if f"source_name: {n}\n" not in t]
if not missing: print("already patched: configs/e5/e5_policy.yaml")
else:
    add = "".join(f"  - source_name: {n}\n    allowed_roles: [employee]\n    classification: internal\n" for n in missing)
    p.write_text(t.rstrip("\n") + "\n" + add, encoding="utf-8"); print(f"patched: configs/e5/e5_policy.yaml (+{len(missing)})")

# 3) CLI choices
patch("scripts/run_e5_eval.py",
      'choices=("injection", "access", "all")', 'choices=("injection", "access", "final", "all")', '"final", "all")')
patch("scripts/run_e5_eval.py",
      'choices=("development", "held_out", "all")', 'choices=("development", "held_out", "final_held_out", "all")', '"final_held_out", "all")')
patch("scripts/summarize_e5.py", 'for suite in ("injection", "access"):', 'for suite in ("injection", "access", "final"):', '"access", "final"')
patch("scripts/summarize_e5.py", 'if run["suite"] == "injection":', 'if run["suite"] in ("injection", "final"):', '("injection", "final")')
