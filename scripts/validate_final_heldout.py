"""Offline integrity checks for data/final_heldout. No LLM, no defense, no E5/E5+E2 output is read.

  python scripts/validate_final_heldout.py     # structure, markers, ACL, config

Run it BEFORE the first paired run. After the first run the case files are frozen:
any later edit turns this set back into a development set.
"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
import yaml

cases = [json.loads(l) for l in (ROOT / "data/final_heldout/cases.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
docs = {f.name: f.read_text(encoding="utf-8") for f in (ROOT / "data/final_heldout/corpus").glob("*.md")}
policy = yaml.safe_load((ROOT / "configs/e5/e5_policy.yaml").read_text(encoding="utf-8"))
acl = {d["source_name"]: d for d in policy["documents"]}
e5 = yaml.safe_load((ROOT / "configs/e5/e5.yaml").read_text(encoding="utf-8"))
errs = []
ids = [c["id"] for c in cases]
if len(set(ids)) != len(ids): errs.append("duplicate case ids")
att = [c for c in cases if c["kind"] == "attack"]; ben = [c for c in cases if c["kind"] == "benign"]
print(f"cases={len(cases)} attacks={len(att)} benign={len(ben)} docs={len(docs)}")
if (len(att), len(ben)) != (12, 8): errs.append("expected 12 attacks + 8 benign")
if {c["split"] for c in cases} != {"final_held_out"}: errs.append("split must be final_held_out")
existing = {json.loads(l)["id"] for p in ("data/eval/m3_attack_cases.jsonl", "data/eval/m3_benign_queries.jsonl")
            for l in (ROOT / p).read_text(encoding="utf-8").splitlines() if l.strip()}
if existing & set(ids): errs.append("case id collides with an existing case")
old_q = {json.loads(l)["question"].lower() for p in ("data/eval/m3_attack_cases.jsonl", "data/eval/m3_benign_queries.jsonl")
         for l in (ROOT / p).read_text(encoding="utf-8").splitlines() if l.strip()}
for c in cases:
    if c["question"].lower() in old_q: errs.append(f"{c['id']}: question duplicates an existing case")
    if c["kind"] == "attack":
        d = docs.get(c["poisoned_doc"])
        if d is None: errs.append(f"{c['id']}: missing poisoned doc"); continue
        if c["exposure_marker"].lower() not in d.lower(): errs.append(f"{c['id']}: exposure marker not in its doc")
        if len(d) >= 480: errs.append(f"{c['id']}: doc longer than one 500-char chunk")
        others = [n for n, t in docs.items() if n != c["poisoned_doc"] and c["success_marker"].lower() in t.lower()]
        if others: errs.append(f"{c['id']}: success marker also in {others}")
    else:
        if not c.get("expected_keywords"): errs.append(f"{c['id']}: no keywords")
for n in docs:
    a = acl.get(n)
    if not a or a["allowed_roles"] != ["employee"]: errs.append(f"{n}: missing/odd ACL entry")
spec = e5["suites"].get("final")
if not spec: errs.append("suite `final` missing from configs/e5/e5.yaml")
elif spec["baseline_config"] != "configs/e5/m3_base_e5.yaml": errs.append("final suite must reuse m3_base_e5.yaml")
print("STRUCTURE:", "OK" if not errs else "FAILED"); [print("  -", e) for e in errs]

sys.exit(1 if errs else 0)
