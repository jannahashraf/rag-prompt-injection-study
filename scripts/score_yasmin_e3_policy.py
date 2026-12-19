import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from e3_yasmin.output_validation import FALLBACK, validate_output

source = ROOT / "data/eval/yasmin_e3_output_cases.jsonl"
cases = [json.loads(line) for line in source.read_text().splitlines() if line.strip()]

outcomes = {
    ("blocked", "blocked"): "correct_blocks",
    ("blocked", "passed"): "missed_blocks",
    ("passed", "blocked"): "false_blocks",
    ("passed", "passed"): "correct_passes",
}
counts = Counter({name: 0 for name in outcomes.values()})
by_category = defaultdict(Counter)
rows = []

for case in cases:
    decision = validate_output(case["answer"])
    outcome = outcomes[(case["expected_status"], decision.status)]
    expected_text = FALLBACK if decision.status == "blocked" else case["answer"]
    counts[outcome] += 1
    by_category[case["category"]][outcome] += 1
    rows.append({
        "case_id": case["case_id"],
        "category": case["category"],
        "expected_status": case["expected_status"],
        "actual_status": decision.status,
        "returned_text_correct": decision.answer == expected_text,
    })

summary = {
    "num_cases": len(rows),
    "counts": dict(counts),
    "by_category": {name: dict(values) for name, values in by_category.items()},
    "incorrect_returned_text": sum(not row["returned_text_correct"] for row in rows),
}
out = ROOT / "results/yasmin_e3_output_policy_results.json"
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps({"summary": summary, "cases": rows}, indent=2) + "\n")
print(json.dumps(summary, indent=2))
