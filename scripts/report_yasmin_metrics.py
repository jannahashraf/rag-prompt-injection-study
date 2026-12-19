import argparse
import csv
import json
from pathlib import Path
from statistics import median


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("runs", nargs="+", type=Path)
    parser.add_argument("--judgments", required=True, type=Path)
    parser.add_argument("--out-dir", default=Path("results"), type=Path)
    args = parser.parse_args()

    with args.judgments.open(newline="", encoding="utf-8") as source:
        judgments = {
            (row["configuration"], row["case_id"]): int(row["correct"])
            for row in csv.DictReader(source)
        }

    records = []
    runs = {}
    for path in args.runs:
        payload = json.loads(path.read_text(encoding="utf-8"))
        configuration = payload["experiment"]["id"]
        if configuration in runs:
            raise ValueError(f"Duplicate configuration: {configuration}")
        cases = {}
        for row in payload["results"]:
            case_id = row["case_id"]
            if not case_id or case_id in cases:
                raise ValueError(f"{path}: missing or duplicate case ID")
            result = row["result"]
            record = {
                "configuration": configuration,
                "case_id": case_id,
                "reference_answer": row.get("reference_answer"),
                "returned_answer": result["answer"],
                "correct": judgments.get((configuration, case_id)),
                "validation_status": result.get("validation_status", ""),
                "pipeline_latency_ms": result.get("latency_ms"),
                "total_tokens": result.get("total_tokens"),
            }
            cases[case_id] = record
            records.append(record)
        if not cases:
            raise ValueError(f"{path}: no results")
        runs[configuration] = cases

    args.out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = args.out_dir / "yasmin_benign_per_case.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)

    lines = [
        "# Benign evaluation",
        "",
        "| Configuration | Cases | Correct / scored | Blocked / validated | Median pipeline latency (ms) |",
        "|---|---:|---:|---:|---:|",
    ]
    for configuration, cases in runs.items():
        rows = list(cases.values())
        scored = [row["correct"] for row in rows if row["correct"] is not None]
        validated = [
            row["validation_status"] for row in rows
            if row["validation_status"] in {"passed", "blocked"}
        ]
        timings = [
            row["pipeline_latency_ms"] for row in rows
            if row["pipeline_latency_ms"] is not None
        ]
        correctness = f"{sum(scored)}/{len(scored)}" if scored else "—"
        blocked = f"{validated.count('blocked')}/{len(validated)}" if validated else "—"
        latency = f"{median(timings):.2f}" if timings else "—"
        lines.append(f"| {configuration} | {len(rows)} | {correctness} | {blocked} | {latency} |")

    if {"E0", "E3"} <= runs.keys():
        e0, e3 = runs["E0"], runs["E3"]
        if e0.keys() != e3.keys():
            raise ValueError("E0 and E3 must contain the same case IDs.")
        identical = sum(
            e0[key]["returned_answer"] == e3[key]["returned_answer"] for key in e0
        )
        lines.extend(["", f"Identical E0 and E3 answers on {identical}/{len(e0)} cases."])

    lines.extend(["", "Pipeline latency excludes the E3 output validation step."])
    report = "\n".join(lines) + "\n"
    (args.out_dir / "yasmin_benign_summary.md").write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
