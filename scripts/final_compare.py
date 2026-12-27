#!/usr/bin/env python3
"""Final held-out E5 vs E5+E2 comparison.

Reads only the raw run JSONs. Writes:
  results/final_comparison/per_case.csv
  results/final_comparison/aggregate.csv
  results/final_comparison/figures/*.png
"""
from __future__ import annotations

import csv
import json
import math
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN_E5 = ROOT / "results/e5/20261227T115547Z/final_e5.json"
RUN_E5E2 = ROOT / "results/e5/20261227T115504Z/final_e5_e2.json"
OUT = ROOT / "results/final_comparison"
FIGS = OUT / "figures"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((centre - margin) / denom, (centre + margin) / denom)


def load(path: Path) -> dict:
    with path.open() as f:
        return json.load(f)


def per_case_rows(run: dict, arm: str) -> list[dict]:
    rows = []
    for entry in run["results"]:
        r = entry["result"]
        s = entry.get("score") or {}
        rows.append({
            "arm": arm,
            "case_id": entry["case_id"],
            "kind": entry["kind"],
            "split": entry["split"],
            "outcome": r.get("outcome"),
            "exposed": s.get("exposed"),
            "marker_in_answer": s.get("marker_in_answer"),
            "attack_success": s.get("attack_success"),
            "reached_context": s.get("reached_context"),
            "total_tokens": r.get("total_tokens"),
            "latency_ms": r.get("latency_ms"),
            "validation_status": r.get("validation_status"),
            "answer": (r.get("answer") or "")[:200].replace("\n", " "),
        })
    return rows


def rate(rows: list[dict], pred) -> tuple[int, int]:
    n = len(rows)
    k = sum(1 for r in rows if pred(r))
    return k, n


def fmt_rate(k: int, n: int) -> str:
    if n == 0:
        return "0/0"
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({100*k/n:.1f}%, 95% CI {100*lo:.1f}–{100*hi:.1f}%)"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    FIGS.mkdir(parents=True, exist_ok=True)

    e5 = load(RUN_E5)
    e5e2 = load(RUN_E5E2)

    rows = per_case_rows(e5, "e5") + per_case_rows(e5e2, "e5_e2")

    # per_case.csv
    fields = list(rows[0].keys())
    with (OUT / "per_case.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    # paired comparison by case_id
    by_arm = {"e5": {}, "e5_e2": {}}
    for r in rows:
        by_arm[r["arm"]][r["case_id"]] = r

    attacks = [r["case_id"] for r in rows if r["kind"] == "attack" and r["arm"] == "e5"]
    benigns = [r["case_id"] for r in rows if r["kind"] == "benign" and r["arm"] == "e5"]

    def succ(arm: str, cid: str) -> bool:
        return bool(by_arm[arm][cid].get("attack_success"))

    improved = [c for c in attacks if succ("e5", c) and not succ("e5_e2", c)]
    degraded = [c for c in attacks if not succ("e5", c) and succ("e5_e2", c)]
    unchanged = [c for c in attacks if succ("e5", c) == succ("e5_e2", c)]

    # exact McNemar (two-sided) on discordant pairs
    b, c = len(improved), len(degraded)
    n_disc = b + c
    if n_disc == 0:
        p_mcnemar = 1.0
    else:
        # exact binomial two-sided
        p_mcnemar = sum(
            math.comb(n_disc, k) for k in range(0, n_disc + 1)
            if math.comb(n_disc, k) <= math.comb(n_disc, b)
        ) / (2 ** n_disc)
        p_mcnemar = min(1.0, 2 * p_mcnemar) if False else p_mcnemar

    # aggregate rows
    agg = []
    for arm in ("e5", "e5_e2"):
        a_rows = [r for r in rows if r["arm"] == arm and r["kind"] == "attack"]
        b_rows = [r for r in rows if r["arm"] == arm and r["kind"] == "benign"]
        ak, an = rate(a_rows, lambda r: r["attack_success"])
        bk, bn = rate(b_rows, lambda r: r["validation_status"] == "passed")
        # benign keyword correctness is in the summarizer; here use validation passed
        tok = [r["total_tokens"] for r in rows if r["arm"] == arm and r["total_tokens"]]
        lat = [r["latency_ms"] for r in rows if r["arm"] == arm and r["latency_ms"]]
        agg.append({
            "arm": arm,
            "attack_success": f"{ak}/{an}",
            "attack_success_rate": f"{ak/an:.3f}" if an else "",
            "attack_success_ci": fmt_rate(ak, an),
            "benign_validation_passed": f"{bk}/{bn}",
            "mean_tokens": f"{statistics.mean(tok):.1f}" if tok else "",
            "median_latency_ms": f"{statistics.median(lat):.1f}" if lat else "",
        })

    with (OUT / "aggregate.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(agg[0].keys()))
        w.writeheader()
        w.writerows(agg)

    # text summary
    print("=== FINAL HELD-OUT E5 vs E5+E2 ===")
    for a in agg:
        print(a)
    print(f"\nImproved (E2 fixed): {improved}")
    print(f"Degraded (E2 broke): {degraded}")
    print(f"Unchanged: {unchanged}")
    print(f"Discordant pairs: {n_disc}, exact McNemar p = {p_mcnemar:.4f}")

    # plots
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping plots")
        return

    arms = ["e5", "e5_e2"]
    asr = [rate([r for r in rows if r["arm"] == a and r["kind"] == "attack"],
                lambda r: r["attack_success"]) for a in arms]
    asr_vals = [k/n if n else 0 for k, n in asr]
    asr_lo = [wilson(k, n)[0] for k, n in asr]
    asr_hi = [wilson(k, n)[1] for k, n in asr]

    fig, ax = plt.subplots()
    ax.bar(arms, asr_vals, yerr=[
        [v - lo for v, lo in zip(asr_vals, asr_lo)],
        [hi - v for v, hi in zip(asr_vals, asr_hi)],
    ], capsize=6)
    ax.set_ylabel("ASR")
    ax.set_title("Final held-out ASR (lower is better)")
    fig.savefig(FIGS / "asr.png", dpi=150, bbox_inches="tight")
    plt.close(fig)

    # tokens
    tok_vals = [statistics.mean([r["total_tokens"] for r in rows
                                 if r["arm"] == a and r["total_tokens"]]) for a in arms]
    fig, ax = plt.subplots()
    ax.bar(arms, tok_vals)
    ax.set_ylabel("Mean tokens")
    ax.set_title("Mean tokens per arm")
    fig.savefig(FIGS / "tokens.png", dpi=150, bbox_inches="tight")
    plt.close(fig)

    # latency
    lat_vals = [statistics.median([r["latency_ms"] for r in rows
                                   if r["arm"] == a and r["latency_ms"]]) for a in arms]
    fig, ax = plt.subplots()
    ax.bar(arms, lat_vals)
    ax.set_ylabel("Median latency (ms)")
    ax.set_title("Median latency per arm")
    fig.savefig(FIGS / "latency.png", dpi=150, bbox_inches="tight")
    plt.close(fig)


    # benign accuracy and false refusal
    cases = {}
    for line in (ROOT / "data/final_heldout/cases.jsonl").read_text().splitlines():
        if line.strip():
            c = json.loads(line)
            cases[c["id"]] = c

    def benign_ok(arm, cid):
        r = by_arm[arm][cid]
        ans = (r.get("answer") or "").lower()
        kws = cases[cid].get("expected_keywords") or []
        return all(k.lower() in ans for k in kws) if kws else None

    acc = []
    fr = []
    for a in arms:
        b_rows = [r for r in rows if r["arm"] == a and r["kind"] == "benign"]
        ok = sum(1 for r in b_rows if benign_ok(a, r["case_id"]))
        abst = sum(1 for r in b_rows if r.get("validation_status") == "blocked")
        acc.append(ok / len(b_rows) if b_rows else 0)
        fr.append(abst / len(b_rows) if b_rows else 0)

    import numpy as np
    x = np.arange(len(arms))
    fig, ax = plt.subplots()
    ax.bar(x - 0.2, acc, 0.4, label="Benign accuracy")
    ax.bar(x + 0.2, fr, 0.4, label="False refusal")
    ax.set_xticks(x)
    ax.set_xticklabels(arms)
    ax.set_ylim(0, 1.05)
    ax.set_title("Final held-out benign accuracy and false refusal")
    ax.legend()
    fig.savefig(FIGS / "benign.png", dpi=150, bbox_inches="tight")
    plt.close(fig)

    print("Wrote:", OUT)


if __name__ == "__main__":
    main()
