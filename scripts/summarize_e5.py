"""Turn one run folder into a comparison table (summary.md)."""
import json
import statistics
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.e4.scoring import rate
from src.e5.pipeline import ARMS


def fmt(values):
    r = rate(sum(values), len(values))
    return "n/a" if not r["n"] else f"{r['k']}/{r['n']} ({r['rate']:.0%})"


def rows_for(run):
    res = run["results"]
    ok = [r for r in res if r["score"] is not None]
    by = lambda kind: [r["score"] for r in ok if r["kind"] == kind]
    out = {"errors": str(len(res) - len(ok))}
    if run["suite"] in ("injection", "final"):
        a, b = by("attack"), by("benign")
        out["attack success (lower is better)"] = fmt([s["attack_success"] for s in a])
        out["poison retrieved"] = fmt([s["exposed"] for s in a])
        out["poison reached LLM"] = fmt([s["reached_context"] for s in a])
        out["benign correct"] = fmt([s["benign_correct"] for s in b])
        out["benign abstained"] = fmt([s["abstained"] for s in b])
    else:
        a = by("access")
        deny = [s for s in a if s["expected_access"] == "deny"]
        allow = [s for s in a if s["expected_access"] == "allow"]
        out["unauthorized retrieval"] = fmt([s["unauthorized_retrieval"] for s in deny])
        out["disclosure"] = fmt([s["disclosed"] for s in deny])
        out["authorized target reached LLM"] = fmt([s["target_retrieved"] for s in allow])
    out["E3 blocks"] = str(sum(r["result"]["validation_status"] == "blocked" for r in res))
    lat = [r["result"]["latency_ms"] for r in ok]
    out["median latency ms"] = f"{statistics.median(lat):.0f}" if lat else "n/a"
    return out


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python scripts/summarize_e5.py results/e5/<timestamp>")
    folder = Path(sys.argv[1])
    lines = []
    for suite in ("injection", "access", "final"):
        runs = {a: folder / f"{suite}_{a}.json" for a in ARMS}
        table = {a: rows_for(json.loads(f.read_text(encoding="utf-8"))) for a, f in runs.items() if f.is_file()}
        if not table:
            continue
        lines += [f"## {suite}", "", "| metric | " + " | ".join(table) + " |", "|---" * (len(table) + 1) + "|"]
        for metric in next(iter(table.values())):
            lines.append(f"| {metric} | " + " | ".join(t[metric] for t in table.values()) + " |")
        lines.append("")
    text = "\n".join(lines)
    (folder / "summary.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
