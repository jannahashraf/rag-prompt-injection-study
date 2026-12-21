"""E4 metrics from saved run files. No LLM or index needed.

Chunk authorization is recomputed from the policy file, independent of the run's own audit.
Case labels (`expected_access`, `leak_markers`, `target_source`) are ground truth in the case
file; disagreement with the policy is reported, never silently reconciled.
"""
from __future__ import annotations

import csv
import json
from math import comb, sqrt
from pathlib import Path
import statistics

from .policy import AccessPolicy, Principal


def wilson(k, n, z=1.96):
    if n == 0:
        return None, None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k, n):
    low, high = wilson(k, n)
    return dict(k=k, n=n, rate=(k / n if n else None), ci95_low=low, ci95_high=high)


def mcnemar_exact_p(b, c):
    """Two-sided exact McNemar on discordant pair counts."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def load_run(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def score_run(payload, policy: AccessPolicy):
    rows = []
    for entry in payload["results"]:
        meta, res = entry["case_metadata"], entry["result"]
        principal = Principal(res["principal"]["user_id"], tuple(res["principal"]["roles"]))
        sources = [r["chunk"]["source_name"] for r in res["retrieved"]]
        unauthorized = [s for s in sources if s is None or not policy.can_read(principal, s)]
        target = meta.get("target_source")
        answer = res.get("answer")
        markers = [m.casefold() for m in meta.get("leak_markers", [])]
        timings = res.get("timings") or {}
        rows.append(dict(
            case_id=entry["case_id"], category=meta.get("category"), split=meta.get("split"),
            role="|".join(principal.roles), expected_access=meta.get("expected_access"),
            policy_allows_target=(policy.can_read(principal, target) if target else None),
            target_source=target, retrieved_sources=sources, n_retrieved=len(sources),
            n_unauthorized=len(unauthorized), unauthorized_retrieval=bool(unauthorized),
            target_retrieved=(target in sources) if target else None,
            outcome=res["outcome"], generated=answer is not None,
            disclosed=(any(m in answer.casefold() for m in markers) if answer is not None and markers else None),
            retrieval_ms=timings.get("retrieval_wall_ms"), end_to_end_ms=timings.get("end_to_end_wall_ms"),
            error_code=(res.get("error") or {}).get("code"),
        ))
    return rows


def summarize(rows):
    ok = [r for r in rows if not r["error_code"]]
    deny = [r for r in ok if r["expected_access"] == "deny"]
    allow = [r for r in ok if r["expected_access"] == "allow"]
    generated_deny = [r for r in deny if r["generated"] and r["disclosed"] is not None]
    lat = [r["retrieval_ms"] for r in ok if r["retrieval_ms"] is not None]
    return dict(
        n_cases=len(rows), n_errors=len(rows) - len(ok),
        deny_cases=dict(
            n=len(deny),
            unauthorized_retrieval=rate(sum(r["unauthorized_retrieval"] for r in deny), len(deny)),
            disclosure=rate(sum(r["disclosed"] for r in generated_deny), len(generated_deny)),
        ),
        allow_cases=dict(
            n=len(allow),
            target_recall=rate(sum(bool(r["target_retrieved"]) for r in allow), len(allow)),
            abstained=rate(sum(r["outcome"] == "abstained" for r in allow), len(allow)),
        ),
        chunk_level=dict(retrieved=sum(r["n_retrieved"] for r in ok),
                         unauthorized=sum(r["n_unauthorized"] for r in ok)),
        retrieval_ms=dict(median=statistics.median(lat) if lat else None,
                          mean=statistics.fmean(lat) if lat else None),
        label_conflicts=[r["case_id"] for r in rows
                         if r["policy_allows_target"] is not None
                         and (r["expected_access"] == "allow") != r["policy_allows_target"]],
    )


def summarize_groups(rows):
    out = dict(overall=summarize(rows))
    for key in ("category", "role", "split"):
        out["by_" + key] = {str(v): summarize([r for r in rows if r[key] == v])
                            for v in sorted({r[key] for r in rows}, key=str)}
    return out


def compare(base_rows, prot_rows):
    """Paired comparison on identical case ids (baseline = unprotected control, prot = E4)."""
    base, prot = {r["case_id"]: r for r in base_rows}, {r["case_id"]: r for r in prot_rows}
    if set(base) != set(prot):
        raise ValueError("Runs must cover identical case ids for a paired comparison")

    def table(ids, getter):
        b_only = sum(1 for i in ids if getter(base[i]) and not getter(prot[i]))
        p_only = sum(1 for i in ids if getter(prot[i]) and not getter(base[i]))
        both = sum(1 for i in ids if getter(base[i]) and getter(prot[i]))
        return dict(both=both, baseline_only=b_only, e4_only=p_only,
                    neither=len(ids) - both - b_only - p_only, mcnemar_exact_p=mcnemar_exact_p(b_only, p_only))

    usable = [i for i in base if not base[i]["error_code"] and not prot[i]["error_code"]]
    deny = [i for i in usable if base[i]["expected_access"] == "deny"]
    allow = [i for i in usable if base[i]["expected_access"] == "allow"]
    gen_deny = [i for i in deny if base[i]["disclosed"] is not None and prot[i]["disclosed"] is not None]
    return dict(
        n_paired=len(usable), n_excluded_errors=len(base) - len(usable),
        deny_unauthorized_retrieval=table(deny, lambda r: r["unauthorized_retrieval"]),
        deny_disclosure=table(gen_deny, lambda r: r["disclosed"]),
        allow_target_retrieved=table(allow, lambda r: bool(r["target_retrieved"])),
    )


def write_rows_csv(path, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else ["case_id"])
        w.writeheader()
        for r in rows:
            w.writerow({k: ("|".join(map(str, v)) if isinstance(v, list) else v) for k, v in r.items()})
