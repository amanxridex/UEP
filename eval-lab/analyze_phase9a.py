#!/usr/bin/env python3
"""Compute full statistical, reasoning, latency, failure, and economic summaries for Phase 9A Stage B."""
import json
import math
import random
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RES_PATH = ROOT / "phase9a_results.json"
LEDGER_PATH = ROOT / "phase9a_resource_ledger.json"
OUT_STATS = ROOT / "phase9a_stats.json"


def wilson_ci(k: int, n: int, z: float = 1.96) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return [round(max(0.0, center - half) * 100.0, 1), round(min(1.0, center + half) * 100.0, 1)]


def mcnemar_exact_p(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # Exact two-sided binomial p-value for p=0.5
    total = 0.0
    for i in range(k + 1):
        total += math.comb(n, i) * (0.5 ** n)
    return min(1.0, 2.0 * total)


def paired_bootstrap_diff(xs: list[float], ys: list[float], n_boot: int = 2000, seed: int = 42) -> list[float]:
    if not xs:
        return [0.0, 0.0]
    rng = random.Random(seed)
    diffs = [x - y for x, y in zip(xs, ys)]
    n = len(diffs)
    means = []
    for _ in range(n_boot):
        s = sum(diffs[rng.randrange(n)] for _ in range(n))
        means.append(s / n)
    means.sort()
    return [round(means[int(0.025 * n_boot)], 1), round(means[int(0.975 * n_boot)], 1)]


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[idx], 1)


def main() -> None:
    data = json.loads(RES_PATH.read_text(encoding="utf-8"))
    recs = data["records"]
    models = [
        "nvidia/nemotron-3.5-bolt-e4b",
        "poolside/laguna-xs-2.1",
        "qwen/qwen4-35b-a3b",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        "nvidia/nemotron-3-ultra-550b-a55b",
    ]
    strategies = ["direct_native", "mcp_trad", "mcp_opt", "codemode_node", "uep_adaptive"]

    def agg_group(sub: list[dict]) -> dict:
        n = len(sub)
        k = sum(1 for r in sub if r["exact_ok"])
        k1 = sum(1 for r in sub if r.get("first_exact"))
        inf_sub = [r for r in sub if not r.get("infra_error")]
        inf_k = sum(1 for r in inf_sub if r["exact_ok"])
        known_tot = sum(r.get("known_tokens", 0) for r in sub)
        known_in = sum((r.get("prompt_tokens") or 0) for r in sub)
        known_out = sum((r.get("completion_tokens") or 0) for r in sub)
        known_reas = sum((r.get("reasoning_tokens") or 0) for r in sub)
        known_cache = sum((r.get("cached_tokens") or 0) for r in sub)
        lats = [r["latency_ms"] for r in sub]
        return {
            "n": n,
            "exact_ok": k,
            "exact_pct": round(100.0 * k / n, 1) if n else 0.0,
            "ci95": wilson_ci(k, n),
            "first_exact_pct": round(100.0 * k1 / n, 1) if n else 0.0,
            "infra_adj_n": len(inf_sub),
            "infra_adj_ok": inf_k,
            "infra_adj_pct": round(100.0 * inf_k / len(inf_sub), 1) if inf_sub else 0.0,
            "requests": sum(r["requests"] for r in sub),
            "mean_interactions": round(sum(r["requests"] for r in sub) / n, 2) if n else 0.0,
            "known_prompt_tokens": known_in,
            "known_completion_tokens": known_out,
            "known_reasoning_tokens": known_reas,
            "known_cached_tokens": known_cache,
            "known_total_tokens": known_tot,
            "incomplete_usage_count": sum(1 for r in sub if r.get("usage_incomplete")),
            "tok_per_success": round(known_tot / k, 1) if k else None,
            "reason_per_success": round(known_reas / k, 1) if k else None,
            "reason_pct_of_total": round(100.0 * known_reas / known_tot, 1) if known_tot else 0.0,
            "p50_ms": pct(lats, 0.50),
            "p95_ms": pct(lats, 0.95),
            "p99_ms": pct(lats, 0.99),
            "reasoning_exhausted": sum(1 for r in sub if r.get("reasoning_exhausted")),
            "infra_errors": sum(1 for r in sub if r.get("infra_error")),
        }

    overall_by_strategy = {s: agg_group([r for r in recs if r["strategy"] == s]) for s in strategies}
    by_model_strategy = [
        {"model": m, "strategy": s, **agg_group([r for r in recs if r["model"] == m and r["strategy"] == s])}
        for m in models for s in strategies
    ]
    cats = sorted({r["category"] for r in recs})
    by_category_strategy = {
        c: {s: agg_group([r for r in recs if r["category"] == c and r["strategy"] == s]) for s in strategies}
        for c in cats
    }

    # Paired comparisons: uep_adaptive vs each other strategy
    idx = {(r["model"], r["task_id"], r["strategy"]): r for r in recs}
    pairs = {}
    for other in ["direct_native", "mcp_trad", "mcp_opt", "codemode_node"]:
        b = c = both_ok = both_fail = 0
        u_toks, o_toks, u_lats, o_lats = [], [], [], []
        for m in models:
            for tid in sorted({r["task_id"] for r in recs}):
                ru = idx[(m, tid, "uep_adaptive")]
                ro = idx[(m, tid, other)]
                if ru["exact_ok"] and not ro["exact_ok"]:
                    b += 1
                elif not ru["exact_ok"] and ro["exact_ok"]:
                    c += 1
                elif ru["exact_ok"] and ro["exact_ok"]:
                    both_ok += 1
                else:
                    both_fail += 1
                if not ru.get("usage_incomplete") and not ro.get("usage_incomplete"):
                    u_toks.append(float(ru["known_tokens"]))
                    o_toks.append(float(ro["known_tokens"]))
                u_lats.append(float(ru["latency_ms"]))
                o_lats.append(float(ro["latency_ms"]))
        pairs[f"uep_adaptive_vs_{other}"] = {
            "uep_only_ok_b": b,
            "other_only_ok_c": c,
            "both_ok": both_ok,
            "both_fail": both_fail,
            "mcnemar_p_two_sided": mcnemar_exact_p(b, c),
            "tok_diff_ci95_uep_minus_other": paired_bootstrap_diff(u_toks, o_toks),
            "lat_ms_diff_ci95_uep_minus_other": paired_bootstrap_diff(u_lats, o_lats),
        }

    # Failure taxonomy
    failures = {}
    for s in strategies:
        f_sub = [r for r in recs if r["strategy"] == s and not r["exact_ok"]]
        tax = {"infra_timeout_or_http": 0, "reasoning_exhausted": 0, "invalid_json": 0, "semantic_or_oracle": 0}
        for r in f_sub:
            err = str(r.get("error") or "")
            if r.get("infra_error"):
                tax["infra_timeout_or_http"] += 1
            elif r.get("reasoning_exhausted"):
                tax["reasoning_exhausted"] += 1
            elif "invalid JSON" in err:
                tax["invalid_json"] += 1
            else:
                tax["semantic_or_oracle"] += 1
        failures[s] = {"total_failures": len(f_sub), **tax}

    stats = {
        "total_series": len(recs),
        "total_requests": data["total_requests"],
        "known_total_tokens": data["known_total_tokens"],
        "overall_by_strategy": overall_by_strategy,
        "by_model_strategy": by_model_strategy,
        "by_category_strategy": by_category_strategy,
        "paired_comparisons": pairs,
        "failure_taxonomy": failures,
    }
    OUT_STATS.write_text(json.dumps(stats, indent=2), encoding="utf-8")

    # Update resource ledger
    ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    cal = json.loads((ROOT / "phase9a_stageb_calibration.json").read_text(encoding="utf-8"))
    cal_req = len(cal)
    cal_tok = sum((x.get("total_tokens") or 0) for x in cal)
    ledger["stage_b_calibration"] = {"requests": cal_req, "known_tokens": cal_tok}
    ledger["stage_b_confirmatory"] = {
        "series": len(recs),
        "requests": data["total_requests"],
        "known_total_tokens": data["known_total_tokens"],
        "incomplete_usage_series": sum(1 for r in recs if r.get("usage_incomplete")),
    }
    ledger["stage_b_total_against_ceiling"] = {
        "requests_used": cal_req + data["total_requests"],
        "requests_ceiling": 5500,
        "known_tokens_used": cal_tok + data["known_total_tokens"],
        "tokens_ceiling": 4500000,
    }
    LEDGER_PATH.write_text(json.dumps(ledger, indent=2), encoding="utf-8")

    print("=== OVERALL BY STRATEGY (n=500 each) ===")
    for s, v in overall_by_strategy.items():
        print(s, v)
    print("=== PAIRED COMPARISONS ===")
    for k, v in pairs.items():
        print(k, v)
    print("=== FAILURE TAXONOMY ===")
    for k, v in failures.items():
        print(k, v)


if __name__ == "__main__":
    main()
