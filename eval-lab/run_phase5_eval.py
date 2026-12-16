#!/usr/bin/env python3
"""Phase 5F Offline & Economic AI Evaluation Runner (`eval-lab/run_phase5_eval.py`).

Evaluates strictly with zero external API keys required:
  1. Exact local HuggingFace tokenizers (`local_files_only=True`) over the 104 fresh Phase 5
     held-out tasks across 9 protocol representations (including `uep_vnext` and `uep_pattern_warm`).
  2. Full statistical & reasoning-token breakdown + 95% bootstrap CIs + Cost-Per-Successful-Task
     economic model over the preserved 720 Phase 4 NVIDIA NIM records (`eval-lab/nvidia_results.json`).
  3. Checks `NVIDIA_API_KEY` availability without ever falling back to any previously exposed key.
"""

import json
import os
import random
import statistics
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent

PROTOCOL_OVERHEAD_TEXT = {
    "mcp_trad": 964,      # Measured mean Traditional MCP schema+system prompt overhead
    "mcp_opt": 298,       # Measured Optimised MCP projected tool overhead
    "codemode": 225,      # Code Mode search()+execute() header
    "uep_v01": 365,       # UEP v0.1 signatures + examples
    "semantic_ir": 360,   # Semantic IR JSON schema
    "uep_asg": 378,       # UEP-ASG 0.4 grammar header
    "uep_vnext": 245,     # Compact vNext header (`query`, `ref_agg`, `join_agg`, `if`, `pattern`)
    "uep_pattern_warm": 42,   # Warm session pattern ID reference header (`@use(id, params)`)
    "uep_vnext_constrained": 245,
}

# Illustrative transparent public inference pricing tiers ($ per 1M tokens)
# Applied strictly uniformly across protocols for identical models (`reasoning_tokens` billed as output tokens).
MODEL_PRICING_USD_PER_M = {
    "poolside/laguna-xs-2.1": (0.10, 0.25),
    "qwen/qwen4-35b-a3b": (0.30, 0.90),
    "nvidia/nemotron-3.5-lightning-30b-a3b": (0.30, 0.90),
    "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": (0.30, 0.90),
    "nvidia/nemotron-3-ultra-550b-a55b": (1.50, 4.50),
}


def load_cached_tokenizers() -> dict:
    toks = {}
    try:
        from transformers import AutoTokenizer
        for name in ("Qwen/Qwen2.5-0.5B-Instruct", "HuggingFaceTB/SmolLM2-135M-Instruct"):
            try:
                toks[name] = AutoTokenizer.from_pretrained(name, local_files_only=True)
            except Exception:
                pass
    except Exception:
        pass
    return toks


def bootstrap_ci_pct(flags: list[int], n_boot: int = 1000, seed: int = 42) -> tuple[float, float, float]:
    rng = random.Random(seed)
    n = len(flags)
    mean = 100.0 * sum(flags) / max(1, n)
    samples = []
    for _ in range(n_boot):
        draw = [flags[rng.randrange(n)] for _ in range(n)]
        samples.append(100.0 * sum(draw) / max(1, n))
    samples.sort()
    return round(mean, 1), round(samples[int(0.025 * n_boot)], 1), round(samples[int(0.975 * n_boot)], 1)


def find_uep_cli() -> str | None:
    for prof in ("release", "debug"):
        cand = REPO / "target" / prof / ("uep-cli.exe" if os.name == "nt" else "uep-cli")
        if cand.exists():
            return str(cand)
    return None


def main() -> None:
    p5_tasks = json.loads((ROOT / "phase5_tasks.json").read_text(encoding="utf-8"))["tasks"]
    toks = load_cached_tokenizers()

    # 1. Exact Tokenizer Measurement over all 104 Fresh Held-Out Phase 5 Tasks
    tok_results = {}
    for tname, tok in toks.items():
        by_proto = {}
        for proto in (
            "mcp_trad",
            "mcp_opt",
            "codemode",
            "uep_v01",
            "semantic_ir",
            "uep_asg",
            "uep_vnext",
            "uep_pattern_warm",
        ):
            payload_lens = []
            for t in p5_tasks:
                if proto == "mcp_trad":
                    s = json.dumps(t["mcp_trad_call"])
                elif proto == "mcp_opt":
                    s = json.dumps(t["mcp_opt_call"])
                elif proto == "codemode":
                    s = t["codemode_js"]
                elif proto == "uep_v01":
                    s = t["uep_v01"]
                elif proto == "semantic_ir":
                    s = json.dumps(t["semantic_ir"])
                elif proto == "uep_asg":
                    s = t["uep_asg"]
                elif proto == "uep_vnext":
                    s = json.dumps(t["vnext_json"])
                else:
                    s = json.dumps(t["pattern_call"])
                payload_lens.append(len(tok.encode(s)))
            by_proto[proto] = {
                "mean_payload_tokens": round(sum(payload_lens) / len(payload_lens), 2),
                "min_payload_tokens": min(payload_lens),
                "max_payload_tokens": max(payload_lens),
                "est_total_prompt_plus_out_tokens": round(
                    PROTOCOL_OVERHEAD_TEXT[proto] + sum(payload_lens) / len(payload_lens), 1
                ),
            }
        tok_results[tname] = by_proto

    # 2. Ground-truth execution verification of all 104 Phase 5 held-out scripts via real uep-cli
    cli = find_uep_cli()
    cli_ok = 0
    cli_checked = 0
    if cli:
        for t in p5_tasks:
            cli_checked += 1
            sub = "eval-intent"
            cmd = [cli, sub] + (["--readonly"] if t["readonly"] else []) + [t["uep_asg"]]
            p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO))
            out = (p.stdout + "\n" + p.stderr)
            if t["expected_ok"]:
                if p.returncode == 0 and all(s in out for s in t["oracle_contains"]):
                    cli_ok += 1
            else:
                if p.returncode != 0 and t["expected_code"] in out:
                    cli_ok += 1

    # 3. Reasoning-Token Tax, Paired Bootstrap CIs, and Economic Cost-Per-Successful-Task on 720 Phase 4 NIM records
    nim_path = ROOT / "nvidia_results.json"
    nim = json.loads(nim_path.read_text(encoding="utf-8"))
    records = nim["records"]

    economic_rows = []
    reasoning_by_proto = {}
    reasoning_by_category = {}

    groups = {}
    for r in records:
        k = (r["model"], r["protocol"], bool(r.get("constrained", False)))
        groups.setdefault(k, []).append(r)

        p_key = f"{r['protocol']}{'::constrained' if r.get('constrained') else ''}"
        reasoning_by_proto.setdefault(p_key, []).append(r["reasoning_tokens"])
        reasoning_by_category.setdefault(r["category"], []).append(r["reasoning_tokens"])

    for (m, p, c), items in sorted(groups.items()):
        in_p, out_p = MODEL_PRICING_USD_PER_M[m]
        tot_in = sum(x["prompt_tokens"] for x in items)
        tot_out = sum(x["completion_tokens"] for x in items)  # includes reasoning_tokens in OpenAI/NIM usage accounting
        tot_reason = sum(x["reasoning_tokens"] for x in items)
        succ_cnt = sum(1 for x in items if x["exact_ok"])
        total_usd = (tot_in * in_p + tot_out * out_p) / 1_000_000.0
        usd_per_success = (total_usd / succ_cnt) if succ_cnt > 0 else None
        mean_pct, ci_lo, ci_hi = bootstrap_ci_pct([1 if x["exact_ok"] else 0 for x in items])
        economic_rows.append({
            "model": m,
            "protocol": f"{p}{'::constrained' if c else ''}",
            "n": len(items),
            "successes": succ_cnt,
            "exact_pct": mean_pct,
            "ci95_low": ci_lo,
            "ci95_high": ci_hi,
            "mean_reasoning_tokens": round(tot_reason / len(items), 1),
            "total_usd_all_attempts": round(total_usd, 6),
            "usd_per_1k_successes": round(usd_per_success * 1000.0, 4) if usd_per_success is not None else None,
        })

    reasoning_proto_summary = {
        k: {
            "mean_reasoning_tokens": round(sum(v) / len(v), 1),
            "median_reasoning_tokens": round(statistics.median(v), 1),
            "p95_reasoning_tokens": sorted(v)[min(len(v) - 1, int(0.95 * len(v)))],
        }
        for k, v in sorted(reasoning_by_proto.items())
    }
    reasoning_cat_summary = {
        k: {
            "mean_reasoning_tokens": round(sum(v) / len(v), 1),
            "median_reasoning_tokens": round(statistics.median(v), 1),
        }
        for k, v in sorted(reasoning_by_category.items())
    }

    report = {
        "phase5_heldout_tasks_count": len(p5_tasks),
        "phase5_cli_asg_ground_truth_passed": f"{cli_ok}/{cli_checked}",
        "fresh_nvidia_live_status": (
            "READY_KEY_PRESENT"
            if os.environ.get("NVIDIA_API_KEY")
            else "BLOCKED_NO_REPLACEMENT_KEY (previously shared Phase 4 key intentionally excluded per Phase 5 Section 14)"
        ),
        "exact_local_tokenizer_measurements": tok_results,
        "nvidia_720_reasoning_tax_by_protocol": reasoning_proto_summary,
        "nvidia_720_reasoning_tax_by_category": reasoning_cat_summary,
        "economic_cost_per_success_model": economic_rows,
    }
    out_path = ROOT / "phase5_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
