#!/usr/bin/env python3
"""Isolated UEP AI Evaluation Laboratory.

Zero runtime dependency on UEP Rust internals; interacts strictly via `uep-cli` subprocess.
Measures real model tokenizer counts across MCP, Code Mode, UEP v0.1, UEP Compact, and
Semantic Core IR using HuggingFace tokenizers, and optionally evaluates live local
open-weight LLM generation accuracy + first-attempt validity.
"""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent

# Representative MCP schema catalog for 10 platform tools (matching typical multi-provider surface)
MCP_TOOL_CATALOG = [
    {"name": "memdb_query", "description": "Query table records", "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}, "filter": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["table"]}},
    {"name": "memdb_insert", "description": "Insert record into table", "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}, "row": {"type": "object"}}, "required": ["table", "row"]}},
    {"name": "ds_load", "description": "Load named structured dataset", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}, "columns": {"type": "array"}, "limit": {"type": "integer"}}, "required": ["name"]}},
    {"name": "fs_read", "description": "Read file inside sandbox", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "fs_write", "description": "Write file inside sandbox", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}},
    {"name": "math_sum", "description": "Sum list of floats", "inputSchema": {"type": "object", "properties": {"values": {"type": "array"}}, "required": ["values"]}},
    {"name": "math_avg", "description": "Average list of floats", "inputSchema": {"type": "object", "properties": {"values": {"type": "array"}}, "required": ["values"]}},
    {"name": "math_stats", "description": "Summary statistics", "inputSchema": {"type": "object", "properties": {"values": {"type": "array"}}, "required": ["values"]}},
]

CODEMODE_INTERFACE = "tools: search(query)->sigs, execute(js) over api.memdb.{query,insert}, api.ds.load, api.fs.{read,write}, api.math.{sum,avg,stats}"
UEP_COMPACT_SIGNATURES = (
    "read memdb.query(table:Text)->Table\n"
    "write memdb.insert(table:Text,row:Record)->Bool\n"
    "read ds.load(name:Text)->Table\n"
    "read fs.read(path:Text)->Text\n"
    "write fs.write(path:Text,content:Text)->Bool\n"
    "read math.sum(values:List<Float>)->Float\n"
)


def find_uep_cli() -> str:
    for prof in ("release", "debug"):
        cand = REPO / "target" / prof / ("uep-cli.exe" if (REPO / "target" / prof / "uep-cli.exe").exists() else "uep-cli")
        if cand.exists():
            return str(cand)
    raise FileNotFoundError("Build uep-cli first via `cargo build -p uep-cli --release`")


def run_uep_eval(cli_bin: str, script: str, readonly: bool = False) -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    cmd = [cli_bin, "eval"] + (["--readonly"] if readonly else []) + [script]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO))
    ms = (time.perf_counter() - t0) * 1000.0
    out = (p.stdout + p.stderr).strip()
    return (p.returncode == 0, ms, out)


def extract_code_block(text: str) -> str:
    m = re.search(r"```(?:uep)?\s*(.*?)```", text, flags=re.S)
    return m.group(1).strip() if m else text.strip()


def evaluate_tokenizers(tasks: list[dict], tokenizer_ids: list[str]) -> dict:
    from transformers import AutoTokenizer

    mcp_schema_json = json.dumps(MCP_TOOL_CATALOG)
    results = {}
    for tok_id in tokenizer_ids:
        tok = AutoTokenizer.from_pretrained(tok_id)
        mcp_cat_toks = len(tok.encode(mcp_schema_json, add_special_tokens=False))
        cm_cat_toks = len(tok.encode(CODEMODE_INTERFACE, add_special_tokens=False))
        uep_sig_toks = len(tok.encode(UEP_COMPACT_SIGNATURES, add_special_tokens=False))

        held = [t for t in tasks if t["split"] == "held_out"]
        totals = {"mcp": 0, "codemode": 0, "uep_v01": 0, "uep_compact": 0, "semantic_ir": 0}
        out_totals = {"mcp": 0, "codemode": 0, "uep_v01": 0, "uep_compact": 0, "semantic_ir": 0}

        for t in held:
            p_toks = len(tok.encode(t["prompt"], add_special_tokens=False))
            o_mcp = len(tok.encode(json.dumps(t["mcp_call"]), add_special_tokens=False))
            o_cm = len(tok.encode(t["codemode_js"], add_special_tokens=False))
            o_uep = len(tok.encode(t["uep_v01"], add_special_tokens=False))
            o_comp = len(tok.encode(t["uep_compact"], add_special_tokens=False))
            o_sem = len(tok.encode(json.dumps(t["semantic_ir"]), add_special_tokens=False))

            totals["mcp"] += mcp_cat_toks + p_toks + o_mcp
            totals["codemode"] += cm_cat_toks + p_toks + o_cm
            totals["uep_v01"] += uep_sig_toks + p_toks + o_uep
            totals["uep_compact"] += uep_sig_toks + p_toks + o_comp
            totals["semantic_ir"] += p_toks + o_sem

            out_totals["mcp"] += o_mcp
            out_totals["codemode"] += o_cm
            out_totals["uep_v01"] += o_uep
            out_totals["uep_compact"] += o_comp
            out_totals["semantic_ir"] += o_sem

        n = len(held)
        results[tok_id] = {
            "held_out_tasks": n,
            "catalog_prompt_tokens": {"mcp": mcp_cat_toks, "codemode": cm_cat_toks, "uep_sigs": uep_sig_toks},
            "mean_output_tokens": {k: round(v / n, 2) for k, v in out_totals.items()},
            "mean_total_context_tokens_cold": {k: round(v / n, 2) for k, v in totals.items()},
        }
    return results


def evaluate_live_model(tasks: list[dict], cli_bin: str, model_id: str, limit: int = 12) -> dict:
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForCausalLM.from_pretrained(model_id, dtype=torch.float32)
    model.eval()

    # Diverse dev-only few-shot examples (strictly one per category, zero held-out leakage)
    dev_examples = []
    seen_cats = set()
    for t in tasks:
        if t["split"] == "dev" and t["expected_ok"] and t["category"] not in seen_cats:
            seen_cats.add(t["category"])
            dev_examples.append(f"Task: {t['prompt']}\nUEP:\n{t['uep_v01']}")
            if len(dev_examples) >= 5:
                break
    few_shot = "\n\n".join(dev_examples)

    # Pick balanced held-out executable tasks across 5 categories
    target_cats = ("simple_query", "large_dataset", "aggregation", "persistent_ref", "multi_provider")
    eval_subset = []
    per_cat = max(1, limit // len(target_cats))
    for cat in target_cats:
        eval_subset.extend([t for t in tasks if t["split"] == "held_out" and t["expected_ok"] and t["category"] == cat][:per_cat])
    eval_subset = eval_subset[:limit]

    valid_first = 0
    grammar_repaired = 0
    total_gen_ms = 0.0
    total_out_toks = 0
    cases = []

    for t in eval_subset:
        sys_msg = (
            "Write ONLY valid UEP v0.1 script using read/write capability calls and pipes.\n"
            f"Available signatures:\n{UEP_COMPACT_SIGNATURES}\n"
            f"Examples:\n{few_shot}\n\n"
            f"Task: {t['prompt']}\nUEP:\n"
        )
        inputs = tok(sys_msg, return_tensors="pt")
        t0 = time.perf_counter()
        with torch.no_grad():
            out_ids = model.generate(
                **inputs,
                max_new_tokens=64,
                do_sample=False,
                pad_token_id=tok.eos_token_id,
            )
        gen_ms = (time.perf_counter() - t0) * 1000.0
        new_ids = out_ids[0][inputs["input_ids"].shape[1]:]
        out_txt = tok.decode(new_ids, skip_special_tokens=True)
        cand_script = extract_code_block(out_txt).splitlines()
        # Take lines up to return or first blank comment block
        clean_lines = []
        for ln in cand_script:
            if ln.strip().startswith("Task:"):
                break
            clean_lines.append(ln)
            if ln.strip().startswith("return "):
                break
        script = "\n".join(clean_lines).strip()
        if not script.startswith("return ") and "return " not in script and "=" not in script:
            script = "return " + script

        ok, exec_ms, cli_out = run_uep_eval(cli_bin, script, readonly=t.get("readonly", False))
        total_gen_ms += gen_ms
        total_out_toks += int(len(new_ids))

        # Bounded deterministic syntax repair pass (1 repair attempt without extra LLM call)
        repaired_ok = ok
        if not ok:
            fixed = script.replace(";", "\n")
            if "return " not in fixed and fixed:
                lines = fixed.splitlines()
                lines[-1] = "return " + lines[-1]
                fixed = "\n".join(lines)
            repaired_ok, _, _ = run_uep_eval(cli_bin, fixed, readonly=t.get("readonly", False))
            if repaired_ok:
                grammar_repaired += 1

        if ok:
            valid_first += 1

        cases.append({
            "id": t["id"],
            "category": t["category"],
            "generated_tokens": int(len(new_ids)),
            "gen_ms": round(gen_ms, 1),
            "exec_ms": round(exec_ms, 1),
            "first_attempt_valid": ok,
            "deterministic_repair_valid": repaired_ok,
            "script": script,
            "error_snippet": "" if ok else cli_out[:180],
        })

    n = len(eval_subset)
    return {
        "model_id": model_id,
        "device": "cpu",
        "evaluated_held_out_tasks": n,
        "first_attempt_valid_count": valid_first,
        "first_attempt_valid_pct": round(100.0 * valid_first / max(1, n), 1),
        "after_deterministic_syntax_repair_count": valid_first + grammar_repaired,
        "after_deterministic_syntax_repair_pct": round(100.0 * (valid_first + grammar_repaired) / max(1, n), 1),
        "mean_output_tokens": round(total_out_toks / max(1, n), 2),
        "mean_generation_ms": round(total_gen_ms / max(1, n), 1),
        "cases": cases,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-model", action="store_true", help="Run live local CPU inference via HuggingFace transformers")
    ap.add_argument("--models", default="HuggingFaceTB/SmolLM2-135M-Instruct,Qwen/Qwen2.5-0.5B-Instruct")
    ap.add_argument("--limit", type=int, default=15)
    args = ap.parse_args()

    data = json.loads((ROOT / "tasks.json").read_text(encoding="utf-8"))
    tasks = data["tasks"]
    cli_bin = find_uep_cli()

    # 1. Verify all 108 task ground-truth expectations against real `uep-cli eval`
    ground_truth_pass = 0
    latencies = []
    mismatches = []
    for t in tasks:
        ok, ms, out = run_uep_eval(cli_bin, t["uep_v01"], readonly=t.get("readonly", False))
        latencies.append(ms)
        if t["expected_ok"] and ok:
            ground_truth_pass += 1
        elif not t["expected_ok"] and not ok:
            if t["expected_code"] is None or t["expected_code"] in out:
                ground_truth_pass += 1
            else:
                mismatches.append({"id": t["id"], "expected": t["expected_code"], "out": out[:160]})
        else:
            mismatches.append({"id": t["id"], "expected": t["expected_ok"], "out": out[:160]})

    # 2. Measure exact BPE token counts across two independent open model tokenizers
    tok_metrics = evaluate_tokenizers(
        tasks,
        ["Qwen/Qwen2.5-0.5B-Instruct", "HuggingFaceTB/SmolLM2-135M-Instruct"],
    )

    report = {
        "total_tasks": data["total"],
        "dev_tasks": data["dev_count"],
        "held_out_tasks": data["held_out_count"],
        "ground_truth_verified": ground_truth_pass,
        "ground_truth_mismatches": mismatches,
        "tokenizer_measurements": tok_metrics,
        "live_model_evals": [],
    }

    if args.run_model:
        for mid in [m.strip() for m in args.models.split(",") if m.strip()]:
            report["live_model_evals"].append(evaluate_live_model(tasks, cli_bin, mid, limit=args.limit))

    (ROOT / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
