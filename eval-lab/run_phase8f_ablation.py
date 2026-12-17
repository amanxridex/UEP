#!/usr/bin/env python3
"""Phase 8F Controlled Ablation: Unscoped Contracts vs Selective Scoped Adaptive Contracts + CFG Masking."""

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(REPO / "crates" / "uep-host"))
import run_phase8f_eval as r8
from inference_local import build_incremental_json_logits_processor


def scoped_contracts(cli_bin: str, category: str) -> str:
    kw = {"simple": "memdb.query", "complex": "ds.load", "multi_provider": "customers", "recurring": "memdb.query", "security": "write"}
    p = subprocess.run([cli_bin, "contracts", kw[category]], capture_output=True, text=True, cwd=str(REPO), check=True)
    return "\n".join(ln for ln in p.stdout.splitlines() if ln.startswith("- ") or ln.startswith("UEP Direct Contracts"))


def main() -> None:
    cli_bin = r8.find_uep_cli()
    tasks = json.load(open(ROOT / "phase8f_fresh_tasks.json", encoding="utf-8"))["tasks"]

    from transformers import AutoModelForCausalLM, AutoTokenizer, LogitsProcessorList
    import torch

    tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-0.5B-Instruct", local_files_only=True)
    model = AutoModelForCausalLM.from_pretrained("Qwen/Qwen2.5-0.5B-Instruct", local_files_only=True)
    model.eval()
    piece_cache = {i: tok.decode([i], skip_special_tokens=False) for i in range(len(tok))}

    schema = {
        "allowed_ops": ["memdb.query", "memdb.insert", "fs.read_text", "ref_agg", "join_agg"],
        "allowed_top_keys": ["op", "table", "row", "path", "target", "where", "select", "limit", "ttl", "by", "agg"],
        "required_top_keys": ["op"],
    }

    results = {}
    for variant, use_cfg in [("uep_adaptive_scoped", False), ("uep_adaptive_scoped_cfg", True)]:
        recs = []
        for t in tasks:
            hdr = (
                scoped_contracts(cli_bin, t["category"]) + "\n"
                + 'Use: Direct({"op":"memdb.query","table":...,"where":{...},"select":[...],"limit":int}|{"op":"memdb.insert",...}|{"op":"fs.read_text","path":...}), Semantic({"op":"ref_agg","target":"events_10k","ttl":int,"by":["region"],"agg":["cnt","sum:revenue"]}), Graph({"op":"join_agg","target":"customers","where":{"status":"unpaid"},"by":["region"],"agg":["cnt"]}).\n'
                + 'Ex: {"op":"memdb.query","table":"users","where":{"country":"India"},"select":["id","name"],"limit":1}\n'
                + 'Output ONLY 1 JSON object.\n'
            )
            p = tok.apply_chat_template([{"role": "system", "content": hdr}, {"role": "user", "content": f"Task: {t['prompt']}\nOutput:"}], tokenize=False, add_generation_prompt=True)
            inp = tok(p, return_tensors="pt")
            plen = int(inp["input_ids"].shape[-1])
            lps = LogitsProcessorList([build_incremental_json_logits_processor(tok, plen, schema, piece_cache)]) if use_cfg else LogitsProcessorList()
            t0 = time.perf_counter()
            with torch.no_grad():
                out = model.generate(**inp, max_new_tokens=64, do_sample=False, pad_token_id=tok.eos_token_id, logits_processor=lps)
            gen = out[0][plen:]
            raw = tok.decode(gen, skip_special_tokens=True).strip()
            syn, sem, det, _ = r8.eval_uep_via_cli(cli_bin, "uep_adaptive", raw, t)
            recs.append({
                "id": t["id"], "category": t["category"], "syn": syn, "ok": sem,
                "in_tok": plen, "out_tok": int(gen.shape[-1]), "tot_tok": plen + int(gen.shape[-1]),
                "ms": round((time.perf_counter() - t0) * 1000.0, 1),
            })
        pct = round(100.0 * sum(1 for r in recs if r["ok"]) / len(recs), 1)
        syn_pct = round(100.0 * sum(1 for r in recs if r["syn"]) / len(recs), 1)
        mean_tok = round(sum(r["tot_tok"] for r in recs) / len(recs), 1)
        results[variant] = {"syntax_pct": syn_pct, "first_attempt_pct": pct, "mean_total_tokens": mean_tok, "records": recs}
        print(f"[{variant}] syntax={syn_pct}% 1st_attempt={pct}% mean_tok={mean_tok}", flush=True)

    (ROOT / "phase8f_ablation.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
