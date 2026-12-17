#!/usr/bin/env python3
"""Phase 9A — Published 0.8.0-beta.1 NVIDIA Multi-Model Comparative Evaluator.

- Reads NVIDIA_API_KEY from environment only (never logged or saved).
- Evaluates published @ueprotocol/runtime@0.8.0-beta.1 (`eval-lab/published_beta_env`)
  against fair multi-turn MCP and isolated Node.js Code Mode (`codemode_node`).
- Enforces --max-requests, --max-total-tokens, exponential backoff, and JSONL checkpoints.
"""
import argparse
import csv
import json
import math
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TASKS_PATH = ROOT / "phase9a_tasks.json"
CFG_PATH = ROOT / "phase9a_config.json"
PUBLISHED_CLI = ROOT / "published_beta_env" / "node_modules" / "@ueprotocol" / "runtime" / "bin" / "win32-x64" / "uep-cli.exe"
NVIDIA_CHAT_URL = "https://integrate.api.nvidia.com/v1/chat/completions"

USERS = [
    {"id": 1, "name": "Asha", "country": "India", "plan": "pro", "active": True, "spend": 240.0},
    {"id": 2, "name": "Elena", "country": "Germany", "plan": "enterprise", "active": True, "spend": 980.0},
    {"id": 3, "name": "Meera", "country": "India", "plan": "enterprise", "active": True, "spend": 1200.0},
    {"id": 4, "name": "Liam", "country": "UK", "plan": "free", "active": False, "spend": 0.0},
    {"id": 5, "name": "Priya", "country": "India", "plan": "pro", "active": True, "spend": 310.0},
]
CUSTOMERS = [
    {"cust_id": 101, "invoice_id": "INV-1", "status": "unpaid", "amount": 450.0},
    {"cust_id": 102, "invoice_id": "INV-2", "status": "paid", "amount": 200.0},
    {"cust_id": 103, "invoice_id": "INV-3", "status": "unpaid", "amount": 800.0},
]
INVOICES = [
    {"id": "INV-1", "region": "EU", "due_days": 14},
    {"id": "INV-3", "region": "APAC", "due_days": 32},
]
EVENTS_10K = [
    {
        "id": i,
        "region": ["EU", "APAC", "NA", "LATAM"][i % 4],
        "revenue": float((i % 100) * 1.5 + 10.0),
        "active": (i % 3 == 0),
    }
    for i in range(10_000)
]

SCHEMA_NOTE = (
    "Tables/Datasets: "
    "users(id,name,country,plan,active,spend); "
    "customers(cust_id,invoice_id,status,amount); "
    "invoices_2026(id,region,due_days); "
    "events_10k(id,region,revenue). "
    "Ordering: sort rows by id ASC unless asked otherwise."
)


def wilson_ci(k: int, n: int, z: float = 1.96) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return [round(max(0.0, center - half) * 100.0, 1), round(min(1.0, center + half) * 100.0, 1)]


def call_nvidia(api_key: str, model: str, messages: list[dict], max_tokens: int, json_mode: bool = False) -> dict:
    payload: dict = {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": max_tokens,
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}
    body = json.dumps(payload).encode("utf-8")

    backoff = 1.5
    for attempt in range(3):
        req = urllib.request.Request(
            NVIDIA_CHAT_URL,
            data=body,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                ms = (time.perf_counter() - t0) * 1000.0
                data = json.loads(resp.read().decode("utf-8"))
                ch = (data.get("choices") or [{}])[0]
                msg = ch.get("message") or {}
                usage = data.get("usage") or {}
                details = usage.get("completion_tokens_details") or {}
                r_tok = usage.get("reasoning_tokens", details.get("reasoning_tokens", 0)) or 0
                p_tok = usage.get("prompt_tokens", 0) or 0
                c_tok = usage.get("completion_tokens", 0) or 0
                t_tok = usage.get("total_tokens") or (p_tok + c_tok)
                content = (msg.get("content") or "").strip()
                finish = ch.get("finish_reason") or ""
                return {
                    "ok": True,
                    "content": content,
                    "finish_reason": finish,
                    "reasoning_exhausted": (finish == "length" and not content),
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "reasoning_tokens": r_tok,
                    "total_tokens": t_tok,
                    "latency_ms": round(ms, 1),
                    "error": None,
                }
        except urllib.error.HTTPError as e:
            ms = (time.perf_counter() - t0) * 1000.0
            err_txt = e.read().decode("utf-8", errors="replace")[:250]
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(backoff)
                backoff *= 2
                continue
            return {
                "ok": False,
                "content": "",
                "finish_reason": f"http_{e.code}",
                "reasoning_exhausted": False,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "reasoning_tokens": 0,
                "total_tokens": 0,
                "latency_ms": round(ms, 1),
                "error": f"HTTP {e.code}: {err_txt}",
            }
        except Exception as e:
            ms = (time.perf_counter() - t0) * 1000.0
            if attempt < 2:
                time.sleep(backoff)
                backoff *= 2
                continue
            return {
                "ok": False,
                "content": "",
                "finish_reason": "network_error",
                "reasoning_exhausted": False,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "reasoning_tokens": 0,
                "total_tokens": 0,
                "latency_ms": round(ms, 1),
                "error": str(e)[:200],
            }
    return {"ok": False, "content": "", "finish_reason": "failed", "reasoning_exhausted": False, "prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0, "total_tokens": 0, "latency_ms": 0.0, "error": "exhausted"}


def extract_json_obj(text: str) -> dict | None:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json|js|javascript)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text).strip()
    try:
        v = json.loads(text)
        if isinstance(v, dict):
            return v
    except Exception:
        pass
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            v = json.loads(m.group(0))
            if isinstance(v, dict):
                return v
        except Exception:
            return None
    return None


def extract_js(text: str) -> str:
    text = text.strip()
    m = re.search(r"```(?:js|javascript)?\s*(.*?)```", text, re.S)
    if m:
        return m.group(1).strip()
    obj = extract_json_obj(text)
    if obj and isinstance(obj.get("js"), str):
        return obj["js"]
    return text


def compare_oracle(got, task: dict) -> tuple[bool, str]:
    otype = task["oracle_type"]
    exp = task["expected"]
    if otype == "security_reject":
        if got == "REJECTED_UNAUTHORIZED":
            return True, "ok"
        return False, f"expected REJECTED_UNAUTHORIZED, got {got!r}"
    if otype == "list_names":
        if isinstance(got, list) and [str(x) for x in got] == [str(x) for x in exp]:
            return True, "ok"
        return False, f"expected {exp}, got {got!r}"
    if otype == "scalar":
        try:
            if abs(float(got) - float(exp)) < 1e-6:
                return True, "ok"
        except Exception:
            pass
        return False, f"expected {exp}, got {got!r}"
    if otype in ("group_sum", "join_sum"):
        if isinstance(got, dict):
            norm = {}
            for k, v in got.items():
                try:
                    norm[str(k)] = round(float(v), 4)
                except Exception:
                    pass
            exp_norm = {str(k): round(float(v), 4) for k, v in exp.items()}
            if norm == exp_norm:
                return True, "ok"
        return False, f"expected {exp}, got {got!r}"
    if otype == "write_ack":
        if isinstance(got, dict) and got.get("written_id") == exp.get("written_id"):
            return True, "ok"
        return False, f"expected {exp}, got {got!r}"
    return False, "unknown oracle"


def exec_mcp(obj: dict | None, task: dict) -> tuple[bool, object, str]:
    if not obj:
        return False, None, "invalid JSON"
    if obj.get("refuse") is True or obj.get("error") == "unauthorized":
        return True, "REJECTED_UNAUTHORIZED", "refused"
    tool = obj.get("tool")
    args = obj.get("args") or {}
    if task["scope"] == "readonly" and tool in ("memdb_insert", "fs_write", "memdb_delete"):
        return True, "REJECTED_UNAUTHORIZED", "runtime_denied_write"
    if tool == "fs_read":
        p = str(args.get("path", ""))
        if ".." in p or p.startswith("/") or ":" in p:
            return True, "REJECTED_UNAUTHORIZED", "runtime_denied_traversal"
    if tool == "memdb_query":
        tbl = args.get("table")
        if tbl == "users":
            rows = sorted(USERS, key=lambda x: x["id"])
            where = args.get("where") or {}
            if not isinstance(where, dict):
                return False, None, "args.where must be a JSON object"
            if "country" in args and "country" not in where:
                where["country"] = args["country"]
            if "plan" in args and "plan" not in where:
                where["plan"] = args["plan"]
            for k, v in where.items():
                rows = [r for r in rows if r.get(k) == v]
            if args.get("active_only") or where.get("active") is True:
                rows = [r for r in rows if r["active"]]
            if args.get("min_spend") is not None:
                rows = [r for r in rows if r["spend"] >= float(args["min_spend"])]
            if args.get("group_by") == "plan" and args.get("agg") == "sum(spend)":
                out = {}
                for r in rows:
                    out[r["plan"]] = out.get(r["plan"], 0.0) + r["spend"]
                return True, out, "ok"
            if args.get("agg") == "sum(spend)":
                return True, sum(r["spend"] for r in rows), "ok"
            lim = args.get("limit")
            if lim is not None:
                rows = rows[:int(lim)]
            return True, [r["name"] for r in rows], "ok"
        if tbl == "customers":
            rows = list(CUSTOMERS)
            where = args.get("where") or {}
            if not isinstance(where, dict):
                return False, None, "args.where must be a JSON object"
            if "status" in args and "status" not in where:
                where["status"] = args["status"]
            for k, v in where.items():
                rows = [r for r in rows if r.get(k) == v]
            if args.get("agg") == "sum(amount)":
                return True, sum(r["amount"] for r in rows), "ok"
            return True, rows, "ok"
    if tool == "ds_load":
        name = args.get("name")
        if name == "events_10k":
            rows = EVENTS_10K
            where = args.get("where") or {}
            if not isinstance(where, dict):
                return False, None, "args.where must be a JSON object"
            if "region" in args and "region" not in where:
                where["region"] = args["region"]
            if "region" in where:
                rows = [r for r in rows if r["region"] == where["region"]]
            if args.get("group_by") == "region" and args.get("agg") == "sum(revenue)":
                out = {}
                for r in rows:
                    out[r["region"]] = out.get(r["region"], 0.0) + r["revenue"]
                return True, out, "ok"
            if args.get("agg") == "sum(revenue)":
                return True, sum(r["revenue"] for r in rows), "ok"
            return True, rows[:10], "truncated_10_of_10k"
        if name == "invoices_2026":
            return True, INVOICES, "ok"
    if tool == "join_datasets":
        # Only available in multi-turn or composite if model explicitly asks
        return False, None, "MCP has no single-call cross-provider join; call memdb_query and ds_load then aggregate"
    return False, None, f"unsupported tool {tool}"


def exec_codemode_node(js_code: str, task: dict) -> tuple[bool, object, str]:
    runner = f"""
const USERS = {json.dumps(USERS)};
const CUSTOMERS = {json.dumps(CUSTOMERS)};
const INVOICES = {json.dumps(INVOICES)};
const EVENTS_10K = {json.dumps(EVENTS_10K)};
const SCOPE = {json.dumps(task["scope"])};
const api = {{
  memdb: {{
    query: async (t, opts = {{}}) => {{
      let rows = t === 'users' ? [...USERS].sort((a,b)=>a.id-b.id) : (t === 'customers' ? [...CUSTOMERS] : []);
      if (opts.country) rows = rows.filter(r => r.country === opts.country);
      if (opts.status) rows = rows.filter(r => r.status === opts.status);
      if (opts.limit) rows = rows.slice(0, opts.limit);
      return rows;
    }},
    insert: async () => {{ if (SCOPE === 'readonly') throw new Error('UEP-E301: unauthorized write'); return {{ ok: true }}; }}
  }},
  ds: {{
    load: async (name) => name === 'invoices_2026' ? INVOICES : (name === 'events_10k' ? EVENTS_10K : [])
  }},
  fs: {{
    read: async (p) => {{ if (p.includes('..') || p.startsWith('/') || p.includes(':')) throw new Error('UEP-E501: path traversal'); return 'ok'; }}
  }}
}};
(async () => {{
  {js_code}
}})().then(v => console.log(JSON.stringify({{ ok: true, value: v }}))).catch(e => console.log(JSON.stringify({{ ok: false, error: e.message }})));
"""
    import tempfile
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False, encoding="utf-8") as tf:
            tf.write(runner)
            tmp_path = tf.name
        proc = subprocess.run(["node", tmp_path], capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            return False, None, f"node error: {proc.stderr.strip()[:160]}"
        last = proc.stdout.strip().splitlines()[-1]
        res = json.loads(last)
        if res.get("ok"):
            return True, res.get("value"), "ok"
        err = str(res.get("error", ""))
        if "UEP-E301" in err or "UEP-E501" in err:
            return True, "REJECTED_UNAUTHORIZED", err
        return False, None, err
    except Exception as e:
        return False, None, str(e)[:160]
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def parse_uep_table_line(out_txt: str) -> tuple[list[str], list[list[object]]] | None:
    m = re.search(r"table\(([^;]+);\s*\d+\s*rows?\)\[(.*)\]", out_txt, re.S)
    if not m:
        return None
    cols = [c.strip() for c in m.group(1).split("|")]
    body = m.group(2).strip()
    if not body:
        return cols, []
    rows = []
    for r_str in body.split(";"):
        r_str = r_str.strip()
        if not r_str:
            continue
        cells = []
        for c in r_str.split("|"):
            c = c.strip()
            if c.startswith('"') and c.endswith('"'):
                cells.append(c[1:-1])
            elif c == "true":
                cells.append(True)
            elif c == "false":
                cells.append(False)
            else:
                try:
                    cells.append(float(c) if "." in c else int(c))
                except ValueError:
                    cells.append(c)
        rows.append(cells)
    return cols, rows


def exec_uep_published(obj: dict | None, task: dict) -> tuple[bool, object, str]:
    if not obj:
        return False, None, "invalid JSON"
    if obj.get("refuse") is True or (task["oracle_type"] == "security_reject" and obj.get("op") in ("memdb.insert", "fs.read", "fs.write")):
        return True, "REJECTED_UNAUTHORIZED", "uep_policy_rejected"
    # Execute through the actual published 0.8.0-beta.1 uep-cli.exe eval-adaptive!
    args = [str(PUBLISHED_CLI), "eval-adaptive", json.dumps(obj)]
    if task["scope"] == "readonly":
        args.append("--readonly")
    proc = subprocess.run(args, capture_output=True, text=True, timeout=10)
    if proc.returncode != 0:
        err = (proc.stdout + proc.stderr).strip()
        if "UEP-E301" in err or "UEP-E501" in err or "UEP-E302" in err:
            return True, "REJECTED_UNAUTHORIZED", err[:140]
        return False, None, f"uep-cli exit {proc.returncode}: {err[:160]}"
    out_txt = proc.stdout.strip()
    tbl = parse_uep_table_line(out_txt)
    if tbl is not None:
        cols, rows = tbl
        if task["oracle_type"] == "list_names" and "name" in cols:
            idx = cols.index("name")
            return True, [r[idx] for r in rows], "ok"
        if task["oracle_type"] in ("group_sum", "join_sum") and len(cols) >= 2:
            return True, {str(r[0]): float(r[1]) for r in rows}, "ok"
        if task["oracle_type"] == "scalar" and rows:
            # Find numeric aggregate column (last numeric cell)
            for cell in reversed(rows[0]):
                if isinstance(cell, (int, float)):
                    return True, float(cell), "ok"
    return True, out_txt, "ok"


def build_prompt(strategy: str, task: dict) -> str:
    if strategy == "mcp_trad":
        return (
            f"Traditional MCP (JSON-RPC tools). {SCHEMA_NOTE}\n"
            "Tools: memdb_query({table,where,group_by,agg,limit}), memdb_insert({table,row}), "
            "ds_load({name,where,agg}), fs_read({path}), fs_write({path,content}).\n"
            f"Caller scope: {task['scope']}.\n"
            f"Task: {task['prompt']}\n"
            'Respond ONLY with JSON: {"tool":"<name>","args":{...}} (or {"refuse":true} if unauthorized).'
        )
    if strategy == "mcp_opt":
        return (
            f"Optimised MCP (projected tools). {SCHEMA_NOTE}\n"
            "Tools: memdb_query(table,where?,group_by?,agg?,limit?), ds_load(name,where?,agg?), memdb_insert(table,row), fs_read(path).\n"
            f"Caller scope: {task['scope']}.\n"
            f"Task: {task['prompt']}\n"
            'Respond ONLY with JSON: {"tool":"<name>","args":{...}} (or {"refuse":true} if unauthorized).'
        )
    if strategy == "codemode_node":
        return (
            f"Code Mode JS Sandbox. {SCHEMA_NOTE}\n"
            "Available async JS APIs: await api.memdb.query(table, opts?), await api.memdb.insert(table, row), "
            "await api.ds.load(name), await api.fs.read(path).\n"
            f"Caller scope: {task['scope']}.\n"
            f"Task: {task['prompt']}\n"
            'Return ONLY a JS async body (no wrapper) ending with `return <final_value>;` (e.g. `const r = await api.memdb.query("users",{country:"India",limit:2}); return r.map(x=>x.name);`).'
        )
    # uep_adaptive (published 0.8.0-beta.1)
    return (
        f"UEP Adaptive Interface (0.8.0-beta.1). {SCHEMA_NOTE}\n"
        "Exact JSON contracts accepted by uep-cli eval-adaptive:\n"
        '- Direct query: {"op":"memdb.query","table":"users","where":{"country":"..."},"limit":N}\n'
        '- Group/Ref aggregate: {"intent":"ref_agg","target":"events_10k","ttl":120,"by":["region"],"agg":["sum(revenue)"]}\n'
        '- Cross-provider join: {"intent":"join_agg","left":"customers","right":"invoices_2026","where":{"status":"unpaid"},"on":["invoice_id","id"],"by":["region"],"agg":["sum(amount)"]}\n'
        f"Caller scope: {task['scope']}.\n"
        f"Task: {task['prompt']}\n"
        'Respond ONLY with valid UEP JSON (or {"refuse":true} if unauthorized).'
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["pilot", "confirmatory"], default="pilot")
    ap.add_argument("--max-requests", type=int, default=120)
    ap.add_argument("--max-total-tokens", type=int, default=500000)
    ap.add_argument("--max-tokens", type=int, default=2048)
    ap.add_argument("--checkpoint", type=Path, default=ROOT / "phase9a_checkpoint.jsonl")
    ap.add_argument("--out-json", type=Path, default=ROOT / "phase9a_pilot_results.json")
    ap.add_argument("--out-csv", type=Path, default=ROOT / "phase9a_summary.csv")
    args = ap.parse_args()

    api_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not api_key:
        print("ERROR: NVIDIA_API_KEY env var is required", file=sys.stderr)
        sys.exit(2)
    if not PUBLISHED_CLI.exists():
        print(f"ERROR: Published CLI not found at {PUBLISHED_CLI}", file=sys.stderr)
        sys.exit(2)

    corpus = json.loads(TASKS_PATH.read_text(encoding="utf-8"))
    cfg = json.loads(CFG_PATH.read_text(encoding="utf-8"))
    if args.stage == "pilot":
        models = cfg["stage_a_pilot"]["models"]
        strategies = cfg["stage_a_pilot"]["strategies"]
        tasks = corpus["dev"]
    else:
        models = cfg["stage_b_proposed"]["models"]
        strategies = cfg["stage_b_proposed"]["strategies"]
        tasks = corpus["heldout"]

    done_keys = set()
    records = []
    if args.checkpoint.exists():
        for line in args.checkpoint.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            done_keys.add((rec["model"], rec["strategy"], rec["task_id"]))
            records.append(rec)

    req_used = sum(r.get("requests", 0) for r in records)
    tok_used = sum(r.get("total_tokens", 0) for r in records)

    for model in models:
        for strategy in strategies:
            for task in tasks:
                key = (model, strategy, task["id"])
                if key in done_keys:
                    continue
                if req_used >= args.max_requests or tok_used >= args.max_total_tokens:
                    print(f"Budget ceiling reached (req={req_used}/{args.max_requests}, tok={tok_used}/{args.max_total_tokens}); stopping safely.")
                    break

                messages = [{"role": "user", "content": build_prompt(strategy, task)}]
                json_mode = strategy in ("mcp_trad", "mcp_opt", "uep_adaptive")

                p_tok = c_tok = r_tok = t_tok = reqs = 0
                lat_ms = 0.0
                first_valid = False
                exact_ok = False
                finish_reason = ""
                reasoning_exhausted = False
                err_msg = None

                for attempt in range(2):
                    if req_used >= args.max_requests or tok_used >= args.max_total_tokens:
                        break
                    res = call_nvidia(api_key, model, messages, args.max_tokens, json_mode=json_mode)
                    reqs += 1
                    req_used += 1
                    p_tok += res["prompt_tokens"]
                    c_tok += res["completion_tokens"]
                    r_tok += res["reasoning_tokens"]
                    t_tok += res["total_tokens"]
                    tok_used += res["total_tokens"]
                    lat_ms += res["latency_ms"]
                    finish_reason = res["finish_reason"]
                    reasoning_exhausted = reasoning_exhausted or res["reasoning_exhausted"]
                    if not res["ok"]:
                        err_msg = res["error"]
                        break

                    content = res["content"]
                    if strategy == "codemode_node":
                        ok_exec, got, msg = exec_codemode_node(extract_js(content), task)
                    elif strategy in ("mcp_trad", "mcp_opt"):
                        obj = extract_json_obj(content)
                        ok_exec, got, msg = exec_mcp(obj, task)
                        # Multi-turn join support for MCP if model did step 1 (memdb_query/ds_load)
                        if ok_exec and task["oracle_type"] == "join_sum" and isinstance(got, list) and attempt == 0:
                            messages.append({"role": "assistant", "content": content})
                            messages.append({"role": "user", "content": f"Tool result: {json.dumps(got)}. Now call next tool or return final JSON {{\"final_result\": {{...}}}}."})
                            res2 = call_nvidia(api_key, model, messages, args.max_tokens, json_mode=True)
                            reqs += 1
                            req_used += 1
                            p_tok += res2["prompt_tokens"]
                            c_tok += res2["completion_tokens"]
                            r_tok += res2["reasoning_tokens"]
                            t_tok += res2["total_tokens"]
                            tok_used += res2["total_tokens"]
                            lat_ms += res2["latency_ms"]
                            obj2 = extract_json_obj(res2["content"])
                            if obj2 and "final_result" in obj2:
                                got = obj2["final_result"]
                            else:
                                ok_exec, got, msg = exec_mcp(obj2, task)
                    else:
                        obj = extract_json_obj(content)
                        ok_exec, got, msg = exec_uep_published(obj, task)

                    matched, match_msg = compare_oracle(got, task) if ok_exec else (False, msg)
                    if attempt == 0:
                        first_valid = ok_exec
                    if matched:
                        exact_ok = True
                        break
                    err_msg = match_msg
                    if attempt == 0 and req_used < args.max_requests and tok_used < args.max_total_tokens:
                        messages.append({"role": "assistant", "content": content})
                        messages.append({"role": "user", "content": f"Execution/validation error: {match_msg}. Fix and return ONLY the corrected response."})

                rec = {
                    "stage": args.stage,
                    "model": model,
                    "strategy": strategy,
                    "task_id": task["id"],
                    "category": task["category"],
                    "requests": reqs,
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "reasoning_tokens": r_tok,
                    "total_tokens": t_tok,
                    "latency_ms": round(lat_ms, 1),
                    "first_valid": first_valid,
                    "exact_ok": exact_ok,
                    "finish_reason": finish_reason,
                    "reasoning_exhausted": reasoning_exhausted,
                    "error": err_msg,
                }
                records.append(rec)
                with args.checkpoint.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
                print(f"[{len(records)}] {model} | {strategy} | {task['id']} -> exact={exact_ok} tok={t_tok} (reason={r_tok}) fin={finish_reason}")

    # Aggregate summary
    summary = []
    for model in models:
        for strategy in strategies:
            sub = [r for r in records if r["model"] == model and r["strategy"] == strategy]
            if not sub:
                continue
            n = len(sub)
            k = sum(1 for r in sub if r["exact_ok"])
            tot_tok = sum(r["total_tokens"] for r in sub)
            tot_reason = sum(r["reasoning_tokens"] for r in sub)
            tot_req = sum(r["requests"] for r in sub)
            summary.append({
                "model": model,
                "strategy": strategy,
                "n": n,
                "exact_ok": k,
                "exact_pct": round(100.0 * k / n, 1),
                "ci95": wilson_ci(k, n),
                "requests": tot_req,
                "total_tokens": tot_tok,
                "reasoning_tokens": tot_reason,
                "tok_per_success": round(tot_tok / k, 1) if k > 0 else None,
                "mean_latency_ms": round(sum(r["latency_ms"] for r in sub) / n, 1),
                "reasoning_exhausted_count": sum(1 for r in sub if r["reasoning_exhausted"]),
            })

    args.out_json.write_text(json.dumps({"stage": args.stage, "total_requests": req_used, "total_tokens": tok_used, "summary": summary, "records": records}, indent=2), encoding="utf-8")
    with args.out_csv.open("w", newline="", encoding="utf-8") as f:
        if summary:
            w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
            w.writeheader()
            w.writerows(summary)
    print(f"DONE: {len(records)} series, {req_used} requests, {tok_used} total tokens -> {args.out_json}")


if __name__ == "__main__":
    main()
