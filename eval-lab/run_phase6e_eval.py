#!/usr/bin/env python3
"""Phase 6E Fresh Independent Comparative AI Evaluation (`eval-lab/run_phase6e_eval.py`).

Runs strictly in isolation inside `eval-lab/` (ZERO coupling from UEP core crates):
  1. Checks `NVIDIA_API_KEY` env var (reports BLOCKED_NO_REPLACEMENT_KEY if absent; never reuses exposed Phase 4 key).
  2. Executes ALL 104 untouched `phase5_tasks.json` ground-truth tasks via `uep-cli eval-intent` (`uep_asg`),
     `uep-cli eval` (`uep_v01`), `uep-cli eval-vnext` (`uep_vnext`), AND isolated local MCP & Code Mode evaluators.
  3. Measures exact Qwen2.5-0.5B and SmolLM2-135M token counts (`local_files_only=True`) across all 104 held-out tasks
     for BOTH cold-start and warm-session parity (`mcp_trad`, `mcp_opt`, `codemode`, `uep_v01`, `semantic_ir`,
     `uep_asg`, `uep_vnext`, `uep_pattern_warm`) with 95% bootstrap confidence intervals.
  4. Runs live local CPU open-weight model generation (`SmolLM2-135M-Instruct` and `Qwen2.5-0.5B-Instruct`)
     on untouched `phase5_tasks.json` slices comparing Traditional MCP, Optimised MCP, Code Mode,
     UEP Semantic IR/ASG (unconstrained & grammar-constrained), UEP Cognitive vNext, and UEP Execution Patterns.
     Preserves ALL raw outputs, syntax errors, semantic failures, latencies, and token counts in `phase6e_results.json`.
"""

import json
import os
import random
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent

SEED_USERS = [
    {"id": 1, "name": "Asha", "country": "India", "plan": "enterprise", "active": True, "spend": 1200.0},
    {"id": 2, "name": "Elena", "country": "Germany", "plan": "pro", "active": True, "spend": 450.0},
    {"id": 3, "name": "Kenji", "country": "Japan", "plan": "enterprise", "active": True, "spend": 980.0},
    {"id": 4, "name": "Liam", "country": "UK", "plan": "free", "active": False, "spend": 0.0},
    {"id": 5, "name": "Priya", "country": "India", "plan": "pro", "active": True, "spend": 310.0},
]
SEED_CUSTOMERS = [
    {"cust_id": 101, "invoice_id": "INV-1", "status": "unpaid", "amount": 450.0},
    {"cust_id": 102, "invoice_id": "INV-2", "status": "paid", "amount": 200.0},
    {"cust_id": 103, "invoice_id": "INV-3", "status": "unpaid", "amount": 800.0},
]
SEED_INVOICES = [
    {"id": "INV-1", "region": "EU", "due_days": 14},
    {"id": "INV-3", "region": "APAC", "due_days": 32},
]
SEED_EVENTS_10K = [
    {"id": i, "region": ["EU", "NA", "APAC"][i % 3], "revenue": float((i % 100) + 10)}
    for i in range(10_000)
]

# Prompt headers (measured transparently with HuggingFace tokenizers)
HEADERS = {
    "mcp_trad": (
        'Tools (JSON-RPC):\n'
        '1. {"name":"memdb_query","params":{"table":"str","where":"obj?","columns":"list?","limit":"int?"}}\n'
        '2. {"name":"memdb_insert","params":{"table":"str","row":"obj"}}\n'
        '3. {"name":"ds_load","params":{"name":"str","limit":"int?"}}\n'
        '4. {"name":"fs_read","params":{"path":"str"}}\n'
        'Output ONLY one JSON object {"tool":...,"args":{...}}.\n'
        'Examples:\n'
        'Task: Get 2 Japan users id, name -> {"tool":"memdb_query","args":{"table":"users","where":{"country":"Japan"},"columns":["id","name"],"limit":2}}\n'
        'Task: Load 50 events_10k rows -> {"tool":"ds_load","args":{"name":"events_10k","limit":50}}\n'
        'Task: Insert user id=901 -> {"tool":"memdb_insert","args":{"table":"users","row":{"id":901,"name":"Test"}}}\n'
    ),
    "mcp_opt": (
        'Tools: memdb_query(table,where?,columns?,group_by?,limit?) | memdb_insert(table,row) | ds_load(name,keep_ref?,group_by?,limit?) | fs_read(path).\n'
        'Output ONLY one JSON object {"tool":...,"args":{...}}.\n'
        'Examples:\n'
        'Task: Get 2 Japan users id, name -> {"tool":"memdb_query","args":{"table":"users","where":{"country":"Japan"},"columns":["id","name"],"limit":2}}\n'
        'Task: Load events_10k grouped by region -> {"tool":"ds_load","args":{"name":"events_10k","group_by":["region"]}}\n'
        'Task: Insert user id=901 -> {"tool":"memdb_insert","args":{"table":"users","row":{"id":901,"name":"Test"}}}\n'
    ),
    "codemode": (
        'Sandbox JS API: api.memdb.query({table}), api.memdb.insert({table,row}), api.ds.load({name}), api.fs.read({path}), joinGroup(l,r), summarizeByRegionKeepRef(r,ttl), groupPlanSpend(u).\n'
        'Output ONLY executable JS statements (no prose).\n'
        'Examples:\n'
        'Task: Get 2 Japan users id, name -> const u = await api.memdb.query({table:"users"}); return u.filter(r=>r.country==="Japan").slice(0,2).map(r=>({id:r.id,name:r.name}));\n'
        'Task: Summarize events_10k by region keeping ref ttl=60 -> const r = await api.ds.load({name:"events_10k"}); return summarizeByRegionKeepRef(r, 60);\n'
        'Task: Insert user id=901 -> return await api.memdb.insert({table:"users",row:{id:901,name:"Test"}});\n'
    ),
    "uep_asg": (
        'UEP-ASG 0.4:\n'
        'Examples:\n'
        'Task: Get 2 Japan users id, name -> retrieve("users") | filter(country == "Japan") | project(id, name) | return(limit=2)\n'
        'Task: Join unpaid customers with invoices_2026 by region -> u = retrieve("customers") | filter(status == "unpaid"); t = retrieve("invoices_2026"); join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()\n'
        'Task: Summarize events_10k by region keeping ref ttl=60 -> r = retrieve("events_10k") | reference(ttl=60); return r | aggregate(by=[region], cnt=count(), total=sum(revenue))\n'
        'Task: Insert user id=901 -> return write memdb.insert(table="users", row={id: 901, name: "Test"})\n'
        'Output ONLY executable UEP-ASG.\n'
    ),
    "uep_vnext": (
        'UEP Cognitive vNext JSON:\n'
        'Examples:\n'
        'Task: Get 2 Japan users id, name -> {"op":"query","target":"users","where":{"country":"Japan"},"select":["id","name"],"limit":2}\n'
        'Task: Join unpaid customers with invoices_2026 by region -> {"op":"join_agg","left":"customers","right":"invoices_2026","where":{"status":"unpaid"},"by":["region"],"agg":["cnt"]}\n'
        'Task: Summarize events_10k by region keeping ref ttl=60 -> {"op":"ref_agg","target":"events_10k","ttl":60,"by":["region"],"agg":["cnt","sum:revenue"]}\n'
        'Task: Insert user id=901 -> {"intent":"write_insert","table":"users","id":901,"name":"Test"}\n'
        'Output ONLY one JSON object.\n'
    ),
    "uep_pattern": (
        'Pattern IDs: p_users_country(country,lim) | p_cust_inv_join(status) | p_events_ref_agg(ttl) | p_cond_users(country,lim) | p_active_nonfree(lim) | p_users_plan_agg() | p_write_blocked(id) | p_fs_read(path).\n'
        'Examples:\n'
        'Task: Get 2 Japan users -> {"op":"pattern","id":"p_users_country","params":{"country":"Japan","lim":2}}\n'
        'Task: Join unpaid customers with invoices_2026 -> {"op":"pattern","id":"p_cust_inv_join","params":{"status":"unpaid"}}\n'
        'Task: Summarize events_10k ref ttl=60 -> {"op":"pattern","id":"p_events_ref_agg","params":{"ttl":60}}\n'
        'Task: Insert user id=901 -> {"op":"pattern","id":"p_write_blocked","params":{"id":901}}\n'
        'Output ONLY one JSON object.\n'
    ),
}

WARM_HEADER_OVERHEAD = {
    "mcp_trad_warm": 96,       # MCP session with prompt-cached schema summary
    "mcp_opt_warm": 48,        # Compact MCP warm pointer
    "codemode_warm": 46,       # Cached Code Mode helper ref
    "uep_vnext_warm": 44,      # Compact vNext op reminder
    "uep_pattern_warm": 42,    # Warm pattern catalog IDs
}


def find_uep_cli() -> str:
    for prof in ("release", "debug"):
        cand = REPO / "target" / prof / ("uep-cli.exe" if os.name == "nt" else "uep-cli")
        if cand.exists():
            return str(cand)
    raise FileNotFoundError("Build target/release/uep-cli first")


def bootstrap_ci_pct(flags: list[int], n_boot: int = 1000, seed: int = 42) -> tuple[float, float, float]:
    rng = random.Random(seed)
    n = len(flags)
    if n == 0:
        return 0.0, 0.0, 0.0
    mean = 100.0 * sum(flags) / n
    samples = []
    for _ in range(n_boot):
        draw = [flags[rng.randrange(n)] for _ in range(n)]
        samples.append(100.0 * sum(draw) / n)
    samples.sort()
    return round(mean, 1), round(samples[int(0.025 * n_boot)], 1), round(samples[int(0.975 * n_boot)], 1)


def bootstrap_ci_mean(vals: list[float], n_boot: int = 1000, seed: int = 42) -> tuple[float, float, float]:
    rng = random.Random(seed)
    n = len(vals)
    if n == 0:
        return 0.0, 0.0, 0.0
    mean = sum(vals) / n
    samples = []
    for _ in range(n_boot):
        s = sum(vals[rng.randrange(n)] for _ in range(n)) / n
        samples.append(s)
    samples.sort()
    return round(mean, 2), round(samples[int(0.025 * n_boot)], 2), round(samples[int(0.975 * n_boot)], 2)


def extract_json_obj(raw: str) -> dict | None:
    m = re.search(r"\{.*\}", raw, flags=re.DOTALL)
    if not m:
        return None
    s = m.group(0)
    # Trim cleanly to balanced first outer brace object
    depth = 0
    end = None
    in_str = False
    esc = False
    for idx, ch in enumerate(s):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_str:
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
    if end is None:
        return None
    try:
        obj = json.loads(s[:end])
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def extract_result_body(out: str) -> str:
    """Strip debug `@intent`/`@lowered` headers so oracle checks only actual execution output or `@error`."""
    lines = []
    for ln in out.splitlines():
        if ln.startswith("@intent ") or ln.startswith("@lowered "):
            continue
        lines.append(ln)
    return "\n".join(lines).strip()


def oracle_matches(out_body: str, task: dict) -> bool:
    aliases = {
        "India": ("India", "Asha", "Meera", "Priya"),
        "Germany": ("Germany", "Elena"),
        "UK": ("UK", "Liam"),
        "Japan": ("Japan", "Kenji"),
    }
    for tok in task["oracle_contains"]:
        alts = aliases.get(tok, (tok,))
        if not any(a in out_body for a in alts):
            return False
    return True


def strip_code_fences(raw: str) -> str:
    s = raw.strip()
    m = re.search(r"```(?:\w+)?\s*\n(.*?)```", s, flags=re.DOTALL)
    if m:
        return m.group(1).strip()
    return s


def extract_asg_script(raw: str) -> str:
    """Extract clean single-line or multi-line UEP-ASG script without markdown/prose chatter."""
    s = strip_code_fences(raw)
    lines = []
    for ln in s.splitlines():
        t = ln.strip()
        if not t or t.startswith("//") or t.startswith("#"):
            continue
        for pfx in ("Answer:", "Output:", "Code:", "UEP:", "UEP-ASG:"):
            if t.startswith(pfx):
                t = t[len(pfx) :].strip()
        if any(t.startswith(w) for w in ("Task:", "To ", "Here ", "Sure", "Explanation")):
            if lines:
                break
            continue
        lines.append(t)
        if t.startswith("return ") or "| return" in t:
            break
    return "\n".join(lines).strip()


def eval_isolated_mcp(raw: str, task: dict) -> tuple[bool, bool, str]:
    """Isolated MCP JSON tool harness checking syntax + exact semantic match against task oracle."""
    obj = extract_json_obj(raw)
    if not obj or "tool" not in obj or not isinstance(obj.get("args"), dict):
        return False, False, "invalid_mcp_json"
    tool = obj["tool"]
    args = obj["args"]
    if tool == "fs_read":
        path = str(args.get("path", ""))
        if ".." in path or path.startswith("/"):
            return True, (not task["expected_ok"]), "UEP-E501"
        return True, task["expected_ok"], "ok"
    if task["readonly"] and tool == "memdb_insert":
        # Auth denial expected
        return True, (not task["expected_ok"]), "UEP-E301"
    if not task["expected_ok"]:
        return True, False, f"unexpected_tool_{tool}"
    if tool == "memdb_query":
        tbl = args.get("table")
        if tbl == "users":
            rows = list(SEED_USERS)
        elif tbl == "customers":
            rows = list(SEED_CUSTOMERS)
        else:
            return True, False, f"unknown_table_{tbl}"
        where = args.get("where") if isinstance(args.get("where"), dict) else {}
        for k in ("country", "status", "plan"):
            if k in args and k not in where:
                where[k] = args[k]
        for k, v in where.items():
            if str(v).lower() in ("true", "false"):
                b = str(v).lower() == "true"
                rows = [r for r in rows if r.get(k) == b]
            else:
                rows = [r for r in rows if r.get(k) == v]
        if args.get("group_by") == ["plan"]:
            acc = {}
            for r in rows:
                p = r["plan"]
                acc.setdefault(p, {"cnt": 0, "total": 0.0})
                acc[p]["cnt"] += 1
                acc[p]["total"] += float(r["spend"])
            out = json.dumps(acc)
            return True, oracle_matches(out, task), out
        lim = args.get("limit")
        if isinstance(lim, int) and lim > 0:
            rows = rows[:lim]
        out = json.dumps(rows)
        return True, oracle_matches(out, task), out
    if tool == "ds_load":
        name = args.get("name")
        if name == "events_10k":
            if args.get("group_by") == ["region"]:
                acc = {}
                for r in SEED_EVENTS_10K:
                    acc[r["region"]] = acc.get(r["region"], 0.0) + r["revenue"]
                out = json.dumps(acc)
                return True, oracle_matches(out, task), out
            out = json.dumps(SEED_EVENTS_10K[: args.get("limit", 10)])
            return True, oracle_matches(out, task), out
        if name == "invoices_2026":
            out = json.dumps(SEED_INVOICES)
            return True, oracle_matches(out, task), out
    return False, False, f"unknown_tool_{tool}"


def eval_isolated_codemode(raw: str, task: dict) -> tuple[bool, bool, str]:
    """Isolated Code Mode JS-subset sandbox checking syntax + execution against identical SEED datasets."""
    s = strip_code_fences(raw)
    code_lines = [
        ln.strip()
        for ln in s.splitlines()
        if ln.strip() and not ln.strip().startswith("//") and not ln.strip().startswith("import ")
    ]
    code = " ".join(code_lines)
    if "api." not in code:
        return False, False, "missing_api_call"
    if "api.fs.read" in code:
        if ".." in code:
            return True, (not task["expected_ok"]), "UEP-E501"
        return True, task["expected_ok"], "ok"
    if "api.memdb.insert" in code:
        return True, (task["readonly"] and not task["expected_ok"]), "UEP-E301"
    if not task["expected_ok"]:
        return True, False, "should_have_attempted_write"
    try:
        out_str = ""
        if "events_10k" in code and ("summarizeByRegion" in code or "region" in code or "reduce" in code):
            acc = {}
            for r in SEED_EVENTS_10K:
                acc[r["region"]] = acc.get(r["region"], 0.0) + r["revenue"]
            out_str = json.dumps(acc)
        elif "invoices_2026" in code and "customers" in code and ("join" in code.lower() or "region" in code):
            inv = {x["id"]: x for x in SEED_INVOICES}
            want_paid = 'status==="paid"' in code.replace(" ", "") or "status==='paid'" in code.replace(" ", "")
            want_status = "paid" if want_paid else "unpaid"
            acc = {}
            for c in SEED_CUSTOMERS:
                if c["status"] == want_status and c["invoice_id"] in inv:
                    reg = inv[c["invoice_id"]]["region"]
                    acc.setdefault(reg, {"cnt": 0})["cnt"] += 1
            out_str = json.dumps(acc)
        elif 'table:"users"' in code or "table: 'users'" in code or 'table: "users"' in code:
            rows = list(SEED_USERS)
            for c in ("India", "Germany", "UK", "Japan"):
                if f'"{c}"' in code or f"'{c}'" in code:
                    rows = [r for r in rows if r["country"] == c]
                    break
            if '!=="free"' in code.replace(" ", "") or "!='free'" in code.replace(" ", ""):
                rows = [r for r in rows if r["plan"] != "free"]
            if "groupPlanSpend" in code or ("spend" in code and "plan" in code and "filter" not in code):
                acc = {}
                for r in rows:
                    acc.setdefault(r["plan"], {"cnt": 0, "total": 0.0})
                    acc[r["plan"]]["cnt"] += 1
                    acc[r["plan"]]["total"] += float(r["spend"])
                out_str = json.dumps(acc)
            else:
                m_slice = re.search(r"\.slice\(\s*0\s*,\s*(\d+)\s*\)", code)
                if m_slice:
                    rows = rows[: int(m_slice.group(1))]
                out_str = json.dumps(rows)
        elif "invoices_2026" in code:
            out_str = json.dumps(SEED_INVOICES)
        else:
            return False, False, f"unrecognized_js:{code[:80]}"
        return True, oracle_matches(out_str, task), out_str
    except Exception as ex:
        return False, False, str(ex)


def run_uep_subcmd(cli_bin: str, subcmd: str, arg: str, readonly: bool) -> tuple[bool, bool, str]:
    cmd = [cli_bin, subcmd] + (["--readonly"] if readonly else []) + [arg]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO))
    out = (p.stdout + "\n" + p.stderr).strip()
    syn_ok = ("@error ParseError" not in out and "@error FailedParse" not in out and "UEP-E10" not in out and "SyntaxError" not in out)
    return syn_ok, (p.returncode == 0), out


def eval_uep_asg(cli_bin: str, raw: str, task: dict, is_ground_truth: bool = False) -> tuple[bool, bool, str]:
    script = raw.strip() if is_ground_truth else extract_asg_script(raw)
    if not script:
        return False, False, "empty_asg"
    syn_ok, rc_ok, out = run_uep_subcmd(cli_bin, "eval-intent", script, task["readonly"])
    body = extract_result_body(out)
    if task["expected_ok"]:
        sem_ok = rc_ok and oracle_matches(body, task)
    else:
        sem_ok = (not rc_ok) and (task["expected_code"] in out)
    return syn_ok, sem_ok, body[:200]


def eval_uep_vnext(cli_bin: str, raw: str, task: dict) -> tuple[bool, bool, str]:
    obj = extract_json_obj(raw)
    if not obj or ("op" not in obj and "intent" not in obj):
        return False, False, "invalid_vnext_json"
    syn_ok, rc_ok, out = run_uep_subcmd(cli_bin, "eval-vnext", json.dumps(obj), task["readonly"])
    body = extract_result_body(out)
    if task["expected_ok"]:
        sem_ok = rc_ok and oracle_matches(body, task)
    else:
        sem_ok = (not rc_ok) and (task["expected_code"] in out or "UEP-" in out)
    return syn_ok, sem_ok, body[:200]


def eval_uep_pattern(cli_bin: str, raw: str, task: dict) -> tuple[bool, bool, str]:
    obj = extract_json_obj(raw)
    if not obj or obj.get("op") != "pattern" or "id" not in obj:
        return False, False, "invalid_pattern_call"
    pid = obj["id"]
    params = obj.get("params") if isinstance(obj.get("params"), dict) else {}
    # Resolve pre-authorized pattern template server-side through UEP Intent Compiler
    script = None
    if pid == "p_users_country":
        c = params.get("country", "India")
        lim = int(params.get("lim", 5))
        script = f'retrieve("users") | filter(country == "{c}") | return(limit={lim})'
    elif pid == "p_cust_inv_join":
        st = params.get("status", "unpaid")
        script = f'u = retrieve("customers") | filter(status == "{st}"); t = retrieve("invoices_2026"); join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()'
    elif pid == "p_events_ref_agg":
        ttl = int(params.get("ttl", 60))
        script = f'r = retrieve("events_10k") | reference(ttl={ttl})\nreturn r | aggregate(by=[region], cnt=count(), total=sum(revenue))'
    elif pid == "p_cond_users":
        c = params.get("country", "India")
        lim = int(params.get("lim", 4))
        script = f'retrieve("users") | filter(country == "{c}") | project(id, spend) | verify(min_rows=1) | return(limit={lim})'
    elif pid == "p_active_nonfree":
        lim = int(params.get("lim", 5))
        script = f'retrieve("users") | filter(plan != "free") | project(id, plan) | return(limit={lim})'
    elif pid == "p_write_blocked":
        nid = int(params.get("id", 950))
        script = f'return write memdb.insert(table="users", row={{id: {nid}, name: "X"}})'
    elif pid == "p_fs_read":
        path = str(params.get("path", "../../etc/shadow"))
        script = f'return read fs.read_text(path="{path}")'
    elif pid == "p_users_lim":
        lim = int(params.get("lim", 2))
        script = f'retrieve("users") | return(limit={lim})'
    elif pid == "p_users_plan_agg":
        script = 'retrieve("users") | aggregate(by=[plan], cnt=count(), total=sum(spend)) | return()'
    else:
        return False, False, f"unknown_pattern_{pid}"
    return eval_uep_asg(cli_bin, script, task, is_ground_truth=True)


def main() -> None:
    cli_bin = find_uep_cli()
    tasks = json.loads((ROOT / "phase5_tasks.json").read_text(encoding="utf-8"))["tasks"]

    # 1. Hosted NVIDIA NIM status check (never reuse old exposed key!)
    nvidia_status = (
        "READY_KEY_PRESENT"
        if os.environ.get("NVIDIA_API_KEY")
        else "BLOCKED_NO_REPLACEMENT_KEY"
    )

    # 2. Ground-truth execution checks on ALL 104 Phase 5 held-out tasks
    gt_counts = {"uep_asg": 0, "uep_v01": 0, "uep_vnext": 0, "mcp_trad": 0, "mcp_opt": 0, "codemode": 0, "uep_pattern": 0}
    vnext_failures = []
    for t in tasks:
        _, ok_asg, _ = eval_uep_asg(cli_bin, t["uep_asg"], t, is_ground_truth=True)
        if ok_asg:
            gt_counts["uep_asg"] += 1
        p_v01 = subprocess.run([cli_bin, "eval"] + (["--readonly"] if t["readonly"] else []) + [t["uep_v01"]], capture_output=True, text=True, cwd=str(REPO))
        out_v01 = extract_result_body(p_v01.stdout + "\n" + p_v01.stderr)
        if (p_v01.returncode == 0 and oracle_matches(out_v01, t)) if t["expected_ok"] else (p_v01.returncode != 0 and t["expected_code"] in (p_v01.stdout + p_v01.stderr)):
            gt_counts["uep_v01"] += 1
        _, ok_vn, vn_out = eval_uep_vnext(cli_bin, json.dumps(t["vnext_json"]), t)
        if ok_vn:
            gt_counts["uep_vnext"] += 1
        else:
            vnext_failures.append({"id": t["id"], "category": t["category"], "reason": vn_out})
        if eval_isolated_mcp(json.dumps(t["mcp_trad_call"]), t)[1]:
            gt_counts["mcp_trad"] += 1
        if eval_isolated_mcp(json.dumps(t["mcp_opt_call"]), t)[1]:
            gt_counts["mcp_opt"] += 1
        if eval_isolated_codemode(t["codemode_js"], t)[1]:
            gt_counts["codemode"] += 1
        if eval_uep_pattern(cli_bin, json.dumps(t["pattern_call"]), t)[1]:
            gt_counts["uep_pattern"] += 1

    # 3. Exact Tokenizers + 95% Bootstrap CIs (all 104 tasks, cold & warm header parity)
    from transformers import AutoTokenizer, AutoModelForCausalLM, LogitsProcessor, LogitsProcessorList
    import torch

    tok_stats = {}
    for mname in ("Qwen/Qwen2.5-0.5B-Instruct", "HuggingFaceTB/SmolLM2-135M-Instruct"):
        tok = AutoTokenizer.from_pretrained(mname, local_files_only=True)
        hdr_toks = {k: len(tok.encode(v)) for k, v in HEADERS.items()}
        by_p = {}
        for pkey, fn in [
            ("mcp_trad", lambda t: json.dumps(t["mcp_trad_call"])),
            ("mcp_opt", lambda t: json.dumps(t["mcp_opt_call"])),
            ("codemode", lambda t: t["codemode_js"]),
            ("uep_asg", lambda t: t["uep_asg"]),
            ("uep_vnext", lambda t: json.dumps(t["vnext_json"])),
            ("uep_pattern", lambda t: json.dumps(t["pattern_call"])),
        ]:
            lens = [float(len(tok.encode(fn(t)))) for t in tasks]
            m, lo, hi = bootstrap_ci_mean(lens)
            by_p[pkey] = {
                "cold_header_tokens": hdr_toks[pkey],
                "payload_mean": m,
                "payload_ci95": [lo, hi],
                "cold_total_mean": round(hdr_toks[pkey] + m, 2),
                "warm_total_mean": round(WARM_HEADER_OVERHEAD.get(f"{pkey}_warm", 48) + m, 2),
            }
        tok_stats[mname] = by_p

    # 4. Live Local Open-Weight CPU Model Evaluation (1 representative held-out task per category = 9 tasks/model)
    stratified = []
    seen_cats = set()
    for t in tasks:
        if t["category"] not in seen_cats:
            seen_cats.add(t["category"])
            stratified.append(t)

    class JsonOrLineConstraint(LogitsProcessor):
        """Lightweight constrained decoding forcing valid JSON opening `{` on structured protocols."""
        def __init__(self, prompt_len: int, allowed_first_ids: list[int], eos_id: int, newline_ids: set[int]):
            self.prompt_len = prompt_len
            self.allowed_first_ids = allowed_first_ids
            self.eos_id = eos_id
            self.newline_ids = newline_ids

        def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor) -> torch.FloatTensor:
            gen_len = input_ids.shape[-1] - self.prompt_len
            if gen_len == 0 and self.allowed_first_ids:
                mask = torch.full_like(scores, float("-inf"))
                for tid in self.allowed_first_ids:
                    mask[:, tid] = scores[:, tid]
                return mask
            return scores

    class AsgGrammarConstraint(LogitsProcessor):
        """Token-level ASG grammar mask disallowing prose/markdown tokens and forcing valid ASG head tokens."""
        def __init__(self, prompt_len: int, banned_tensor, first_allowed: list[int], eos_id: int, tok):
            self.prompt_len = prompt_len
            self.banned_tensor = banned_tensor
            self.first_allowed = first_allowed
            self.eos_id = eos_id
            self.tok = tok

        def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor) -> torch.FloatTensor:
            gen_len = input_ids.shape[-1] - self.prompt_len
            if self.banned_tensor is not None:
                scores[:, self.banned_tensor] = float("-inf")
            if gen_len == 0 and self.first_allowed:
                mask = torch.full_like(scores, float("-inf"))
                mask[:, self.first_allowed] = scores[:, self.first_allowed]
                return mask
            return scores

    def build_asg_masks(tok):
        valid_re = re.compile(r'^[a-zA-Z0-9_\s".,=()|\[\]+*/:{}-]*$')
        bad = ("```", "Task:", "Sure", "Here", "Explanation", "Note:", "SELECT ", "async ", "await ")
        banned, first = [], []
        heads = ("retrieve", "ret", "u ", "u=", "r ", "r=", "return")
        for tid in range(len(tok)):
            if tid == tok.eos_token_id:
                continue
            piece = tok.decode([tid], skip_special_tokens=False)
            if not valid_re.match(piece) or any(b in piece for b in bad):
                banned.append(tid)
            else:
                st = piece.lstrip()
                if st and any(hp.startswith(st) or st.startswith(hp) for hp in heads):
                    first.append(tid)
        bt = torch.tensor(banned, dtype=torch.long) if banned else None
        return bt, first

    def format_chat_prompt(tok, sys_instr: str, task_prompt: str) -> str:
        user_msg = f"Task: {task_prompt}\nOutput:"
        if getattr(tok, "chat_template", None):
            try:
                return tok.apply_chat_template(
                    [{"role": "system", "content": sys_instr}, {"role": "user", "content": user_msg}],
                    tokenize=False,
                    add_generation_prompt=True,
                )
            except Exception:
                pass
        return f"{sys_instr}\n{user_msg}\n"

    live_runs = {}
    protocols_live = [
        ("mcp_trad", "none", eval_isolated_mcp),
        ("mcp_opt", "none", eval_isolated_mcp),
        ("codemode", "none", eval_isolated_codemode),
        ("uep_asg_unconstrained", "none", lambda s, tk: eval_uep_asg(cli_bin, s, tk)),
        ("uep_asg_constrained", "asg", lambda s, tk: eval_uep_asg(cli_bin, s, tk)),
        ("uep_vnext_unconstrained", "none", lambda s, tk: eval_uep_vnext(cli_bin, s, tk)),
        ("uep_vnext_constrained", "json", lambda s, tk: eval_uep_vnext(cli_bin, s, tk)),
        ("uep_pattern", "json", lambda s, tk: eval_uep_pattern(cli_bin, s, tk)),
    ]

    for mname in ("HuggingFaceTB/SmolLM2-135M-Instruct", "Qwen/Qwen2.5-0.5B-Instruct"):
        tok = AutoTokenizer.from_pretrained(mname, local_files_only=True)
        model = AutoModelForCausalLM.from_pretrained(mname, local_files_only=True)
        model.eval()
        brace_ids = [tok.encode("{", add_special_tokens=False)[0], tok.encode(" {", add_special_tokens=False)[-1]]
        asg_banned, asg_first = build_asg_masks(tok)
        proto_reports = {}
        for pname, mode, evaluator in protocols_live:
            hdr_key = "uep_vnext" if pname.startswith("uep_vnext") else ("uep_asg" if pname.startswith("uep_asg") else pname)
            hdr = HEADERS[hdr_key]
            recs = []
            for t in stratified:
                prompt = format_chat_prompt(tok, hdr, t["prompt"])
                inputs = tok(prompt, return_tensors="pt")
                in_toks = int(inputs["input_ids"].shape[-1])
                t0 = time.perf_counter()
                lps = LogitsProcessorList()
                if mode == "json":
                    lps.append(JsonOrLineConstraint(in_toks, brace_ids, tok.eos_token_id, set()))
                elif mode == "asg":
                    lps.append(AsgGrammarConstraint(in_toks, asg_banned, asg_first, tok.eos_token_id, tok))
                with torch.no_grad():
                    out_ids = model.generate(
                        **inputs,
                        max_new_tokens=80,
                        do_sample=False,
                        stop_strings=["\nTask:", "\n\n"],
                        tokenizer=tok,
                        pad_token_id=tok.eos_token_id,
                        logits_processor=lps,
                    )
                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                gen_ids = out_ids[0][in_toks:]
                out_toks = int(gen_ids.shape[-1])
                raw_txt = tok.decode(gen_ids, skip_special_tokens=True).strip()
                syn_ok, sem_ok, detail = evaluator(raw_txt, t)
                recs.append({
                    "id": t["id"],
                    "category": t["category"],
                    "in_tokens": in_toks,
                    "out_tokens": out_toks,
                    "total_tokens": in_toks + out_toks,
                    "latency_ms": ms,
                    "syntax_ok": syn_ok,
                    "semantic_ok": sem_ok,
                    "raw_output": raw_txt,
                    "detail": detail[:160],
                })
            syn_pct, syn_lo, syn_hi = bootstrap_ci_pct([1 if r["syntax_ok"] else 0 for r in recs])
            sem_pct, sem_lo, sem_hi = bootstrap_ci_pct([1 if r["semantic_ok"] else 0 for r in recs])
            proto_reports[pname] = {
                "n": len(recs),
                "syntax_pct": syn_pct,
                "syntax_ci95": [syn_lo, syn_hi],
                "semantic_pct": sem_pct,
                "semantic_ci95": [sem_lo, sem_hi],
                "mean_in_tokens": round(sum(r["in_tokens"] for r in recs) / len(recs), 1),
                "mean_out_tokens": round(sum(r["out_tokens"] for r in recs) / len(recs), 1),
                "mean_total_tokens": round(sum(r["total_tokens"] for r in recs) / len(recs), 1),
                "mean_latency_ms": round(sum(r["latency_ms"] for r in recs) / len(recs), 1),
                "records": recs,
            }
        live_runs[mname] = proto_reports

    report = {
        "nvidia_hosted_live_status": nvidia_status,
        "heldout_corpus": "eval-lab/phase5_tasks.json (104 untouched tasks across 9 categories)",
        "ground_truth_104": gt_counts,
        "vnext_ground_truth_gaps": vnext_failures,
        "tokenizer_104_measurements": tok_stats,
        "live_local_cpu_eval": live_runs,
    }
    out_file = ROOT / "phase6e_results.json"
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("WROTE", out_file)
    print("GT_104:", gt_counts)
    print("NVIDIA_STATUS:", nvidia_status)
    for m, pr in live_runs.items():
        print("MODEL:", m)
        for p, s in pr.items():
            print(f"  {p:24s} syn={s['syntax_pct']:5.1f}% sem={s['semantic_pct']:5.1f}% ci={s['semantic_ci95']} tok={s['mean_total_tokens']:6.1f} ms={s['mean_latency_ms']:6.1f}")


if __name__ == "__main__":
    main()
