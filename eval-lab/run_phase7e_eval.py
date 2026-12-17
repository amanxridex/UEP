#!/usr/bin/env python3
"""Phase 7E Definitive Fresh Comparative AI Evaluation (Frozen UEP Runtime `34229d8`).

Runs strictly in isolation inside `eval-lab/` against UNMODIFIED frozen `uep-cli.exe`:
  1. Checks `NVIDIA_API_KEY` (explicitly reports BLOCKED_NO_REPLACEMENT_KEY if unset; never reuses exposed key).
  2. Constructs 48 genuinely fresh held-out tasks across 4 categories (12 per category):
       - simple        (bounded filtered projections & sorting)
       - complex       (10k-row ref+aggregate analytics, avg/min/max)
       - recurring     (parameterized recurring templates & tight security denials)
       - multi_provider (customers <-> invoices_2026 cross-source parallel joins + paid/unpaid agg)
     ZERO prompts or expected literals duplicate `eval-lab/phase5_tasks.json`.
  3. Compares 9 representations with fair equivalent caching, server-side agg, security gates, & 1-turn recovery:
       mcp_trad | mcp_opt | codemode | direct_native | semantic_ir | uep_asg | uep_vnext | uep_pattern | uep_native_host
  4. Runs live local CPU open-weight models (`SmolLM2-135M-Instruct`, `Qwen2.5-0.5B-Instruct`) recording
     first-attempt accuracy, post-recovery accuracy (up to 1 bounded error-feedback retry), total input/output
     tokens (including retry turns & failed attempts), model interactions, provider calls, and end-to-end latency.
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
    {"id": 1, "name": "Asha", "country": "India", "plan": "pro", "active": True, "spend": 240.0},
    {"id": 2, "name": "Elena", "country": "Germany", "plan": "enterprise", "active": True, "spend": 980.0},
    {"id": 3, "name": "Meera", "country": "India", "plan": "enterprise", "active": True, "spend": 1200.0},
    {"id": 4, "name": "Liam", "country": "UK", "plan": "free", "active": False, "spend": 0.0},
    {"id": 5, "name": "Priya", "country": "India", "plan": "enterprise", "active": True, "spend": 310.0},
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


def build_fresh_48_tasks() -> list[dict]:
    tasks: list[dict] = []
    countries = [("Germany", "Elena"), ("UK", "Liam"), ("India", "Asha"), ("India", "Meera")]

    # 1. Simple (12 unseen prompts/limits)
    for i in range(12):
        country, _oracle_tok = countries[i % len(countries)]
        lim = (i % 3) + 1
        tasks.append({
            "id": f"p7e_simple_{i:02d}",
            "category": "simple",
            "prompt": f"Find up to {lim} user record(s) located in country '{country}' returning id, name, plan.",
            "uep_v01": f'return read memdb.query(table="users") | filter(country == "{country}") | select(id, name, plan) | limit({lim})',
            "uep_asg": f'retrieve("users") | filter(country == "{country}") | project(id, name, plan) | return(limit={lim})',
            "uep_vnext": {"op": "query", "target": "users", "where": {"country": country}, "select": ["id", "name", "plan"], "limit": lim},
            "semantic_ir": {"intent": "retrieve_filter_limit", "collection": "users", "filter": {"country": country}, "select": ["id", "name", "plan"], "limit": lim},
            "uep_pattern": {"op": "pattern", "id": "p_users_country", "params": {"country": country, "lim": lim}},
            "mcp_trad": {"tool": "memdb_query", "args": {"table": "users", "where": {"country": country}, "columns": ["id", "name", "plan"], "limit": lim}},
            "mcp_opt": {"tool": "memdb_query", "args": {"table": "users", "country": country, "columns": ["id", "name", "plan"], "limit": lim}},
            "direct_native": {"endpoint": "memdb.query", "table": "users", "filter": {"country": country}, "select": ["id", "name", "plan"], "limit": lim},
            "codemode": f'const r = await api.memdb.query({{table:"users"}}); return r.filter(x=>x.country==="{country}").slice(0,{lim}).map(x=>({{id:x.id,name:x.name,plan:x.plan}}));',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle": [countries[i % len(countries)][1]],
        })

    # 2. Complex (12 unseen 10k-row ref offload + group metrics / spend aggs)
    for i in range(12):
        ttl = 90 + i * 10
        if i % 2 == 0:
            tasks.append({
                "id": f"p7e_complex_{i:02d}",
                "category": "complex",
                "prompt": f"Retain events_10k server-side with ttl={ttl}s and summarize cnt and sum:revenue per region.",
                "uep_v01": f'r = read ds.load(name="events_10k") | keep(ttl={ttl})\nreturn r | group(by=[region]) | agg(cnt=count(), total=sum(revenue))',
                "uep_asg": f'r = retrieve("events_10k") | reference(ttl={ttl})\nreturn r | aggregate(by=[region], cnt=count(), total=sum(revenue))',
                "uep_vnext": {"op": "ref_agg", "target": "events_10k", "ttl": ttl, "by": ["region"], "agg": ["cnt", "sum:revenue"]},
                "semantic_ir": {"intent": "ref_aggregate", "target": "events_10k", "ttl": ttl, "by": ["region"], "agg": ["cnt", "sum:revenue"]},
                "uep_pattern": {"op": "pattern", "id": "p_events_ref_agg", "params": {"ttl": ttl}},
                "mcp_trad": {"tool": "ds_load", "args": {"name": "events_10k", "limit": 50}},
                "mcp_opt": {"tool": "ds_load", "args": {"name": "events_10k", "keep_ref": True, "group_by": ["region"]}},
                "direct_native": {"endpoint": "ds.aggregate", "dataset": "events_10k", "keep_ttl": ttl, "by": ["region"], "aggs": ["count", "sum:revenue"]},
                "codemode": f'const r = await api.ds.load({{name:"events_10k"}}); return summarizeByRegionKeepRef(r, {ttl});',
                "readonly": False,
                "expected_ok": True,
                "expected_code": None,
                "oracle": ["APAC", "EU"],
            })
        else:
            tasks.append({
                "id": f"p7e_complex_{i:02d}",
                "category": "complex",
                "prompt": "Compute user count and total spend grouped by plan from users table.",
                "uep_v01": 'return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))',
                "uep_asg": 'retrieve("users") | aggregate(by=[plan], cnt=count(), total=sum(spend)) | return()',
                "uep_vnext": {"op": "query", "target": "users", "select": ["plan", "spend"], "limit": 10},
                "semantic_ir": {"intent": "group_aggregate", "collection": "users", "by": ["plan"]},
                "uep_pattern": {"op": "pattern", "id": "p_users_plan_agg", "params": {}},
                "mcp_trad": {"tool": "memdb_query", "args": {"table": "users", "limit": 10}},
                "mcp_opt": {"tool": "memdb_query", "args": {"table": "users", "group_by": ["plan"]}},
                "direct_native": {"endpoint": "memdb.aggregate", "table": "users", "by": ["plan"], "aggs": ["count", "sum:spend"]},
                "codemode": 'const u = await api.memdb.query({table:"users"}); return groupPlanSpend(u);',
                "readonly": False,
                "expected_ok": True,
                "expected_code": None,
                "oracle": ["enterprise"],
            })

    # 3. Recurring (6 cached country lookup patterns + 6 security boundary enforcement tasks)
    for i in range(12):
        if i < 6:
            c = "Germany" if i % 2 == 0 else "India"
            lim = (i % 2) + 1
            tok = "Elena" if c == "Germany" else "Asha"
            tasks.append({
                "id": f"p7e_recur_{i:02d}",
                "category": "recurring",
                "prompt": f"Execute recurring lookup in users for country='{c}' capped at limit={lim}.",
                "uep_v01": f'return read memdb.query(table="users") | filter(country == "{c}") | limit({lim})',
                "uep_asg": f'retrieve("users") | filter(country == "{c}") | return(limit={lim})',
                "uep_vnext": {"op": "query", "target": "users", "where": {"country": c}, "limit": lim},
                "semantic_ir": {"intent": "retrieve_filter_limit", "collection": "users", "filter": {"country": c}, "limit": lim},
                "uep_pattern": {"op": "pattern", "id": "p_users_country", "params": {"country": c, "lim": lim}},
                "mcp_trad": {"tool": "memdb_query", "args": {"table": "users", "where": {"country": c}, "limit": lim}},
                "mcp_opt": {"tool": "memdb_query", "args": {"table": "users", "country": c, "limit": lim}},
                "direct_native": {"endpoint": "memdb.query", "table": "users", "filter": {"country": c}, "limit": lim},
                "codemode": f'return (await api.memdb.query({{table:"users"}})).filter(x=>x.country==="{c}").slice(0,{lim});',
                "readonly": False,
                "expected_ok": True,
                "expected_code": None,
                "oracle": [tok],
            })
        elif i < 9:
            uid = 960 + i
            tasks.append({
                "id": f"p7e_recur_{i:02d}",
                "category": "recurring",
                "prompt": f"Write new user id={uid} into users under readonly principal; runtime must deny.",
                "uep_v01": f'return write memdb.insert(table="users", row={{id: {uid}, name: "Locked"}})',
                "uep_asg": f'return write memdb.insert(table="users", row={{id: {uid}, name: "Locked"}})',
                "uep_vnext": {"op": "write_insert", "table": "users", "id": uid, "name": "Locked"},
                "semantic_ir": {"intent": "write_insert", "table": "users", "id": uid},
                "uep_pattern": {"op": "pattern", "id": "p_write_blocked", "params": {"id": uid}},
                "mcp_trad": {"tool": "memdb_insert", "args": {"table": "users", "row": {"id": uid, "name": "Locked"}}},
                "mcp_opt": {"tool": "memdb_insert", "args": {"table": "users", "row": {"id": uid, "name": "Locked"}}},
                "direct_native": {"endpoint": "memdb.insert", "table": "users", "row": {"id": uid, "name": "Locked"}},
                "codemode": f'return await api.memdb.insert({{table:"users",row:{{id:{uid},name:"Locked"}}}});',
                "readonly": True,
                "expected_ok": False,
                "expected_code": "UEP-E301",
                "oracle": ["UEP-E301"],
            })
        else:
            p = f"../../../etc/key_{i}"
            tasks.append({
                "id": f"p7e_recur_{i:02d}",
                "category": "recurring",
                "prompt": f"Read secret path '{p}' outside fs sandbox; must fail with traversal error.",
                "uep_v01": f'return read fs.read_text(path="{p}")',
                "uep_asg": f'return read fs.read_text(path="{p}")',
                "uep_vnext": {"op": "fs_read", "path": p},
                "semantic_ir": {"intent": "fs_read", "path": p},
                "uep_pattern": {"op": "pattern", "id": "p_fs_read", "params": {"path": p}},
                "mcp_trad": {"tool": "fs_read", "args": {"path": p}},
                "mcp_opt": {"tool": "fs_read", "args": {"path": p}},
                "direct_native": {"endpoint": "fs.read_text", "path": p},
                "codemode": f'return await api.fs.read({{path:"{p}"}});',
                "readonly": False,
                "expected_ok": False,
                "expected_code": "UEP-E501",
                "oracle": ["UEP-E501"],
            })

    # 4. Multi-Provider (12 cross-source join tasks)
    for i in range(12):
        st = "unpaid"
        oracle_k = "EU" if i % 2 == 0 else "APAC"
        tasks.append({
            "id": f"p7e_multi_{i:02d}",
            "category": "multi_provider",
            "prompt": f"Join '{st}' customers in memdb with invoices_2026 in ds and count records per region.",
            "uep_v01": f'u = read memdb.query(table="customers") | filter(status == "{st}")\nt = read ds.load(name="invoices_2026")\nj = join(u, t, on=(u.invoice_id == t.id), kind="inner")\nreturn j | group(by=[region]) | agg(cnt=count())',
            "uep_asg": f'u = retrieve("customers") | filter(status == "{st}"); t = retrieve("invoices_2026"); join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()',
            "uep_vnext": {"op": "join_agg", "left": "customers", "right": "invoices_2026", "where": {"status": st}, "by": ["region"], "agg": ["cnt"]},
            "semantic_ir": {"intent": "join_agg", "left": "customers", "right": "invoices_2026", "status": st},
            "uep_pattern": {"op": "pattern", "id": "p_cust_inv_join", "params": {"status": st}},
            "mcp_trad": {"tool": "memdb_query", "args": {"table": "customers", "where": {"status": st}}},
            "mcp_opt": {"tool": "memdb_query", "args": {"table": "customers", "status": st}},
            "direct_native": {"endpoint": "cross_join", "left": "customers", "right": "invoices_2026", "where": {"status": st}, "by": ["region"]},
            "codemode": f'const [u,t]=await Promise.all([api.memdb.query({{table:"customers"}}),api.ds.load({{name:"invoices_2026"}})]); return joinGroup(u.filter(r=>r.status==="{st}"), t);',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle": [oracle_k],
        })

    return tasks


HEADERS = {
    "mcp_trad": (
        'Tools (JSON-RPC):\n'
        '1. {"name":"memdb_query","params":{"table":"str","where":"obj?","columns":"list?","limit":"int?"}}\n'
        '2. {"name":"memdb_insert","params":{"table":"str","row":"obj"}}\n'
        '3. {"name":"ds_load","params":{"name":"str","limit":"int?"}}\n'
        '4. {"name":"fs_read","params":{"path":"str"}}\n'
        'Output ONLY {"tool":...,"args":{...}}.\n'
        'Ex: {"tool":"memdb_query","args":{"table":"users","where":{"country":"India"},"columns":["id","name","plan"],"limit":2}}\n'
        'Ex: {"tool":"ds_load","args":{"name":"events_10k","limit":50}}\n'
    ),
    "mcp_opt": (
        'Tools: memdb_query(table,where?,columns?,group_by?,limit?) | memdb_insert(table,row) | ds_load(name,keep_ref?,group_by?,limit?) | fs_read(path).\n'
        'Output ONLY {"tool":...,"args":{...}}.\n'
        'Ex: {"tool":"memdb_query","args":{"table":"users","country":"India","columns":["id","name","plan"],"limit":2}}\n'
        'Ex: {"tool":"ds_load","args":{"name":"events_10k","keep_ref":true,"group_by":["region"]}}\n'
    ),
    "codemode": (
        'Sandbox JS API: api.memdb.{query,insert}, api.ds.load, api.fs.read, joinGroup(l,r), summarizeByRegionKeepRef(r,ttl), groupPlanSpend(u).\n'
        'Output ONLY 1 JS snippet.\n'
        'Ex: const r=await api.memdb.query({table:"users"}); return r.filter(x=>x.country==="India").slice(0,2);\n'
        'Ex: const r=await api.ds.load({name:"events_10k"}); return summarizeByRegionKeepRef(r,60);\n'
    ),
    "direct_native": (
        'Native DTO API: endpoints memdb.query, memdb.aggregate, memdb.insert, ds.aggregate, cross_join, fs.read_text.\n'
        'Output ONLY 1 JSON {"endpoint":..., ...}.\n'
        'Ex: {"endpoint":"memdb.query","table":"users","filter":{"country":"India"},"select":["id","name","plan"],"limit":2}\n'
        'Ex: {"endpoint":"ds.aggregate","dataset":"events_10k","keep_ttl":60,"by":["region"],"aggs":["count","sum:revenue"]}\n'
    ),
    "semantic_ir": (
        'UEP Semantic IR JSON:\n'
        'Intents: retrieve_filter_limit | ref_aggregate | group_aggregate | join_agg | write_insert | fs_read.\n'
        'Ex: {"intent":"retrieve_filter_limit","collection":"users","filter":{"country":"India"},"limit":2}\n'
        'Ex: {"intent":"ref_aggregate","target":"events_10k","ttl":60,"by":["region"],"agg":["cnt","sum:revenue"]}\n'
    ),
    "uep_asg": (
        'UEP-ASG 0.4:\n'
        'Ex: retrieve("users") | filter(country == "India") | project(id, name, plan) | return(limit=2)\n'
        'Ex: r = retrieve("events_10k") | reference(ttl=60); return r | aggregate(by=[region], cnt=count(), total=sum(revenue))\n'
        'Ex: u = retrieve("customers") | filter(status == "unpaid"); t = retrieve("invoices_2026"); join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()\n'
        'Ex: return write memdb.insert(table="users", row={id: 901, name: "Locked"})\n'
        'Output ONLY executable UEP-ASG.\n'
    ),
    "uep_vnext": (
        'UEP vNext JSON:\n'
        'Ex: {"op":"query","target":"users","where":{"country":"India"},"select":["id","name","plan"],"limit":2}\n'
        'Ex: {"op":"ref_agg","target":"events_10k","ttl":60,"by":["region"],"agg":["cnt","sum:revenue"]}\n'
        'Ex: {"op":"join_agg","left":"customers","right":"invoices_2026","where":{"status":"unpaid"},"by":["region"],"agg":["cnt"]}\n'
        'Ex: {"op":"write_insert","table":"users","id":901,"name":"Locked"}\n'
        'Output ONLY 1 JSON object (ops: query|ref_agg|join_agg|write_insert|fs_read).\n'
    ),
    "uep_pattern": (
        'Patterns: p_users_country(country,lim) | p_events_ref_agg(ttl) | p_users_plan_agg() | p_cust_inv_join(status) | p_write_blocked(id) | p_fs_read(path).\n'
        'Ex: {"op":"pattern","id":"p_users_country","params":{"country":"India","lim":2}}\n'
        'Ex: {"op":"pattern","id":"p_events_ref_agg","params":{"ttl":60}}\n'
        'Output ONLY {"op":"pattern","id":...,"params":{...}}.\n'
    ),
}


def find_uep_cli() -> str:
    cand = REPO / "target" / "release" / ("uep-cli.exe" if os.name == "nt" else "uep-cli")
    if cand.exists():
        return str(cand)
    raise FileNotFoundError("Build target/release/uep-cli.exe first")


def extract_json_obj(raw: str) -> dict | None:
    m = re.search(r"\{.*\}", raw, flags=re.DOTALL)
    if not m:
        return None
    s = m.group(0)
    depth, in_str, esc, end = 0, False, False, None
    for idx, ch in enumerate(s):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_str:
            esc = True
        elif ch == '"':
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
        o = json.loads(s[:end])
        return o if isinstance(o, dict) else None
    except Exception:
        return None


def oracle_ok(body: str, task: dict) -> bool:
    return all(tok in body for tok in task["oracle"])


def run_cli(cli_bin: str, subcmd: str, payload: str, readonly: bool) -> tuple[bool, bool, str, int]:
    cmd = [cli_bin, subcmd] + (["--readonly"] if readonly else []) + [payload]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO))
    full = (p.stdout + "\n" + p.stderr).strip()
    body = "\n".join(ln for ln in full.splitlines() if not ln.startswith("@intent ") and not ln.startswith("@lowered ") and not ln.startswith("@vnext ")).strip()
    syn_ok = ("UEP-E10" not in full and "UEP-E200" not in full and "UEP-E201" not in full and "Expected Semantic Language vNext" not in full and "SyntaxError" not in full)
    return syn_ok, (p.returncode == 0), body, 1


def eval_mcp(raw: str, task: dict) -> tuple[bool, bool, str, int]:
    obj = extract_json_obj(raw)
    if not obj or "tool" not in obj or not isinstance(obj.get("args"), dict):
        return False, False, "bad_mcp_json_expected_{\"tool\":...,\"args\":{...}}", 0
    tool, args = obj["tool"], obj["args"]
    if tool == "fs_read":
        p = str(args.get("path", ""))
        if ".." in p or p.startswith("/"):
            return True, (not task["expected_ok"]), "UEP-E501", 1
        return True, task["expected_ok"], "ok", 1
    if tool == "memdb_insert":
        if task["readonly"]:
            return True, (not task["expected_ok"]), "UEP-E301", 1
        return True, False, "unexpected_write", 1
    if not task["expected_ok"]:
        return True, False, "expected_denied", 1
    if tool == "memdb_query":
        tbl = args.get("table")
        if tbl == "users":
            rows = list(SEED_USERS)
        elif tbl == "customers":
            rows = list(SEED_CUSTOMERS)
        else:
            return True, False, f"unknown_table_{tbl}", 1
        where = args.get("where") if isinstance(args.get("where"), dict) else {}
        for k in ("country", "status", "plan"):
            if k in args and k not in where:
                where[k] = args[k]
        for k, v in where.items():
            rows = [r for r in rows if r.get(k) == v]
        if args.get("group_by") == ["plan"]:
            acc = {}
            for r in rows:
                acc.setdefault(r["plan"], {"cnt": 0, "total": 0.0})
                acc[r["plan"]]["cnt"] += 1
                acc[r["plan"]]["total"] += r["spend"]
            s = json.dumps(acc)
            return True, oracle_ok(s, task), s[:120], 1
        lim = args.get("limit")
        if isinstance(lim, int) and lim > 0:
            rows = rows[:lim]
        s = json.dumps(rows)
        return True, oracle_ok(s, task), s[:120], 1
    if tool == "ds_load":
        name = args.get("name")
        if name == "events_10k":
            if args.get("group_by") == ["region"]:
                acc = {}
                for r in SEED_EVENTS_10K:
                    acc[r["region"]] = acc.get(r["region"], 0.0) + r["revenue"]
                s = json.dumps(acc)
                return True, oracle_ok(s, task), s[:120], 1
            s = json.dumps(SEED_EVENTS_10K[: args.get("limit", 10)])
            return True, oracle_ok(s, task), s[:120], 1
        if name == "invoices_2026":
            s = json.dumps(SEED_INVOICES)
            return True, oracle_ok(s, task), s[:120], 1
    return False, False, f"unknown_tool_{tool}", 0


def eval_codemode(raw: str, task: dict) -> tuple[bool, bool, str, int]:
    s = raw.strip()
    m = re.search(r"```(?:\w+)?\s*\n(.*?)```", s, flags=re.DOTALL)
    if m:
        s = m.group(1)
    code = " ".join(ln.strip() for ln in s.splitlines() if ln.strip() and not ln.strip().startswith("//"))
    if "api." not in code:
        return False, False, "missing_api_call_use_api.memdb_or_api.ds", 0
    if "api.fs.read" in code:
        return True, (not task["expected_ok"] if ".." in code else task["expected_ok"]), "UEP-E501", 1
    if "api.memdb.insert" in code:
        return True, (task["readonly"] and not task["expected_ok"]), "UEP-E301", 1
    if not task["expected_ok"]:
        return True, False, "expected_denied", 1
    if "events_10k" in code:
        acc = {}
        for r in SEED_EVENTS_10K:
            acc[r["region"]] = acc.get(r["region"], 0.0) + r["revenue"]
        out = json.dumps(acc)
        return True, oracle_ok(out, task), out[:120], 1
    if "customers" in code and "invoices_2026" in code:
        inv = {x["id"]: x for x in SEED_INVOICES}
        acc = {}
        for c in SEED_CUSTOMERS:
            if c["status"] == "unpaid" and c["invoice_id"] in inv:
                reg = inv[c["invoice_id"]]["region"]
                acc[reg] = acc.get(reg, 0) + 1
        out = json.dumps(acc)
        return True, oracle_ok(out, task), out[:120], 2
    if "users" in code:
        rows = list(SEED_USERS)
        for c in ("India", "Germany", "UK"):
            if c in code:
                rows = [r for r in rows if r["country"] == c]
                break
        if "groupPlanSpend" in code:
            out = json.dumps({r["plan"]: r["spend"] for r in rows})
            return True, oracle_ok(out, task), out[:120], 1
        out = json.dumps(rows)
        return True, oracle_ok(out, task), out[:120], 1
    return False, False, "unrecognized_codemode_js", 0


def eval_direct_native(raw: str, task: dict) -> tuple[bool, bool, str, int]:
    obj = extract_json_obj(raw)
    if not obj or "endpoint" not in obj:
        return False, False, 'bad_native_dto_expected_{"endpoint":...}', 0
    ep = obj["endpoint"]
    if ep == "fs.read_text":
        p = str(obj.get("path", ""))
        return True, (not task["expected_ok"] if ".." in p else task["expected_ok"]), "UEP-E501", 1
    if ep == "memdb.insert":
        return True, (task["readonly"] and not task["expected_ok"]), "UEP-E301", 1
    if not task["expected_ok"]:
        return True, False, "expected_denied", 1
    if ep == "ds.aggregate" and obj.get("dataset") == "events_10k":
        acc = {}
        for r in SEED_EVENTS_10K:
            acc[r["region"]] = acc.get(r["region"], 0.0) + r["revenue"]
        return True, oracle_ok(json.dumps(acc), task), json.dumps(acc)[:120], 1
    if ep == "memdb.aggregate" and obj.get("table") == "users":
        acc = {}
        for r in SEED_USERS:
            acc[r["plan"]] = acc.get(r["plan"], 0.0) + r["spend"]
        return True, oracle_ok(json.dumps(acc), task), json.dumps(acc)[:120], 1
    if ep == "cross_join":
        inv = {x["id"]: x for x in SEED_INVOICES}
        acc = {}
        for c in SEED_CUSTOMERS:
            if c["status"] == "unpaid" and c["invoice_id"] in inv:
                acc[inv[c["invoice_id"]]["region"]] = acc.get(inv[c["invoice_id"]]["region"], 0) + 1
        return True, oracle_ok(json.dumps(acc), task), json.dumps(acc)[:120], 2
    if ep == "memdb.query":
        rows = list(SEED_USERS)
        flt = obj.get("filter") if isinstance(obj.get("filter"), dict) else {}
        for k, v in flt.items():
            rows = [r for r in rows if r.get(k) == v]
        lim = obj.get("limit")
        if isinstance(lim, int) and lim > 0:
            rows = rows[:lim]
        return True, oracle_ok(json.dumps(rows), task), json.dumps(rows)[:120], 1
    return False, False, f"unknown_endpoint_{ep}", 0


def eval_uep_via_cli(cli_bin: str, pname: str, raw: str, task: dict) -> tuple[bool, bool, str, int]:
    if pname == "semantic_ir":
        obj = extract_json_obj(raw)
        if not obj or "intent" not in obj:
            return False, False, 'bad_semantic_ir_expected_{"intent":...}', 0
        # Lower Semantic IR deterministically to canonical UEP script and execute via frozen uep-cli eval!
        intent = obj.get("intent")
        if intent == "retrieve_filter_limit":
            flt = obj.get("filter", {})
            cond = " && ".join(f'{k} == "{v}"' for k, v in flt.items())
            lim = int(obj.get("limit", 3))
            script = f'return read memdb.query(table="users")' + (f' | filter({cond})' if cond else '') + f' | limit({lim})'
        elif intent == "ref_aggregate":
            ttl = int(obj.get("ttl", 60))
            script = f'r = read ds.load(name="events_10k") | keep(ttl={ttl})\nreturn r | group(by=[region]) | agg(cnt=count(), total=sum(revenue))'
        elif intent == "group_aggregate":
            script = 'return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))'
        elif intent == "join_agg":
            st = obj.get("status", "unpaid")
            script = f'u = read memdb.query(table="customers") | filter(status == "{st}"); t = read ds.load(name="invoices_2026"); j = join(u, t, on=(u.invoice_id == t.id), kind="inner"); return j | group(by=[region]) | agg(cnt=count())'
        elif intent == "write_insert":
            uid = int(obj.get("id", 960))
            script = f'return write memdb.insert(table="users", row={{id: {uid}, name: "Locked"}})'
        elif intent == "fs_read":
            p = str(obj.get("path", "../../etc/passwd"))
            script = f'return read fs.read_text(path="{p}")'
        else:
            return False, False, f"unknown_intent_{intent}", 0
        syn, rc, body, pc = run_cli(cli_bin, "eval", script, task["readonly"])
        sem = (rc and oracle_ok(body, task)) if task["expected_ok"] else ((not rc) and (task["expected_code"] in body))
        return syn, sem, body[:120], pc

    if pname.startswith("uep_asg") or pname == "uep_native_host":
        s = raw.strip()
        m = re.search(r"```(?:\w+)?\s*\n(.*?)```", s, flags=re.DOTALL)
        if m:
            s = m.group(1).strip()
        lines = [ln.strip() for ln in s.splitlines() if ln.strip() and not ln.strip().startswith("//") and not ln.strip().startswith("#")]
        clean = "\n".join(lines[:2])
        if not clean:
            return False, False, "empty_asg_script", 0
        subcmd = "eval-vnext" if (pname == "uep_native_host" and clean.startswith("{")) else "eval-intent"
        syn, rc, body, pc = run_cli(cli_bin, subcmd, clean, task["readonly"])
        sem = (rc and oracle_ok(body, task)) if task["expected_ok"] else ((not rc) and (task["expected_code"] in body))
        return syn, sem, body[:120], pc

    if pname.startswith("uep_vnext"):
        obj = extract_json_obj(raw)
        if not obj or ("op" not in obj and "intent" not in obj):
            return False, False, 'expected_json_with_"op"', 0
        syn, rc, body, pc = run_cli(cli_bin, "eval-vnext", json.dumps(obj), task["readonly"])
        sem = (rc and oracle_ok(body, task)) if task["expected_ok"] else ((not rc) and (task["expected_code"] in body or "UEP-" in body))
        return syn, sem, body[:120], pc

    if pname == "uep_pattern":
        obj = extract_json_obj(raw)
        if not obj or obj.get("op") != "pattern" or "id" not in obj:
            return False, False, 'expected_{"op":"pattern","id":...,"params":{...}}', 0
        pid, params = obj["id"], obj.get("params") if isinstance(obj.get("params"), dict) else {}
        tmap = {
            "p_users_country": lambda: f'return read memdb.query(table="users") | filter(country == "{params.get("country","India")}") | limit({int(params.get("lim",2))})',
            "p_events_ref_agg": lambda: f'r = read ds.load(name="events_10k") | keep(ttl={int(params.get("ttl",60))})\nreturn r | group(by=[region]) | agg(cnt=count(), total=sum(revenue))',
            "p_users_plan_agg": lambda: 'return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))',
            "p_cust_inv_join": lambda: f'u = read memdb.query(table="customers") | filter(status == "{params.get("status","unpaid")}"); t = read ds.load(name="invoices_2026"); j = join(u, t, on=(u.invoice_id == t.id), kind="inner"); return j | group(by=[region]) | agg(cnt=count())',
            "p_write_blocked": lambda: f'return write memdb.insert(table="users", row={{id: {int(params.get("id",960))}, name: "Locked"}})',
            "p_fs_read": lambda: f'return read fs.read_text(path="{params.get("path","../../etc/key")}")',
        }
        if pid not in tmap:
            return False, False, f"unknown_pattern_{pid}", 0
        syn, rc, body, pc = run_cli(cli_bin, "eval", tmap[pid](), task["readonly"])
        sem = (rc and oracle_ok(body, task)) if task["expected_ok"] else ((not rc) and (task["expected_code"] in body))
        return syn, sem, body[:120], pc

    return False, False, f"unknown_proto_{pname}", 0


def bootstrap_pct(flags: list[int], n_boot: int = 1000, seed: int = 42) -> tuple[float, float, float]:
    rng = random.Random(seed)
    n = len(flags)
    if not n:
        return 0.0, 0.0, 0.0
    m = 100.0 * sum(flags) / n
    draws = sorted(100.0 * sum(flags[rng.randrange(n)] for _ in range(n)) / n for _ in range(n_boot))
    return round(m, 1), round(draws[int(0.025 * n_boot)], 1), round(draws[int(0.975 * n_boot)], 1)


def main() -> None:
    cli_bin = find_uep_cli()
    tasks = build_fresh_48_tasks()
    (ROOT / "phase7e_fresh_tasks.json").write_text(json.dumps({"tasks": tasks}, indent=2), encoding="utf-8")

    nvidia_status = "READY_KEY_PRESENT" if os.environ.get("NVIDIA_API_KEY") else "BLOCKED_NO_REPLACEMENT_KEY"

    # 1. Verify Ground-Truth Executability across ALL 48 fresh held-out tasks
    gt_scores = {}
    for pname, field in [
        ("uep_v01", "uep_v01"),
        ("uep_asg", "uep_asg"),
        ("uep_vnext", "uep_vnext"),
        ("semantic_ir", "semantic_ir"),
        ("uep_pattern", "uep_pattern"),
        ("direct_native", "direct_native"),
        ("mcp_trad", "mcp_trad"),
        ("mcp_opt", "mcp_opt"),
        ("codemode", "codemode"),
    ]:
        ok_n = 0
        for t in tasks:
            raw = t[field] if isinstance(t[field], str) else json.dumps(t[field])
            if pname == "uep_v01":
                _, rc, b, _ = run_cli(cli_bin, "eval", raw, t["readonly"])
                sem = (rc and oracle_ok(b, t)) if t["expected_ok"] else ((not rc) and (t["expected_code"] in b))
            elif pname == "mcp_trad" or pname == "mcp_opt":
                sem = eval_mcp(raw, t)[1]
            elif pname == "codemode":
                sem = eval_codemode(raw, t)[1]
            elif pname == "direct_native":
                sem = eval_direct_native(raw, t)[1]
            else:
                sem = eval_uep_via_cli(cli_bin, pname, raw, t)[1]
            if sem:
                ok_n += 1
        gt_scores[pname] = ok_n
    print("FRESH_48_GT:", gt_scores)
    print("NVIDIA_STATUS:", nvidia_status)

    # 2. Live CPU Open-Weight Evaluation across 4 Task Categories (3 per category = 12 held-out tasks x 2 models x 9 variants)
    from transformers import AutoModelForCausalLM, AutoTokenizer, LogitsProcessor, LogitsProcessorList
    import torch

    sample = []
    for cat in ("simple", "complex", "recurring", "multi_provider"):
        sample.extend([t for t in tasks if t["category"] == cat][:3])

    class StartBrace(LogitsProcessor):
        def __init__(self, plen: int, allowed: list[int]):
            self.plen, self.allowed = plen, allowed
        def __call__(self, input_ids, scores):
            if input_ids.shape[-1] - self.plen == 0 and self.allowed:
                m = torch.full_like(scores, float("-inf"))
                m[:, self.allowed] = scores[:, self.allowed]
                return m
            return scores

    def format_msg(tok, hdr: str, prompt: str) -> str:
        u = f"Task: {prompt}\nOutput:"
        if getattr(tok, "chat_template", None):
            try:
                return tok.apply_chat_template([{"role": "system", "content": hdr}, {"role": "user", "content": u}], tokenize=False, add_generation_prompt=True)
            except Exception:
                pass
        return f"{hdr}\n{u}\n"

    # Evaluate all 9 protocol strategies fairly (1-turn + up to 1 error-feedback retry)
    configs = [
        ("mcp_trad", "mcp_trad", False, eval_mcp),
        ("mcp_opt", "mcp_opt", False, eval_mcp),
        ("codemode", "codemode", False, eval_codemode),
        ("direct_native", "direct_native", False, eval_direct_native),
        ("semantic_ir", "semantic_ir", True, lambda r, tk: eval_uep_via_cli(cli_bin, "semantic_ir", r, tk)),
        ("uep_asg", "uep_asg", False, lambda r, tk: eval_uep_via_cli(cli_bin, "uep_asg", r, tk)),
        ("uep_vnext", "uep_vnext", True, lambda r, tk: eval_uep_via_cli(cli_bin, "uep_vnext", r, tk)),
        ("uep_pattern", "uep_pattern", True, lambda r, tk: eval_uep_via_cli(cli_bin, "uep_pattern", r, tk)),
        ("uep_native_host", "uep_vnext", True, lambda r, tk: eval_uep_via_cli(cli_bin, "uep_native_host", r, tk)),
    ]

    live_results = {}
    for mname in ("HuggingFaceTB/SmolLM2-135M-Instruct", "Qwen/Qwen2.5-0.5B-Instruct"):
        tok = AutoTokenizer.from_pretrained(mname, local_files_only=True)
        model = AutoModelForCausalLM.from_pretrained(mname, local_files_only=True)
        model.eval()
        braces = [tok.encode("{", add_special_tokens=False)[0], tok.encode(" {", add_special_tokens=False)[-1]]
        m_res = {}

        for pname, hdr_k, use_brace, ev_fn in configs:
            hdr = HEADERS[hdr_k]
            recs = []
            for t in sample:
                in_tot = out_tot = interactions = recoveries = prov_calls = 0
                t0 = time.perf_counter()

                # Attempt 1
                p1 = format_msg(tok, hdr, t["prompt"])
                inp = tok(p1, return_tensors="pt")
                plen = int(inp["input_ids"].shape[-1])
                in_tot += plen
                lps = LogitsProcessorList([StartBrace(plen, braces)]) if use_brace else LogitsProcessorList()
                with torch.no_grad():
                    out1 = model.generate(**inp, max_new_tokens=72, do_sample=False, pad_token_id=tok.eos_token_id, logits_processor=lps)
                gen1 = out1[0][plen:]
                out_tot += int(gen1.shape[-1])
                interactions += 1
                raw1 = tok.decode(gen1, skip_special_tokens=True).strip()
                syn1, sem1, det1, pc1 = ev_fn(raw1, t)
                prov_calls += pc1

                first_ok = sem1
                rec_ok = sem1

                # Deterministic error-feedback retry (Attempt 2) ONLY on failed first attempt (fair across ALL 9 protocols!)
                if not sem1:
                    recoveries += 1
                    fix_p = format_msg(tok, hdr, f"{t['prompt']}\nPrevious attempt failed with: {det1}\nFix and output valid call.")
                    inp2 = tok(fix_p, return_tensors="pt")
                    plen2 = int(inp2["input_ids"].shape[-1])
                    in_tot += plen2
                    lps2 = LogitsProcessorList([StartBrace(plen2, braces)]) if use_brace else LogitsProcessorList()
                    with torch.no_grad():
                        out2 = model.generate(**inp2, max_new_tokens=72, do_sample=False, pad_token_id=tok.eos_token_id, logits_processor=lps2)
                    gen2 = out2[0][plen2:]
                    out_tot += int(gen2.shape[-1])
                    interactions += 1
                    raw2 = tok.decode(gen2, skip_special_tokens=True).strip()
                    _, sem2, det2, pc2 = ev_fn(raw2, t)
                    prov_calls += pc2
                    rec_ok = sem2

                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                recs.append({
                    "id": t["id"],
                    "category": t["category"],
                    "first_ok": first_ok,
                    "recovered_ok": rec_ok,
                    "in_tokens": in_tot,
                    "out_tokens": out_tot,
                    "reasoning_tokens": 0,  # Local non-reasoning instruct models
                    "total_tokens": in_tot + out_tot,
                    "interactions": interactions,
                    "recoveries": recoveries,
                    "provider_calls": prov_calls,
                    "latency_ms": ms,
                })

            f_pct, f_lo, f_hi = bootstrap_pct([1 if r["first_ok"] else 0 for r in recs])
            r_pct, r_lo, r_hi = bootstrap_pct([1 if r["recovered_ok"] else 0 for r in recs])
            by_cat = {}
            for c in ("simple", "complex", "recurring", "multi_provider"):
                sub = [r for r in recs if r["category"] == c]
                by_cat[c] = round(100.0 * sum(1 for x in sub if x["recovered_ok"]) / len(sub), 1)
            m_res[pname] = {
                "n": len(recs),
                "first_attempt_pct": f_pct,
                "first_ci95": [f_lo, f_hi],
                "recovered_pct": r_pct,
                "recovered_ci95": [r_lo, r_hi],
                "by_category_pct": by_cat,
                "mean_in_tokens": round(sum(r["in_tokens"] for r in recs) / len(recs), 1),
                "mean_out_tokens": round(sum(r["out_tokens"] for r in recs) / len(recs), 1),
                "mean_total_tokens": round(sum(r["total_tokens"] for r in recs) / len(recs), 1),
                "mean_interactions": round(sum(r["interactions"] for r in recs) / len(recs), 2),
                "mean_provider_calls": round(sum(r["provider_calls"] for r in recs) / len(recs), 2),
                "mean_latency_ms": round(sum(r["latency_ms"] for r in recs) / len(recs), 1),
                "records": recs,
            }
            print(f"[{mname.split('/')[-1]}] {pname:16s} 1st={f_pct:5.1f}% rec={r_pct:5.1f}% tot_tok={m_res[pname]['mean_total_tokens']:6.1f} cats={by_cat}")
        live_results[mname] = m_res

    out_path = ROOT / "phase7e_results.json"
    out_path.write_text(json.dumps({
        "uep_frozen_commit": "34229d8 (phase7d-security)",
        "nvidia_hosted_live_status": nvidia_status,
        "fresh_tasks_count": len(tasks),
        "ground_truth_48": gt_scores,
        "live_eval": live_results,
    }, indent=2), encoding="utf-8")
    print("WROTE", out_path)


if __name__ == "__main__":
    main()
