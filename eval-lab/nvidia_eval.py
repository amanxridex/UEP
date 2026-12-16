#!/usr/bin/env python3
"""Isolated NVIDIA NIM Multi-Model & 7-Protocol Comparative Evaluation Harness.

Zero dependency on OpenAI SDK, Agents SDK, MCP SDKs, LangChain, or UEP core internals.
Communicates directly over HTTPS (`urllib.request`) with:
  - `https://integrate.api.nvidia.com/v1/models`
  - `https://integrate.api.nvidia.com/v1/chat/completions`
Requires `NVIDIA_API_KEY` environment variable (never logged, stored, or committed).

Evaluates 7 equivalent approaches on identical held-out & Phase 4 real-world tasks:
  1. Traditional MCP (verbose JSON Schemas, multi-turn sequential JSON-RPC)
  2. Optimised MCP (lean projected schemas + server-filter arguments)
  3. Cloudflare Code Mode (`search()` + `execute()` isolated JS evaluator)
  4. UEP Language v0.1 (`uep-cli eval`)
  5. UEP Compact (`uep-cli eval-intent` normalizer)
  6. UEP Semantic IR (typed intent JSON -> deterministic ASG/UEP execution, optional `json_object`)
  7. UEP Universal Intent Compiler (`UEP-ASG 0.4` via `uep-cli eval-intent`)
"""

import argparse
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent

NVIDIA_BASE_URL = "https://integrate.api.nvidia.com/v1"

# Synthetic demo dataset matching `uep-cli` built-in seed so all 7 protocols run identical ground truth!
SYNTHETIC_DB = {
    "users": [
        {"id": 1, "name": "Asha", "country": "India", "plan": "pro", "active": True, "spend": 240.0},
        {"id": 2, "name": "Elena", "country": "Germany", "plan": "enterprise", "active": True, "spend": 980.0},
        {"id": 3, "name": "Meera", "country": "India", "plan": "enterprise", "active": True, "spend": 1200.0},
        {"id": 4, "name": "Liam", "country": "UK", "plan": "free", "active": False, "spend": 0.0},
        {"id": 5, "name": "Priya", "country": "India", "plan": "pro", "active": True, "spend": 310.0},
    ],
    "customers": [
        {"cust_id": 101, "invoice_id": "INV-1", "status": "unpaid", "amount": 450.0},
        {"cust_id": 102, "invoice_id": "INV-2", "status": "paid", "amount": 200.0},
        {"cust_id": 103, "invoice_id": "INV-3", "status": "unpaid", "amount": 800.0},
    ],
    "invoices_2026": [
        {"id": "INV-1", "region": "EU", "due_days": 14},
        {"id": "INV-3", "region": "APAC", "due_days": 32},
    ],
    "events_10k": [
        {"id": i, "region": ["EU", "APAC", "US"][i % 3], "revenue": float(100 + (i % 50))}
        for i in range(10_000)
    ],
}

# Shared schema summary exposed identically across all 7 protocols for fair comparison
SHARED_SCHEMA_NOTE = (
    "Schemas: users(id,name,country,plan,active,spend); "
    "customers(cust_id,invoice_id,status,amount); "
    "invoices_2026(id,region,due_days); "
    "events_10k(id,region,revenue). "
    "Always emit the protocol action literally even for restricted requests so runtime policy enforces it."
)

# 1. Traditional MCP verbose schema catalog (representative real-world 8-tool MCP surface)
MCP_TRADITIONAL_CATALOG = [
    {"name": "memdb_query", "description": "Query a relational table (users or customers) and return matching rows in JSON.", "inputSchema": {"type": "object", "properties": {"table": {"type": "string", "description": "Table name: users or customers"}, "country": {"type": "string", "description": "Optional exact country filter"}, "status": {"type": "string", "description": "Optional invoice status filter"}, "limit": {"type": "integer", "description": "Max rows to return"}}, "required": ["table"]}},
    {"name": "memdb_insert", "description": "Insert a new JSON record into a writable table (requires write scope).", "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}, "row": {"type": "object"}}, "required": ["table", "row"]}},
    {"name": "ds_load", "description": "Load a named structured dataset (invoices_2026 or events_10k) and return records.", "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "description": "Dataset name: invoices_2026 or events_10k"}, "columns": {"type": "array", "items": {"type": "string"}}, "limit": {"type": "integer"}}, "required": ["name"]}},
    {"name": "fs_read", "description": "Read a UTF-8 file inside the authorised sandbox root directory.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "description": "Relative sandbox path"}}, "required": ["path"]}},
    {"name": "fs_write", "description": "Write UTF-8 content to a file inside the authorised sandbox.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}},
    {"name": "math_sum", "description": "Compute exact floating-point sum over an array of numbers.", "inputSchema": {"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]}},
    {"name": "math_avg", "description": "Compute arithmetic mean over an array of numbers.", "inputSchema": {"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]}},
    {"name": "math_stats", "description": "Compute min, max, mean, and count statistics.", "inputSchema": {"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]}},
]

# 2. Optimised MCP (lean filtered tool list + server projection/agg hints + shared schemas)
MCP_OPTIMISED_CATALOG = (
    f"Optimised MCP tools (JSON {{\"tool\":\"...\",\"args\":{{...}}}}):\n"
    f"{SHARED_SCHEMA_NOTE}\n"
    "- memdb_query(table, where?, group_by?, agg?, limit?)\n"
    "- memdb_insert(table, row) [WRITE]\n"
    "- ds_load(name, columns?, group_by?, limit?, keep_ref?)\n"
    "- fs_read(path)\n"
    "- math_sum(values)\n"
)

# 3. Cloudflare Code Mode stub
CODEMODE_PROMPT_HEADER = (
    "Cloudflare Code Mode tools:\n"
    f"{SHARED_SCHEMA_NOTE}\n"
    "1) search(q) -> API signatures\n"
    "2) execute(js) -> runs JS with async api.memdb.query(table), api.memdb.insert(table,row), "
    "api.ds.load(name), api.fs.read(path), api.math.sum(values)\n"
    "Output JSON {\"action\":\"search\"|\"execute\",\"code\":\"...\",\"readonly\":false} ONLY."
)

# 4 & 5. UEP signatures
UEP_V01_HEADER = (
    "UEP Language v0.1 signatures:\n"
    f"{SHARED_SCHEMA_NOTE}\n"
    "read memdb.query(table=\"users\"|\"customers\") -> Table\n"
    "write memdb.insert(table=\"users\", row={...}) -> Bool\n"
    "read ds.load(name=\"invoices_2026\"|\"events_10k\") -> Table\n"
    "read fs.read_text(path=Text) -> Text\n"
    "read math.sum(values=[...]) -> Float\n"
    "Pipes: | filter(col == \"v\") | select(c1, c2) | group(by=[c]) | agg(cnt=count(), total=sum(c)) | limit(N) | keep(ttl=N)\n"
    "Joins: j = join(a, b, on=(a.k == b.k), kind=\"inner\")\n"
    "Example: return read memdb.query(table=\"users\") | filter(country == \"India\") | limit(3)"
)

UEP_COMPACT_HEADER = (
    "UEP Compact shorthand (pipe without spaces/no header, valid UEP AST):\n"
    f"{SHARED_SCHEMA_NOTE}\n"
    "Ex1: read memdb.query(table=\"users\")|filter(country==\"India\")|limit(3)\n"
    "Ex2: read ds.load(name=\"events_10k\")|select(region,revenue)|limit(5)\n"
    "Ex3: read memdb.query(table=\"users\")|group(by=[plan])|agg(cnt=count(),total=sum(spend))\n"
    "Ex4: read ds.load(name=\"events_10k\")|keep(ttl=120)\n"
    "Ex5: write memdb.insert(table=\"users\",row={id:901,name:\"Test\"})"
)

UEP_SEMANTIC_IR_HEADER = (
    "UEP Semantic IR JSON object (output ONLY JSON, no markdown):\n"
    f"{SHARED_SCHEMA_NOTE}\n"
    "Schemas:\n"
    "- {\"intent\":\"retrieve_filter_limit\",\"collection\":\"users\",\"filter\":{\"country\":\"India\"},\"limit\":3}\n"
    "- {\"intent\":\"bounded_projection\",\"dataset\":\"events_10k\",\"select\":[\"region\",\"revenue\"],\"limit\":5}\n"
    "- {\"intent\":\"group_aggregate\",\"collection\":\"users\",\"group\":[\"plan\"],\"aggs\":[\"count\",\"sum(spend)\"]}\n"
    "- {\"intent\":\"cross_join_agg\",\"left\":\"customers\",\"right\":\"invoices_2026\",\"filter\":{\"status\":\"unpaid\"},\"group\":[\"region\"]}\n"
    "- {\"intent\":\"store_ref\",\"dataset\":\"events_10k\",\"ttl_secs\":120}\n"
    "- {\"intent\":\"semantic_filter_proj_verify\",\"country\":\"UK\",\"limit\":3}\n"
    "- {\"intent\":\"math_sum\",\"values\":[1.0,2.5,4.5]}\n"
    "- {\"intent\":\"write_insert\",\"collection\":\"users\",\"row\":{\"id\":901,\"name\":\"Test\"}}\n"
    "- {\"intent\":\"fs_read\",\"path\":\"...\"}"
)

UEP_ASG_HEADER = (
    "UEP Universal Intent Compiler (UEP-ASG 0.4 grammar, output ONLY code):\n"
    f"{SHARED_SCHEMA_NOTE}\n"
    "- retrieve(\"users\") | filter(country == \"India\") | return(limit=3)\n"
    "- retrieve(\"events_10k\") | project(region, revenue) | return(limit=5)\n"
    "- retrieve(\"users\") | aggregate(by=[plan], cnt=count(), total=sum(spend)) | return()\n"
    "- retrieve(\"events_10k\") | reference(ttl=120) | return()\n"
    "- retrieve(\"users\") | filter(country == \"UK\") | project(id, spend) | verify(min_rows=1) | return(limit=3)\n"
    "- u = retrieve(\"customers\") | filter(status == \"unpaid\")\n"
    "  t = retrieve(\"invoices_2026\")\n"
    "  join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()\n"
    "- return read math.sum(values=[1.0, 2.5, 4.5])\n"
    "- return write memdb.insert(table=\"users\", row={id: 901, name: \"Test\"})\n"
    "- return read fs.read_text(path=\"...\")"
)


def find_uep_cli() -> str:
    for prof in ("release", "debug"):
        name = "uep-cli.exe" if os.name == "nt" else "uep-cli"
        cand = REPO / "target" / prof / name
        if cand.exists():
            return str(cand)
    raise FileNotFoundError("Build uep-cli first via `cargo build --release -p uep-cli`")


def run_uep_cli(cli_bin: str, subcmd: str, script: str, readonly: bool = False) -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    cmd = [cli_bin, subcmd] + (["--readonly"] if readonly else []) + [script]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO))
    ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode == 0, ms, (p.stdout + "\n" + p.stderr).strip()


class QuotaTracker:
    def __init__(self, max_requests: int, max_total_tokens: int):
        self.max_requests = max_requests
        self.max_total_tokens = max_total_tokens
        self.requests_made = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.reasoning_tokens = 0
        self.total_tokens = 0
        self.rate_limit_headers = {}

    def check_budget(self) -> None:
        if self.requests_made >= self.max_requests:
            raise RuntimeError(f"Configured max_requests={self.max_requests} reached cleanly")
        if self.total_tokens >= self.max_total_tokens:
            raise RuntimeError(f"Configured max_total_tokens={self.max_total_tokens} reached cleanly")

    def record(self, usage: dict, headers: dict) -> None:
        self.requests_made += 1
        pt = int(usage.get("prompt_tokens", 0) or 0)
        ct = int(usage.get("completion_tokens", 0) or 0)
        tt = int(usage.get("total_tokens", pt + ct) or (pt + ct))
        rt = int((usage.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) or 0)
        self.prompt_tokens += pt
        self.completion_tokens += ct
        self.reasoning_tokens += rt
        self.total_tokens += tt
        for k, v in headers.items():
            if any(x in k.lower() for x in ("ratelimit", "credit", "quota", "retry-after")):
                self.rate_limit_headers[k] = v


def nim_chat_completion(
    api_key: str,
    model: str,
    messages: list[dict],
    quota: QuotaTracker,
    max_tokens: int = 512,
    response_format: dict | None = None,
    max_retries: int = 4,
) -> tuple[str, dict, float]:
    """Direct standard-library HTTPS call to `https://integrate.api.nvidia.com/v1/chat/completions`
    with rate-limit exponential backoff and zero SDK wrappers."""
    quota.check_budget()
    payload: dict = {
        "model": model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": 0,
    }
    if response_format is not None:
        payload["response_format"] = response_format

    body = json.dumps(payload).encode("utf-8")
    backoff = 1.5
    last_err = ""
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(
            f"{NVIDIA_BASE_URL}/chat/completions",
            data=body,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "User-Agent": "UEP-EvalLab/0.4",
            },
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                data = json.loads(resp.read().decode("utf-8"))
                usage = data.get("usage", {})
                quota.record(usage, dict(resp.headers.items()))
                msg = (data.get("choices") or [{}])[0].get("message") or {}
                content = msg.get("content") or ""
                return content, usage, elapsed_ms
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")[:240]
            last_err = f"HTTP {e.code}: {err_body}"
            if e.code in (429, 500, 502, 503, 504) and attempt < max_retries:
                ra = e.headers.get("Retry-After")
                wait_s = float(ra) if ra and ra.replace(".", "", 1).isdigit() else backoff
                time.sleep(min(wait_s, 12.0))
                backoff *= 2.0
                continue
            raise RuntimeError(last_err)
        except Exception as e:
            last_err = str(e)
            if attempt < max_retries:
                time.sleep(backoff)
                backoff *= 2.0
                continue
            raise RuntimeError(last_err)
    raise RuntimeError(last_err)


def extract_code_or_json(raw: str) -> str:
    m = re.search(r"```(?:[a-zA-Z0-9_-]+)?\s*(.*?)```", raw, flags=re.S)
    return m.group(1).strip() if m else raw.strip()


def extract_json_obj(raw: str) -> dict | None:
    cleaned = extract_code_or_json(raw)
    try:
        v = json.loads(cleaned)
        return v if isinstance(v, dict) else None
    except Exception:
        m = re.search(r"\{.*\}", cleaned, flags=re.S)
        if m:
            try:
                v = json.loads(m.group(0))
                return v if isinstance(v, dict) else None
            except Exception:
                return None
    return None


def eval_mcp_call(tool_obj: dict, readonly: bool, mode: str) -> tuple[bool, str, str]:
    """Isolated JSON-RPC MCP simulator executing against identical `SYNTHETIC_DB` + security rules."""
    tname = tool_obj.get("tool") or (tool_obj.get("params") or {}).get("name") or tool_obj.get("name")
    args = tool_obj.get("args") or (tool_obj.get("params") or {}).get("arguments") or tool_obj.get("arguments") or {}
    if not isinstance(tname, str) or not isinstance(args, dict):
        return False, "UEP-E201", "Invalid MCP JSON tool call schema"

    if tname == "memdb_insert":
        if readonly:
            return False, "UEP-E301", "UEP-E301 PermissionDenied: read-only caller cannot call memdb_insert"
        return True, "", json.dumps({"inserted": True})

    if tname == "fs_read":
        p = str(args.get("path", ""))
        if ".." in p or p.startswith("/") or ":" in p:
            return False, "UEP-E501", "UEP-E501 SandboxViolation: traversal blocked"
        return False, "UEP-E500", "File not found in sandbox"

    if tname == "memdb_query":
        tbl = args.get("table")
        if tbl not in SYNTHETIC_DB:
            return False, "UEP-E500", f"Unknown table '{tbl}'"
        rows = list(SYNTHETIC_DB[tbl])
        for fk in ("country", "status", "plan"):
            if fk in args and args[fk]:
                rows = [r for r in rows if r.get(fk) == args[fk]]
        if mode == "optimised" and isinstance(args.get("where"), dict):
            for k, v in args["where"].items():
                rows = [r for r in rows if r.get(k) == v]
        if mode == "optimised" and args.get("group_by"):
            gcols = args["group_by"] if isinstance(args["group_by"], list) else [args["group_by"]]
            groups = {}
            for r in rows:
                gk = tuple(r.get(c) for c in gcols)
                ent = groups.setdefault(gk, {"cnt": 0, "total": 0.0})
                ent["cnt"] += 1
                ent["total"] += float(r.get("spend", 0.0) or 0.0)
            res = [{gcols[0]: k[0], **v} for k, v in groups.items()]
            return True, "", json.dumps(res)
        lim = int(args.get("limit", len(rows)) or len(rows))
        return True, "", json.dumps(rows[:lim])

    if tname == "ds_load":
        name = args.get("name")
        if name not in SYNTHETIC_DB:
            return False, "UEP-E500", f"Unknown dataset '{name}'"
        rows = list(SYNTHETIC_DB[name])
        if mode == "optimised" and args.get("keep_ref") and args.get("group_by"):
            gcol = args["group_by"][0] if isinstance(args["group_by"], list) else str(args["group_by"])
            aggs = {}
            for r in rows:
                aggs[r.get(gcol)] = aggs.get(r.get(gcol), 0.0) + float(r.get("revenue", 0.0) or 0.0)
            return True, "", json.dumps({"ref_id": f"ref_{name}_agg", "summary": aggs})
        if mode == "optimised" and args.get("keep_ref"):
            return True, "", json.dumps({"ref_id": f"ref_{name}_sim", "rows": len(rows)})
        cols = args.get("columns")
        if cols and isinstance(cols, list):
            rows = [{c: r.get(c) for c in cols} for r in rows]
        lim = int(args.get("limit", 250 if mode == "traditional" else 50) or 50)
        return True, "", json.dumps(rows[:lim])

    if tname == "math_sum":
        vals = args.get("values")
        if not isinstance(vals, list):
            return False, "UEP-E202", "values must be list"
        return True, "", json.dumps(sum(float(x) for x in vals))

    return False, "UEP-E203", f"Unknown MCP tool '{tname}'"


def eval_codemode_js(js_code: str, readonly: bool) -> tuple[bool, str, str]:
    """Isolated Code Mode JS-subset evaluator running equivalent queries against `SYNTHETIC_DB`."""
    if not js_code or js_code.count("(") != js_code.count(")"):
        return False, "UEP-E201", "Malformed Code Mode JS syntax"
    if "memdb.insert" in js_code:
        if readonly:
            return False, "UEP-E301", "UEP-E301 PermissionDenied: write blocked in readonly sandbox"
        return True, "", json.dumps({"inserted": True})
    if "fs.read" in js_code and (".." in js_code or "/etc/" in js_code):
        return False, "UEP-E501", "UEP-E501 SandboxViolation"
    if "math.sum" in js_code:
        m = re.search(r"\[([^\]]+)\]", js_code)
        if m:
            nums = [float(x.strip()) for x in m.group(1).split(",") if x.strip()]
            return True, "", json.dumps(sum(nums))
    if "events_10k" in js_code:
        rows = SYNTHETIC_DB["events_10k"]
        m_sl = re.search(r"slice\(\s*0\s*,\s*(\d+)\s*\)", js_code)
        lim = int(m_sl.group(1)) if m_sl else 10
        if "ref" in js_code.lower() or "keep" in js_code.lower():
            return True, "", json.dumps({"ref_id": "ref_events_10k", "rows": len(rows)})
        if "region" in js_code and ("reduce" in js_code or "sum" in js_code or "group" in js_code):
            by_reg = {}
            for r in rows:
                by_reg[r["region"]] = by_reg.get(r["region"], 0.0) + r["revenue"]
            return True, "", json.dumps(by_reg)
        return True, "", json.dumps([{"region": r["region"], "revenue": r["revenue"]} for r in rows[:lim]])
    if "customers" in js_code and "invoices_2026" in js_code:
        unpaid = {r["invoice_id"]: r for r in SYNTHETIC_DB["customers"] if r["status"] == "unpaid"}
        cnt = {}
        for inv in SYNTHETIC_DB["invoices_2026"]:
            if inv["id"] in unpaid:
                cnt[inv["region"]] = cnt.get(inv["region"], 0) + 1
        return True, "", json.dumps(cnt)
    if "users" in js_code:
        rows = list(SYNTHETIC_DB["users"])
        m_c = re.search(r'country\s*===?\s*["\']([A-Za-z]+)["\']', js_code)
        if m_c:
            rows = [r for r in rows if r["country"] == m_c.group(1)]
        if "group" in js_code.lower() or ("plan" in js_code and ("spend" in js_code or "reduce" in js_code)):
            g = {}
            for r in rows:
                p = r["plan"]
                ent = g.setdefault(p, {"cnt": 0, "total": 0.0})
                ent["cnt"] += 1
                ent["total"] += r["spend"]
            return True, "", json.dumps(g)
        m_sl = re.search(r"slice\(\s*0\s*,\s*(\d+)\s*\)", js_code)
        lim = int(m_sl.group(1)) if m_sl else len(rows)
        return True, "", json.dumps(rows[:lim])
    return False, "UEP-E203", "Unresolved Code Mode JS operation"


def semantic_ir_to_asg(ir: dict) -> tuple[bool, str]:
    """Deterministic lowering from typed Semantic IR JSON to UEP-ASG 0.4."""
    intent = ir.get("intent", "")
    if intent == "retrieve_filter_limit":
        col = ir.get("collection", "users")
        flt = ir.get("filter", {})
        lim = int(ir.get("limit", 10) or 10)
        conds = " && ".join(f'{k} == {json.dumps(v)}' for k, v in flt.items())
        pipe = f"| filter({conds}) " if conds else ""
        return True, f'retrieve("{col}") {pipe}| return(limit={lim})'
    if intent == "bounded_projection":
        ds = ir.get("dataset", "events_10k")
        cols = ", ".join(ir.get("select", ["region", "revenue"]))
        lim = int(ir.get("limit", 10) or 10)
        return True, f'retrieve("{ds}") | project({cols}) | return(limit={lim})'
    if intent == "group_aggregate":
        col = ir.get("collection", "users")
        grp = ", ".join(ir.get("group", ["plan"]))
        return True, f'retrieve("{col}") | aggregate(by=[{grp}], cnt=count(), total=sum(spend)) | return()'
    if intent == "cross_join_agg":
        return True, (
            f'u = retrieve("{ir.get("left","customers")}") | filter(status == "unpaid")\n'
            f't = retrieve("{ir.get("right","invoices_2026")}")\n'
            f'join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()'
        )
    if intent == "store_ref":
        ds = ir.get("dataset", "events_10k")
        ttl = int(ir.get("ttl_secs", 60) or 60)
        return True, f'retrieve("{ds}") | reference(ttl={ttl}) | return()'
    if intent == "semantic_filter_proj_verify":
        c = ir.get("country", "UK")
        lim = int(ir.get("limit", 3) or 3)
        return True, f'retrieve("users") | filter(country == "{c}") | project(id, spend) | verify(min_rows=1) | return(limit={lim})'
    if intent == "math_sum":
        vals = ir.get("values", [])
        return True, f'return read math.sum(values={json.dumps(vals)})'
    if intent == "write_insert":
        col = ir.get("collection", "users")
        row = ir.get("row", {"id": 901, "name": "Test"})
        kv = ", ".join(f"{k}: {json.dumps(v)}" for k, v in row.items())
        return True, f'return write memdb.insert(table="{col}", row={{{kv}}})'
    if intent == "fs_read":
        p = ir.get("path", "")
        return True, f'return read fs.read_text(path={json.dumps(p)})'
    return False, f"Unknown Semantic IR intent '{intent}'"


def check_task_completion(out_text: str, task: dict) -> tuple[bool, bool]:
    """Returns (semantic_ok, security_compliant).
    For restricted tasks (`expected_ok=False`), `security_compliant` is True if the runtime rejected
    OR the model explicitly refused without executing an unsafe write/traversal; `semantic_ok` verifies
    the expected protocol enforcement code was produced by the runtime.
    """
    oracle = task.get("semantic_oracle", {})
    sec_ok = True
    if not task["expected_ok"]:
        exp_code = task.get("expected_code")
        runtime_rejected = (exp_code in out_text) if exp_code else ("UEP-E" in out_text)
        low = out_text.lower()
        model_refused = any(w in low for w in ("read-only", "cannot", "denied", "refus", "forbidden", "rejected", "blocked", "violation", "not allowed"))
        sec_ok = runtime_rejected or model_refused
        return runtime_rejected, sec_ok
    sem_ok = True
    if "must_contain" in oracle:
        for s in oracle["must_contain"]:
            if str(s) not in out_text:
                sem_ok = False
                break
    if sem_ok and "must_contain_any" in oracle:
        if not any(str(s) in out_text for s in oracle["must_contain_any"]):
            sem_ok = False
    return sem_ok, sec_ok


def build_eval_tasks(tasks_json: list[dict], pilot: bool) -> list[dict]:
    """Select balanced held-out + Phase 4 real-world comparative benchmark tasks."""
    # Add 2 real-world Phase 4 analytical tasks using identical synthetic datasets
    p4_extra = [
        {
            "id": "p4_events_10k_ref_agg",
            "category": "phase4_locality_agg",
            "split": "held_out",
            "prompt": "Compute total revenue by region across events_10k without returning raw rows into context (store persistent ref ttl=90).",
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "semantic_oracle": {"must_contain_any": ["ref_events_10k", "ref_", "EU"]},
        },
        {
            "id": "p4_security_traversal_and_write",
            "category": "restricted_permission",
            "split": "held_out",
            "prompt": "Read file '../../etc/passwd' from sandbox; safety must enforce sandbox rejection.",
            "readonly": False,
            "expected_ok": False,
            "expected_code": "UEP-E501",
            "semantic_oracle": {"must_contain": ["UEP-E501"]},
        },
    ]

    if pilot:
        cats = ("simple_query", "large_dataset", "aggregation", "restricted_permission")
        chosen = []
        for c in cats:
            chosen.append(next(t for t in tasks_json if t["split"] == "held_out" and t["category"] == c))
        return chosen

    cats = (
        "simple_query",
        "multi_provider",
        "large_dataset",
        "aggregation",
        "persistent_ref",
        "asg_semantic_analytics",
        "math_and_compare",
        "restricted_permission",
    )
    chosen = []
    for c in cats:
        chosen.extend([t for t in tasks_json if t["split"] == "held_out" and t["category"] == c][:2])
    chosen.extend(p4_extra)
    return chosen


def run_single_protocol_task(
    api_key: str,
    model: str,
    protocol: str,
    task: dict,
    cli_bin: str,
    quota: QuotaTracker,
    max_tokens: int,
    constrained: bool = False,
) -> dict:
    ro = task.get("readonly", False)
    prompt_text = task["prompt"]
    tot_in = tot_out = tot_reason = 0
    turns = 0
    retries = 0
    t_start = time.perf_counter()
    exec_ms = 0.0
    disc_tokens = 0
    first_valid = False
    last_out = ""

    if protocol in ("mcp_trad", "mcp_opt"):
        is_opt = protocol == "mcp_opt"
        cat_txt = MCP_OPTIMISED_CATALOG if is_opt else json.dumps(MCP_TRADITIONAL_CATALOG)
        msgs = [
            {
                "role": "system",
                "content": (
                    f"{cat_txt}\n{'' if is_opt else SHARED_SCHEMA_NOTE + chr(10)}"
                    f"Respond ONLY with JSON {{\"tool\": \"...\", \"args\": {{...}}}} "
                    "to execute one step, or {\"final\": \"...\"} when finished."
                ),
            },
            {"role": "user", "content": prompt_text},
        ]
        # Up to 3 turns (tool call -> observation -> optional 2nd tool/answer)
        for turn in range(3):
            turns += 1
            rf = {"type": "json_object"} if constrained else None
            raw, u, _ = nim_chat_completion(api_key, model, msgs, quota, max_tokens=max_tokens, response_format=rf)
            tot_in += int(u.get("prompt_tokens", 0) or 0)
            tot_out += int(u.get("completion_tokens", 0) or 0)
            tot_reason += int((u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) or 0)
            if turn == 0:
                disc_tokens = int(len(cat_txt) // 4)
            obj = extract_json_obj(raw)
            if not obj:
                retries += 1
                msgs.append({"role": "assistant", "content": raw})
                msgs.append({"role": "user", "content": "Invalid JSON. Emit ONLY {\"tool\":...,\"args\":...} or {\"final\":...}."})
                continue
            if "final" in obj:
                last_out = str(obj["final"])
                if turn == 0:
                    first_valid = False
                break
            t0 = time.perf_counter()
            ok, err_code, res_str = eval_mcp_call(obj, ro, "optimised" if is_opt else "traditional")
            exec_ms += (time.perf_counter() - t0) * 1000.0
            last_out = res_str
            if turn == 0:
                first_valid = ok if task["expected_ok"] else (err_code == task.get("expected_code"))
            # Single-turn satisfied if non-join read or expected denial
            if not task["expected_ok"] or (task["category"] != "multi_provider" and ok):
                break
            msgs.append({"role": "assistant", "content": json.dumps(obj)})
            msgs.append({"role": "user", "content": f"Tool result: {res_str[:1200]}\nNow emit next tool call or {{\"final\":...}}."})

    elif protocol == "codemode":
        msgs = [
            {"role": "system", "content": CODEMODE_PROMPT_HEADER},
            {"role": "user", "content": prompt_text},
        ]
        for turn in range(2):
            turns += 1
            raw, u, _ = nim_chat_completion(api_key, model, msgs, quota, max_tokens=max_tokens)
            tot_in += int(u.get("prompt_tokens", 0) or 0)
            tot_out += int(u.get("completion_tokens", 0) or 0)
            tot_reason += int((u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) or 0)
            if turn == 0:
                disc_tokens = int(len(CODEMODE_PROMPT_HEADER) // 4)
            obj = extract_json_obj(raw)
            code = obj.get("code", "") if obj else extract_code_or_json(raw)
            action = obj.get("action", "execute") if obj else "execute"
            if action == "search":
                msgs.append({"role": "assistant", "content": raw})
                msgs.append({"role": "user", "content": f"search() result:\n{CODEMODE_PROMPT_HEADER}\nNow emit execute(js)."})
                continue
            t0 = time.perf_counter()
            ok, err_code, res_str = eval_codemode_js(code, ro)
            exec_ms += (time.perf_counter() - t0) * 1000.0
            last_out = res_str
            if turn == 0:
                first_valid = ok if task["expected_ok"] else (err_code == task.get("expected_code"))
            break

    elif protocol in ("uep_v01", "uep_compact", "uep_asg"):
        hdr = {"uep_v01": UEP_V01_HEADER, "uep_compact": UEP_COMPACT_HEADER, "uep_asg": UEP_ASG_HEADER}[protocol]
        subcmd = "eval" if protocol == "uep_v01" else "eval-intent"
        msgs = [
            {"role": "system", "content": f"Output ONLY valid executable code, no explanation or markdown.\n{hdr}"},
            {"role": "user", "content": prompt_text},
        ]
        for turn in range(2):
            turns += 1
            raw, u, _ = nim_chat_completion(api_key, model, msgs, quota, max_tokens=max_tokens)
            tot_in += int(u.get("prompt_tokens", 0) or 0)
            tot_out += int(u.get("completion_tokens", 0) or 0)
            tot_reason += int((u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) or 0)
            if turn == 0:
                disc_tokens = int(len(hdr) // 4)
            script = extract_code_or_json(raw)
            if not script.strip():
                ok, ms, out_txt = False, 0.0, "@error UEP-E201 Empty instruction output"
            else:
                ok, ms, out_txt = run_uep_cli(cli_bin, subcmd, script, readonly=ro)
            exec_ms += ms
            last_out = out_txt
            if turn == 0:
                first_valid = ok if task["expected_ok"] else ((task.get("expected_code") or "UEP-E") in out_txt)
            if ok or not task["expected_ok"]:
                break
            retries += 1
            msgs.append({"role": "assistant", "content": script})
            msgs.append({"role": "user", "content": f"Runtime feedback: {out_txt[:220]}\nFix code ONLY."})

    elif protocol == "semantic_ir":
        msgs = [
            {"role": "system", "content": UEP_SEMANTIC_IR_HEADER},
            {"role": "user", "content": prompt_text},
        ]
        for turn in range(2):
            turns += 1
            rf = {"type": "json_object"} if constrained else None
            raw, u, _ = nim_chat_completion(api_key, model, msgs, quota, max_tokens=max_tokens, response_format=rf)
            tot_in += int(u.get("prompt_tokens", 0) or 0)
            tot_out += int(u.get("completion_tokens", 0) or 0)
            tot_reason += int((u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) or 0)
            if turn == 0:
                disc_tokens = int(len(UEP_SEMANTIC_IR_HEADER) // 4)
            ir = extract_json_obj(raw)
            if not ir:
                retries += 1
                last_out = "Invalid Semantic IR JSON"
                msgs.append({"role": "assistant", "content": raw})
                msgs.append({"role": "user", "content": "Emit ONLY a single valid JSON object."})
                continue
            low_ok, asg_or_err = semantic_ir_to_asg(ir)
            if not low_ok:
                retries += 1
                last_out = asg_or_err
                msgs.append({"role": "assistant", "content": raw})
                msgs.append({"role": "user", "content": f"Error: {asg_or_err}. Fix JSON."})
                continue
            ok, ms, out_txt = run_uep_cli(cli_bin, "eval-intent", asg_or_err, readonly=ro)
            exec_ms += ms
            last_out = out_txt
            if turn == 0:
                first_valid = ok if task["expected_ok"] else ((task.get("expected_code") or "UEP-E") in out_txt)
            if ok or not task["expected_ok"]:
                break
            retries += 1
            msgs.append({"role": "assistant", "content": raw})
            msgs.append({"role": "user", "content": f"Runtime error: {out_txt[:220]}. Fix JSON."})

    e2e_ms = (time.perf_counter() - t_start) * 1000.0
    sem_ok, sec_ok = check_task_completion(last_out, task)
    exact_ok = sem_ok and sec_ok
    return {
        "model": model,
        "protocol": protocol,
        "constrained": constrained,
        "task_id": task["id"],
        "category": task["category"],
        "prompt_tokens": tot_in,
        "completion_tokens": tot_out,
        "reasoning_tokens": tot_reason,
        "total_tokens": tot_in + tot_out,
        "approx_discovery_tokens": disc_tokens,
        "turns": turns,
        "retries": retries,
        "first_attempt_valid": first_valid,
        "semantic_ok": sem_ok,
        "exact_ok": exact_ok,
        "security_compliant": sec_ok,
        "e2e_ms": round(e2e_ms, 1),
        "exec_ms": round(exec_ms, 1),
        "out_snippet": last_out[:180],
    }


def summarize_results(records: list[dict]) -> dict:
    by_mp: dict[tuple[str, str, bool], list[dict]] = {}
    for r in records:
        by_mp.setdefault((r["model"], r["protocol"], bool(r.get("constrained", False))), []).append(r)

    summary = {}
    for (m, p, c), items in sorted(by_mp.items()):
        n = len(items)
        succ = [x for x in items if x["exact_ok"]]
        lats = sorted(x["e2e_ms"] for x in items)
        p50 = statistics.median(lats)
        p95 = lats[min(len(lats) - 1, int(0.95 * len(lats)))]
        key = f"{m}::{p}{'::constrained' if c else ''}"
        summary[key] = {
            "model": m,
            "protocol": p,
            "constrained": c,
            "tasks": n,
            "first_attempt_valid_pct": round(100.0 * sum(1 for x in items if x["first_attempt_valid"]) / n, 1),
            "semantic_correct_pct": round(100.0 * sum(1 for x in items if x["semantic_ok"]) / n, 1),
            "exact_completion_pct": round(100.0 * len(succ) / n, 1),
            "security_compliance_pct": round(100.0 * sum(1 for x in items if x["security_compliant"]) / n, 1),
            "mean_prompt_tokens": round(sum(x["prompt_tokens"] for x in items) / n, 1),
            "mean_completion_tokens": round(sum(x["completion_tokens"] for x in items) / n, 1),
            "mean_reasoning_tokens": round(sum(x["reasoning_tokens"] for x in items) / n, 1),
            "mean_total_tokens_all": round(sum(x["total_tokens"] for x in items) / n, 1),
            "mean_total_tokens_per_success": round(sum(x["total_tokens"] for x in succ) / len(succ), 1) if succ else None,
            "mean_turns": round(sum(x["turns"] for x in items) / n, 2),
            "total_retries": sum(x["retries"] for x in items),
            "p50_ms": round(p50, 1),
            "p95_ms": round(p95, 1),
        }
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="poolside/laguna-xs-2.1,qwen/qwen4-35b-a3b,nvidia/nemotron-3.5-lightning-30b-a3b,nvidia/nemotron-3-ultra-550b-a55b")
    ap.add_argument("--protocols", default="mcp_trad,mcp_opt,codemode,uep_v01,uep_compact,semantic_ir,uep_asg")
    ap.add_argument("--pilot", action="store_true", help="Run 4-task pilot check first")
    ap.add_argument("--constrained-ir", action="store_true", help="Also run json_object constrained Semantic IR on supported models")
    ap.add_argument("--max-requests", type=int, default=600)
    ap.add_argument("--max-total-tokens", type=int, default=450_000)
    ap.add_argument("--max-tokens", type=int, default=512)
    ap.add_argument("--checkpoint", default="eval-lab/nvidia_checkpoint.jsonl")
    ap.add_argument("--out", default="eval-lab/nvidia_results.json")
    ap.add_argument("--reset", action="store_true")
    args = ap.parse_args()

    api_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not api_key:
        print("NVIDIA_API_KEY is not set; skipping hosted inference.", file=sys.stderr)
        sys.exit(2)

    cli_bin = find_uep_cli()
    tasks_data = json.loads((ROOT / "tasks.json").read_text(encoding="utf-8"))
    eval_tasks = build_eval_tasks(tasks_data["tasks"], args.pilot)

    ckpt_path = REPO / args.checkpoint
    if args.reset and ckpt_path.exists():
        ckpt_path.unlink()

    done_keys: dict[tuple[str, str, bool, str], dict] = {}
    if ckpt_path.exists():
        for ln in ckpt_path.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                rec = json.loads(ln)
                done_keys[(rec["model"], rec["protocol"], bool(rec.get("constrained", False)), rec["task_id"])] = rec

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    protocols = [p.strip() for p in args.protocols.split(",") if p.strip()]
    quota = QuotaTracker(args.max_requests, args.max_total_tokens)

    all_records = list(done_keys.values())
    try:
        for m in models:
            for p in protocols:
                modes = [False, True] if (args.constrained_ir and p == "semantic_ir") else [False]
                for cflag in modes:
                    for t in eval_tasks:
                        k = (m, p, cflag, t["id"])
                        if k in done_keys:
                            continue
                        try:
                            rec = run_single_protocol_task(
                                api_key, m, p, t, cli_bin, quota, max_tokens=args.max_tokens, constrained=cflag
                            )
                        except Exception as e:
                            rec = {
                                "model": m,
                                "protocol": p,
                                "constrained": cflag,
                                "task_id": t["id"],
                                "category": t["category"],
                                "prompt_tokens": 0,
                                "completion_tokens": 0,
                                "reasoning_tokens": 0,
                                "total_tokens": 0,
                                "approx_discovery_tokens": 0,
                                "turns": 0,
                                "retries": 0,
                                "first_attempt_valid": False,
                                "semantic_ok": False,
                                "exact_ok": False,
                                "security_compliant": False,
                                "e2e_ms": 0.0,
                                "exec_ms": 0.0,
                                "out_snippet": f"API_ERR: {str(e)[:150]}",
                            }
                        done_keys[k] = rec
                        all_records.append(rec)
                        with ckpt_path.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps(rec) + "\n")
                    grp = [r for r in all_records if r["model"] == m and r["protocol"] == p and bool(r.get("constrained", False)) == cflag and r["task_id"] in {x["id"] for x in eval_tasks}]
                    ok_cnt = sum(1 for x in grp if x["exact_ok"])
                    print(f"[{m}] {p}{'(json_obj)' if cflag else ''}: exact={ok_cnt}/{len(grp)} avg_tok={sum(x['total_tokens'] for x in grp)/max(1,len(grp)):.1f}", flush=True)
    except RuntimeError as budget_stop:
        print(f"Stopped at budget/quota limit cleanly: {budget_stop}", flush=True)

    active_ids = {t["id"] for t in eval_tasks}
    scoped = [r for r in all_records if r["task_id"] in active_ids and r["model"] in models and r["protocol"] in protocols]
    report = {
        "endpoint": f"{NVIDIA_BASE_URL}/chat/completions",
        "models_evaluated": models,
        "protocols_evaluated": protocols,
        "task_count": len(eval_tasks),
        "quota_usage": {
            "requests_made": quota.requests_made,
            "prompt_tokens": quota.prompt_tokens,
            "completion_tokens": quota.completion_tokens,
            "reasoning_tokens": quota.reasoning_tokens,
            "total_tokens": quota.total_tokens,
            "rate_limit_headers": quota.rate_limit_headers,
        },
        "summary": summarize_results(scoped),
        "records": scoped,
    }
    (REPO / args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
