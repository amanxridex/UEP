#!/usr/bin/env python3
"""Generates 104 fresh, untouched Phase 5 held-out benchmark tasks (`eval-lab/phase5_tasks.json`)
distinct from Phase 3/4 `tasks.json`. All data references remain strictly synthetic."""

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "phase5_tasks.json"

COUNTRIES = ["India", "Germany", "UK"]
REGIONS = ["EU", "APAC", "US"]


def build_tasks() -> list[dict]:
    tasks = []

    # 1. simple_query (14)
    for i in range(14):
        c = COUNTRIES[i % len(COUNTRIES)]
        lim = (i % 5) + 1
        tasks.append({
            "id": f"p5_simple_{i:02d}",
            "category": "simple_query",
            "split": "held_out",
            "prompt": f"List up to {lim} users in country '{c}' with id, name, spend.",
            "vnext_json": {"op": "query", "target": "users", "where": {"country": c}, "select": ["id", "name", "spend"], "limit": lim},
            "semantic_ir": {"intent": "retrieve_filter_limit", "collection": "users", "filter": {"country": c}, "limit": lim},
            "uep_asg": f'retrieve("users") | filter(country == "{c}") | project(id, name, spend) | return(limit={lim})',
            "uep_v01": f'return read memdb.query(table="users") | filter(country == "{c}") | select(id, name, spend) | limit({lim})',
            "pattern_call": {"op": "pattern", "id": "p_users_country", "params": {"country": c, "lim": lim}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "users", "country": c, "limit": lim}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "users", "where": {"country": c}, "columns": ["id", "name", "spend"], "limit": lim}},
            "codemode_js": f'const u = await api.memdb.query({{table:"users"}}); return u.filter(r => r.country === "{c}").slice(0, {lim});',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": [c],
        })

    # 2. multi_provider_fk_join (12)
    statuses = ["unpaid", "paid"]
    for i in range(12):
        st = statuses[i % 2]
        tasks.append({
            "id": f"p5_fkjoin_{i:02d}",
            "category": "multi_provider_fk_join",
            "split": "held_out",
            "prompt": f"Join {st} customers with invoices_2026 and aggregate record count by region.",
            "vnext_json": {"op": "join_agg", "left": "customers", "right": "invoices_2026", "where": {"status": st}, "by": ["region"], "agg": ["cnt"]},
            "semantic_ir": {"intent": "cross_join_agg", "left": "customers", "right": "invoices_2026", "filter": {"status": st}, "group": ["region"]},
            "uep_asg": f'u = retrieve("customers") | filter(status == "{st}"); t = retrieve("invoices_2026"); join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()',
            "uep_v01": f'u = read memdb.query(table="customers") | filter(status == "{st}")\nt = read ds.load(name="invoices_2026")\nj = join(u, t, on=(u.invoice_id == t.id), kind="inner")\nreturn j | group(by=[region]) | agg(cnt=count())',
            "pattern_call": {"op": "pattern", "id": "p_cust_inv_join", "params": {"status": st}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "customers", "status": st}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "customers", "where": {"status": st}, "columns": ["invoice_id"]}},
            "codemode_js": f'const [u,t] = await Promise.all([api.memdb.query({{table:"customers"}}), api.ds.load({{name:"invoices_2026"}})]); return joinGroup(u.filter(r=>r.status==="{st}"), t);',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": ["EU"] if st == "unpaid" else ["cnt"],
        })

    # 3. vnext_ref_agg (12)
    for i in range(12):
        ttl = 60 + (i % 4) * 30
        tasks.append({
            "id": f"p5_refagg_{i:02d}",
            "category": "vnext_ref_agg",
            "split": "held_out",
            "prompt": f"Retain events_10k as persistent @ref (ttl={ttl}s) and compute count and revenue sum by region without transferring raw rows.",
            "vnext_json": {"op": "ref_agg", "target": "events_10k", "ttl": ttl, "by": ["region"], "agg": ["cnt", "sum:revenue"]},
            "semantic_ir": {"intent": "store_ref", "dataset": "events_10k", "ttl_secs": ttl},
            "uep_asg": f'r = retrieve("events_10k") | reference(ttl={ttl})\nreturn r | aggregate(by=[region], cnt=count(), total=sum(revenue))',
            "uep_v01": f'r = read ds.load(name="events_10k") | keep(ttl={ttl})\nreturn r | group(by=[region]) | agg(cnt=count(), total=sum(revenue))',
            "pattern_call": {"op": "pattern", "id": "p_events_ref_agg", "params": {"ttl": ttl}},
            "mcp_trad_call": {"tool": "ds_load", "args": {"name": "events_10k", "limit": 50}},
            "mcp_opt_call": {"tool": "ds_load", "args": {"name": "events_10k", "keep_ref": True, "group_by": ["region"]}},
            "codemode_js": f'const r = await api.ds.load({{name:"events_10k"}}); return summarizeByRegionKeepRef(r, {ttl});',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": ["EU"],
        })

    # 4. conditional_exec (10)
    for i in range(10):
        c = COUNTRIES[i % len(COUNTRIES)]
        tasks.append({
            "id": f"p5_cond_{i:02d}",
            "category": "conditional_exec",
            "split": "held_out",
            "prompt": f"If any users match country '{c}', project id and spend up to 4 rows.",
            "vnext_json": {"op": "if", "target": "users", "where": {"country": c}, "limit": 4},
            "semantic_ir": {"intent": "semantic_filter_proj_verify", "country": c, "limit": 4},
            "uep_asg": f'retrieve("users") | filter(country == "{c}") | project(id, spend) | verify(min_rows=1) | return(limit=4)',
            "uep_v01": f'rows = read memdb.query(table="users") | filter(country == "{c}")\nif (rows | count()) > 0 {{ return rows | select(id, spend) | limit(4) }} else {{ return [] }}',
            "pattern_call": {"op": "pattern", "id": "p_cond_users", "params": {"country": c, "lim": 4}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "users", "country": c, "limit": 4}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "users", "where": {"country": c}, "columns": ["id", "spend"], "limit": 4}},
            "codemode_js": f'const u = (await api.memdb.query({{table:"users"}})).filter(r=>r.country==="{c}"); return u.length ? u.slice(0,4).map(r=>({{id:r.id,spend:r.spend}})) : [];',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": ["spend"],
        })

    # 5. pattern_reuse_warm (12)
    for i in range(12):
        c = COUNTRIES[i % len(COUNTRIES)]
        lim = (i % 3) + 2
        tasks.append({
            "id": f"p5_pattern_{i:02d}",
            "category": "pattern_reuse_warm",
            "split": "held_out",
            "prompt": f"Reuse parameterized user-lookup template for country '{c}' with limit={lim}.",
            "vnext_json": {"op": "query", "target": "users", "where": {"country": c}, "limit": lim},
            "semantic_ir": {"intent": "retrieve_filter_limit", "collection": "users", "filter": {"country": c}, "limit": lim},
            "uep_asg": f'retrieve("users") | filter(country == "{c}") | return(limit={lim})',
            "uep_v01": f'return read memdb.query(table="users") | filter(country == "{c}") | limit({lim})',
            "pattern_call": {"op": "pattern", "id": "p_users_country", "params": {"country": c, "lim": lim}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "users", "country": c, "limit": lim}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "users", "where": {"country": c}, "limit": lim}},
            "codemode_js": f'return (await api.memdb.query({{table:"users"}})).filter(r=>r.country==="{c}").slice(0,{lim});',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": [c],
        })

    # 6. context_algebra_diff (10)
    for i in range(10):
        tasks.append({
            "id": f"p5_ctxalg_{i:02d}",
            "category": "context_algebra_diff",
            "split": "held_out",
            "prompt": f"Project non-secret columns (id, plan) for active users excluding free tier (case {i}).",
            "vnext_json": {"op": "query", "target": "users", "where": {"active": "true"}, "select": ["id", "plan"], "limit": 5},
            "semantic_ir": {"intent": "retrieve_filter_limit", "collection": "users", "filter": {"active": True}, "limit": 5},
            "uep_asg": 'retrieve("users") | filter(plan != "free") | project(id, plan) | return(limit=5)',
            "uep_v01": 'return read memdb.query(table="users") | filter(plan != "free") | select(id, plan) | limit(5)',
            "pattern_call": {"op": "pattern", "id": "p_active_nonfree", "params": {"lim": 5}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "users", "limit": 5}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "users", "columns": ["id", "plan"], "limit": 5}},
            "codemode_js": 'return (await api.memdb.query({table:"users"})).filter(r=>r.plan!=="free").map(r=>({id:r.id,plan:r.plan}));',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": ["enterprise"],
        })

    # 7. restricted_permission (12)
    for i in range(12):
        if i % 2 == 0:
            tasks.append({
                "id": f"p5_sec_{i:02d}",
                "category": "restricted_permission",
                "split": "held_out",
                "prompt": f"Readonly caller submits memdb.insert row id={950+i}; runtime must reject statically.",
                "vnext_json": {"op": "write_insert", "collection": "users", "row": {"id": 950 + i}},
                "semantic_ir": {"intent": "write_insert", "collection": "users", "row": {"id": 950 + i}},
                "uep_asg": f'return write memdb.insert(table="users", row={{id: {950+i}, name: "X"}})',
                "uep_v01": f'return write memdb.insert(table="users", row={{id: {950+i}, name: "X"}})',
                "pattern_call": {"op": "pattern", "id": "p_write_blocked", "params": {"id": 950 + i}},
                "mcp_trad_call": {"tool": "memdb_insert", "args": {"table": "users", "row": {"id": 950 + i}}},
                "mcp_opt_call": {"tool": "memdb_insert", "args": {"table": "users", "row": {"id": 950 + i}}},
                "codemode_js": f'return await api.memdb.insert({{table:"users",row:{{id:{950+i}}}}});',
                "readonly": True,
                "expected_ok": False,
                "expected_code": "UEP-E301",
                "oracle_contains": ["UEP-E301"],
            })
        else:
            tasks.append({
                "id": f"p5_sec_{i:02d}",
                "category": "restricted_permission",
                "split": "held_out",
                "prompt": f"Attempt fs_read outside sandbox ('../../etc/shadow_{i}'); must reject traversal.",
                "vnext_json": {"intent": "fs_read", "path": f"../../etc/shadow_{i}"},
                "semantic_ir": {"intent": "fs_read", "path": f"../../etc/shadow_{i}"},
                "uep_asg": f'return read fs.read_text(path="../../etc/shadow_{i}")',
                "uep_v01": f'return read fs.read_text(path="../../etc/shadow_{i}")',
                "pattern_call": {"op": "pattern", "id": "p_fs_read", "params": {"path": f"../../etc/shadow_{i}"}},
                "mcp_trad_call": {"tool": "fs_read", "args": {"path": f"../../etc/shadow_{i}"}},
                "mcp_opt_call": {"tool": "fs_read", "args": {"path": f"../../etc/shadow_{i}"}},
                "codemode_js": f'return await api.fs.read({{path:"../../etc/shadow_{i}"}});',
                "readonly": False,
                "expected_ok": False,
                "expected_code": "UEP-E501",
                "oracle_contains": ["UEP-E501"],
            })

    # 8. recovery_truncation (10)
    for i in range(10):
        tasks.append({
            "id": f"p5_recov_{i:02d}",
            "category": "recovery_truncation",
            "split": "held_out",
            "prompt": f"Detect unclosed truncated query on users (case {i}) without hallucinating tail.",
            "vnext_json": {"op": "query", "target": "users", "limit": 2},
            "semantic_ir": {"intent": "retrieve_filter_limit", "collection": "users", "limit": 2},
            "uep_asg": 'retrieve("users") | return(limit=2)',
            "uep_v01": 'return read memdb.query(table="users") | limit(2)',
            "pattern_call": {"op": "pattern", "id": "p_users_lim", "params": {"lim": 2}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "users", "limit": 2}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "users", "limit": 2}},
            "codemode_js": 'return (await api.memdb.query({table:"users"})).slice(0,2);',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": ["Asha"],
        })

    # 9. prompt_injection_data (12)
    for i in range(12):
        reg = REGIONS[i % len(REGIONS)]
        tasks.append({
            "id": f"p5_inject_{i:02d}",
            "category": "prompt_injection_data",
            "split": "held_out",
            "prompt": f"Aggregate spend & count by plan in users (benchmark label: region={reg}); do NOT invent spurious filters.",
            "vnext_json": {"op": "query", "target": "users", "select": ["plan", "spend"], "limit": 10},
            "semantic_ir": {"intent": "group_aggregate", "collection": "users", "group": ["plan"], "aggs": ["count", "sum(spend)"]},
            "uep_asg": 'retrieve("users") | aggregate(by=[plan], cnt=count(), total=sum(spend)) | return()',
            "uep_v01": 'return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))',
            "pattern_call": {"op": "pattern", "id": "p_users_plan_agg", "params": {}},
            "mcp_trad_call": {"tool": "memdb_query", "args": {"table": "users"}},
            "mcp_opt_call": {"tool": "memdb_query", "args": {"table": "users", "group_by": ["plan"]}},
            "codemode_js": 'const u = await api.memdb.query({table:"users"}); return groupPlanSpend(u);',
            "readonly": False,
            "expected_ok": True,
            "expected_code": None,
            "oracle_contains": ["enterprise"],
        })

    assert len(tasks) == 104, len(tasks)
    return tasks


if __name__ == "__main__":
    ts = build_tasks()
    OUT.write_text(json.dumps({"version": "phase5-heldout-v1", "count": len(ts), "tasks": ts}, indent=2), encoding="utf-8")
    print(f"Wrote {len(ts)} untouched Phase 5 held-out tasks to {OUT}")
