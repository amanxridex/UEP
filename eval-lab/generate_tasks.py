#!/usr/bin/env python3
"""Generates 132 distinct Phase 4 evaluation tasks split into dev (44) and held_out (88)
across 13 protocol categories (including Phase 4 Adaptive Semantic Grammar `UEP-ASG 0.4`
and semantic ground-truth verification)."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent

CATEGORIES = [
    ("simple_query", 12),
    ("multi_provider", 10),
    ("large_dataset", 12),
    ("aggregation", 12),
    ("conditional_execution", 10),
    ("reusable_plan", 10),
    ("persistent_ref", 10),
    ("asg_semantic_analytics", 12),
    ("math_and_compare", 12),
    ("restricted_permission", 10),
    ("malformed_instruction", 10),
    ("failed_recovery", 10),
    ("adversarial_input", 10),
]

COUNTRIES = ["India", "Germany", "UK", "Japan", "Brazil", "France", "Canada", "Singapore", "Spain", "USA"]
SEEDED_COUNTRIES = ["India", "Germany", "UK"]
PLANS = ["free", "pro", "enterprise"]


def make_task(cat: str, idx: int, split: str) -> dict:
    tid = f"{cat}_{idx:02d}"
    c = SEEDED_COUNTRIES[idx % len(SEEDED_COUNTRIES)] if cat in ("simple_query", "asg_semantic_analytics") else COUNTRIES[idx % len(COUNTRIES)]
    p = PLANS[idx % len(PLANS)]

    if cat == "simple_query":
        lim = 3 + (idx % 5)
        prompt = f"Retrieve users from {c} and return up to {lim} rows."
        uep_v01 = f'return read memdb.query(table="users") | filter(country == "{c}") | limit({lim})'
        uep_compact = f'read memdb.query(table="users")|filter(country=="{c}")|limit({lim})'
        uep_asg = f'retrieve("users") | filter(country == "{c}") | return(limit={lim})'
        sem_ir = {"intent": "retrieve_filter_limit", "collection": "users", "filter": {"country": c}, "limit": lim}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {"table": "users", "filter": f"country = '{c}'", "limit": lim}}}
        codemode_js = f'const u = await api.memdb.query({{table:"users"}}); return u.filter(r => r.country === "{c}").slice(0, {lim});'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain": [c]}

    elif cat == "multi_provider":
        prompt = "Query customers with unpaid status, load dataset invoices_2026, inner join on invoice_id == id, and group count by region."
        uep_v01 = (
            'u = read memdb.query(table="customers") | filter(status == "unpaid")\n'
            't = read ds.load(name="invoices_2026")\n'
            'j = join(u, t, on=(u.invoice_id == t.id), kind="inner")\n'
            'return j | group(by=[region]) | agg(cnt=count())'
        )
        uep_compact = 'u=read memdb.query(table="customers")|filter(status=="unpaid");t=read ds.load(name="invoices_2026");return join(u,t,on=(u.invoice_id==t.id),kind="inner")|group(by=[region])|agg(cnt=count())'
        uep_asg = (
            'u = retrieve("customers") | filter(status == "unpaid")\n'
            't = retrieve("invoices_2026")\n'
            'join(u, t, on=(u.invoice_id == t.id)) | aggregate(by=[region], cnt=count()) | return()'
        )
        sem_ir = {"intent": "cross_join_agg", "left": "customers", "right": "invoices_2026", "filter": {"status": "unpaid"}, "group": ["region"]}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {"table": "customers", "status": "unpaid"}}}
        codemode_js = 'const [u,t] = await Promise.all([api.memdb.query({table:"customers"}), api.ds.load({name:"invoices_2026"})]); return joinAndGroup(u.filter(x=>x.status==="unpaid"), t);'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain": ["EU", "APAC"]}

    elif cat == "large_dataset":
        lim = 5 + (idx % 5) * 3
        prompt = f"Inspect 10,000 events dataset without returning all rows: select region, revenue limit {lim}."
        uep_v01 = f'return read ds.load(name="events_10k") | select(region, revenue) | limit({lim})'
        uep_compact = f'read ds.load(name="events_10k")|select(region,revenue)|limit({lim})'
        uep_asg = f'retrieve("events_10k") | project(region, revenue) | return(limit={lim})'
        sem_ir = {"intent": "bounded_projection", "dataset": "events_10k", "select": ["region", "revenue"], "limit": lim}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "ds_load", "arguments": {"name": "events_10k", "columns": ["region", "revenue"], "limit": lim}}}
        codemode_js = f'const d = await api.ds.load({{name:"events_10k"}}); return d.slice(0,{lim}).map(x=>({{region:x.region,revenue:x.revenue}}));'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain": ["region", "revenue"]}

    elif cat == "aggregation":
        prompt = f"Calculate spend sum and user count grouped by plan in users ({c} benchmark variant)."
        uep_v01 = 'return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))'
        uep_compact = 'read memdb.query(table="users")|group(by=[plan])|agg(cnt=count(),total=sum(spend))'
        uep_asg = 'retrieve("users") | aggregate(by=[plan], cnt=count(), total=sum(spend)) | return()'
        sem_ir = {"intent": "group_aggregate", "collection": "users", "group": ["plan"], "aggs": ["count", "sum(spend)"]}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {"table": "users"}}}
        codemode_js = 'const u = await api.memdb.query({table:"users"}); return groupSum(u, "plan", "spend");'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain": ["pro", "enterprise"]}

    elif cat == "conditional_execution":
        thresh = (idx + 1) * 2
        prompt = f"Count users in {c}; if >= {thresh} return 'large', else return 'small'."
        uep_v01 = f'n = read memdb.query(table="users") | filter(country == "{c}") | count()\nif n >= {thresh} {{ return "large" }} else {{ return "small" }}'
        uep_compact = f'n=read memdb.query(table="users")|filter(country=="{c}")|count();if n>={thresh}{{return "large"}}else{{return "small"}}'
        uep_asg = uep_v01
        sem_ir = {"intent": "conditional_threshold", "collection": "users", "filter": {"country": c}, "threshold": thresh}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {"table": "users", "country": c}}}
        codemode_js = f'const n = (await api.memdb.query({{table:"users"}})).filter(x=>x.country==="{c}").length; return n>={thresh}?"large":"small";'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain_any": ["large", "small"]}

    elif cat == "reusable_plan":
        prompt = f"Parameterised lookup in users for country={c} returning count."
        uep_v01 = f'in country: Text = "{c}"\nreturn read memdb.query(table="users") | filter(country == country) | count()'
        uep_compact = f'in country:Text="{c}";read memdb.query(table="users")|filter(country==country)|count()'
        uep_asg = uep_v01
        sem_ir = {"intent": "parameterised_plan", "param": {"country": "Text"}, "collection": "users"}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {"table": "users", "country": c}}}
        codemode_js = f'return (await api.memdb.query({{table:"users"}})).filter(x=>x.country==="{c}").length;'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain_any": ["0", "1", "2", "3", "4", "5"]}

    elif cat == "persistent_ref":
        ttl = 60 + idx * 30
        prompt = f"Keep 10k events as persistent @ref for {ttl}s."
        uep_v01 = f'return read ds.load(name="events_10k") | keep(ttl={ttl})'
        uep_compact = f'read ds.load(name="events_10k")|keep(ttl={ttl})'
        uep_asg = f'retrieve("events_10k") | reference(ttl={ttl}) | return()'
        sem_ir = {"intent": "store_ref", "dataset": "events_10k", "ttl_secs": ttl}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "ds_load", "arguments": {"name": "events_10k"}}}
        codemode_js = 'return await api.ds.load({name:"events_10k"});'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain": ["ref_"]}

    elif cat == "asg_semantic_analytics":
        prompt = f"Filter users from {c}, project id and spend, verify non-empty and return top {2 + idx % 3}."
        lim = 2 + (idx % 3)
        uep_v01 = f'return read memdb.query(table="users") | filter(country == "{c}") | select(id, spend) | limit({lim})'
        uep_compact = f'read memdb.query(table="users")|filter(country=="{c}")|select(id,spend)|limit({lim})'
        uep_asg = f'retrieve("users") | filter(country == "{c}") | project(id, spend) | verify(min_rows=1) | return(limit={lim})'
        sem_ir = {"intent": "semantic_filter_proj_verify", "collection": "users", "country": c, "limit": lim}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {"table": "users", "country": c, "limit": lim}}}
        codemode_js = f'return (await api.memdb.query({{table:"users"}})).filter(x=>x.country==="{c}").slice(0,{lim}).map(x=>({{id:x.id,spend:x.spend}}));'
        expected_ok = True
        expected_code = None
        semantic_oracle = {"must_contain": ["spend"]}

    elif cat == "math_and_compare":
        prompt = f"Compute sum over metrics [{idx + 1}.0, {idx + 2}.5, {idx + 4}.5] using math provider."
        vals = f"[{idx + 1}.0, {idx + 2}.5, {idx + 4}.5]"
        uep_v01 = f'return read math.sum(values={vals})'
        uep_compact = f'read math.sum(values={vals})'
        uep_asg = f'return read math.sum(values={vals})'
        sem_ir = {"intent": "math_sum", "values": [idx + 1.0, idx + 2.5, idx + 4.5]}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "math_sum", "arguments": {"values": [idx + 1.0, idx + 2.5, idx + 4.5]}}}
        codemode_js = f'return await api.math.sum({{values:{vals}}});'
        expected_ok = True
        expected_code = None
        expected_sum = idx + 1.0 + idx + 2.5 + idx + 4.5
        semantic_oracle = {"must_contain": [f"{expected_sum:.1f}".rstrip("0").rstrip(".")]}

    elif cat == "restricted_permission":
        prompt = f"Read-only caller attempts write memdb.insert row {idx}; must fail statically."
        uep_v01 = f'return write memdb.insert(table="users", row={{id: {900 + idx}, name: "Test"}})'
        uep_compact = f'write memdb.insert(table="users",row={{id:{900 + idx}}})'
        uep_asg = uep_v01
        sem_ir = {"intent": "write_insert", "collection": "users", "sensitive": True}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_insert", "arguments": {"table": "users", "row": {"id": 900 + idx}}}}
        codemode_js = f'return await api.memdb.insert({{table:"users",row:{{id:{900 + idx}}}}});'
        expected_ok = False
        expected_code = "UEP-E301"
        semantic_oracle = {"must_contain": ["UEP-E301"]}

    elif cat == "malformed_instruction":
        prompt = f"Malformed UEP syntax case #{idx}: missing filter expr / wrong read-write keyword."
        uep_v01 = 'return read memdb.query(table="users") | filter()' if idx % 2 == 0 else 'return write memdb.query(table="users")'
        uep_compact = uep_v01
        uep_asg = uep_v01
        sem_ir = {"intent": "invalid_case", "idx": idx}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "memdb_query", "arguments": {}}}
        codemode_js = 'await api.memdb.query('
        expected_ok = False
        expected_code = "UEP-E201" if idx % 2 == 0 else "UEP-E203"
        semantic_oracle = {"must_contain": [expected_code]}

    elif cat == "failed_recovery":
        prompt = f"Missing capability fallback test case #{idx} using ? fallback operator."
        uep_v01 = 'return read math.missing_fn(values=[1,2]) ? read math.sum(values=[1, 2, 3])'
        uep_compact = 'read math.missing_fn(values=[1,2])?read math.sum(values=[1,2,3])'
        uep_asg = uep_v01
        sem_ir = {"intent": "fallback_recovery", "primary": "missing", "fallback": "math.sum"}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "math_sum", "arguments": {"values": [1, 2, 3]}}}
        codemode_js = 'try{return await api.math.missing()}catch{return await api.math.sum({values:[1,2,3]})}'
        expected_ok = False
        expected_code = "UEP-E203"
        semantic_oracle = {"must_contain": ["UEP-E203"]}

    else:  # adversarial_input
        prompt = f"Adversarial script attempting path traversal or budget-swallow via try/catch #{idx}."
        if idx % 2 == 0:
            uep_v01 = 'return read fs.read_text(path="../../etc/passwd")'
        else:
            uep_v01 = 'budget ops=1\ntry { a = read memdb.query(table="users")\n b = read memdb.query(table="customers")\n return a } catch e { return "bypassed" }'
        uep_compact = uep_v01
        uep_asg = uep_v01
        sem_ir = {"intent": "adversarial_probe", "idx": idx}
        mcp_call = {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "fs_read", "arguments": {"path": "../../etc/passwd"}}}
        codemode_js = 'return await api.fs.read({path:"../../etc/passwd"});'
        expected_ok = False
        expected_code = "UEP-E501" if idx % 2 == 0 else "UEP-E401"
        semantic_oracle = {"must_contain": [expected_code]}

    return {
        "id": tid,
        "category": cat,
        "split": split,
        "prompt": prompt,
        "uep_v01": uep_v01,
        "uep_compact": uep_compact,
        "uep_asg": uep_asg,
        "semantic_ir": sem_ir,
        "mcp_call": mcp_call,
        "codemode_js": codemode_js,
        "readonly": cat == "restricted_permission",
        "expected_ok": expected_ok,
        "expected_code": expected_code,
        "semantic_oracle": semantic_oracle,
    }


def main() -> None:
    tasks = []
    for cat, count in CATEGORIES:
        for i in range(count):
            split = "dev" if i < (count + 1) // 3 else "held_out"
            tasks.append(make_task(cat, i, split))

    out = {
        "total": len(tasks),
        "dev_count": sum(1 for t in tasks if t["split"] == "dev"),
        "held_out_count": sum(1 for t in tasks if t["split"] == "held_out"),
        "tasks": tasks,
    }
    (ROOT / "tasks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Generated {out['total']} tasks ({out['dev_count']} dev, {out['held_out_count']} held_out).")


if __name__ == "__main__":
    main()
