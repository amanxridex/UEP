#!/usr/bin/env python3
"""Standalone external UEP application built solely over public CLI + Python/TS SDKs."""

import hashlib
import hmac
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "clients" / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import uep_client as client
from inventory_provider import build_inventory_provider

DEMO_SECRET = b"uep-phase2-local-dev-hmac-secret-32b"


def issue_token(pid: str, tenant: str, scopes: list[str]) -> str:
    exp = int(time.time()) + 300
    payload = f"uep1.{pid}.{tenant}.{exp}.{','.join(scopes)}"
    sig = hmac.new(DEMO_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def spawn_ready(cmd: list[str], prefix: str = "READY ") -> tuple[subprocess.Popen, str]:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.stdout is not None
    ln = p.stdout.readline().strip()
    if not ln.startswith(prefix):
        err = p.stderr.read() if p.stderr else ""
        p.kill()
        raise RuntimeError(f"Failed starting {cmd}: {ln!r} err={err}")
    return p, ln[len(prefix) :].split()[0]


def main() -> None:
    cli = str(ROOT / "target" / "release" / ("uep-cli.exe" if sys.platform == "win32" else "uep-cli"))
    tmp = Path(tempfile.mkdtemp(prefix="uep_standalone_"))
    procs: list[subprocess.Popen] = []
    py_prov = build_inventory_provider()
    try:
        # 1. Public CLI project scaffold & static validation
        subprocess.run([cli, "init", str(tmp)], check=True, stdout=subprocess.PIPE, text=True)
        subprocess.run([cli, "validate", str(tmp / "pipeline.uep")], check=True, stdout=subprocess.PIPE, text=True)

        # 2. Boot standalone Registry + Python Provider + TypeScript Provider + UEP Runtime
        p_reg, reg_addr = spawn_ready([cli, "serve-registry", "127.0.0.1:0"])
        procs.append(p_reg)

        py_addr = py_prov.bind_and_start("127.0.0.1", 0)
        py_prov.register_with_registry(reg_addr, "py_stock_1", py_addr, issue_token("py_stock_1", "sys", ["provider:register:stock"]))

        ts_tok = issue_token("ts_pricing_1", "sys", ["provider:register:pricing"])
        p_ts, _ = spawn_ready(["node", str(Path(__file__).resolve().parent / "pricing_provider.ts"), reg_addr, ts_tok], "READY_TS ")
        procs.append(p_ts)

        p_rt, rt_addr = spawn_ready([cli, "runtime", "start", "127.0.0.1:0", "--registry", reg_addr])
        procs.append(p_rt)

        # 3. Cross-provider parallel join over UBFv2 from standalone Python client
        host, port_s = rt_addr.split(":")
        cli_conn = client.UepPythonClient(host, int(port_s))
        ack = cli_conn.handshake("standalone-app", issue_token("inv_user", "acme", ["stock:read", "pricing:read"]))
        script = (
            'par {\n'
            '  s = read stock.list(region="EU")\n'
            '  p = read pricing.list()\n'
            '}\n'
            'j = join(s, p, on=(s.sku == p.sku), kind="inner")\n'
            'return j | agg(skus=count(), total_qty=sum(qty), total_price=sum(unit_usd))'
        )
        res = cli_conn.execute(ack["session_id"], script)
        cli_conn.close()
        assert res["status"] == "Completed", f"Failed: {res['error']}"
        print("@standalone PASS cross_provider_join=", res["value"].rows)
    finally:
        py_prov.stop()
        for p in reversed(procs):
            p.kill()
            p.wait(timeout=5)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
