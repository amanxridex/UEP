#!/usr/bin/env python3
"""Python Native Provider SDK conformance & live Rust Runtime <-> Python Provider test."""

import hashlib
import hmac
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "clients" / "python"))

import uep_provider_sdk as sdk
import uep_client as client

DEMO_SECRET = b"uep-phase2-local-dev-hmac-secret-32b"


def issue_hmac_token(principal_id: str, tenant: str, scopes: list[str], ttl: int = 300) -> str:
    exp = int(time.time()) + ttl
    payload = f"uep1.{principal_id}.{tenant}.{exp}.{','.join(scopes)}"
    sig = hmac.new(DEMO_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def spawn_rust_service(exe: str, args: list[str]) -> tuple[subprocess.Popen, str]:
    proc = subprocess.Popen([exe, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if not line.startswith("READY "):
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"Failed starting {args}: '{line}' stderr='{err}'")
    return proc, line.removeprefix("READY ").strip()


def main() -> None:
    def lookup_sku(ctx: sdk.InvocationContext, args: dict) -> sdk.UepTable:
        ctx.check_cancelled()
        ctx.record_provenance("python://warehouse/inventory", "read_only", args)
        rows = [
            ["SKU-1", "Widget", 42, 19.5],
            ["SKU-2", "Bracket", 7, 4.25],
        ]
        if args.get("sku") != "*":
            rows = [r for r in rows if r[0] == args["sku"]]
        return sdk.UepTable(columns=["sku", "title", "stock", "price"], rows=rows)

    def adjust_stock(ctx: sdk.InvocationContext, args: dict) -> bool:
        ctx.check_cancelled()
        return True

    prov = (
        sdk.UepProviderSdk("pyinv", version="0.4.0", locality="eu-west")
        .capability(
            "pyinv.lookup",
            effect="read",
            required_scope="pyinv:read",
            params=[sdk.ParamSpec("sku", "Text", required=True)],
            return_type="Table",
            handler=lookup_sku,
            summary="Lookup inventory stock by SKU",
            tags=["inventory", "warehouse"],
        )
        .capability(
            "pyinv.adjust",
            effect="write",
            required_scope="pyinv:write",
            params=[sdk.ParamSpec("sku", "Text", required=True)],
            return_type="Bool",
            handler=adjust_stock,
            requires_approval=True,
            summary="Adjust SKU stock level",
        )
    )

    checks = sdk.verify_python_provider_conformance(prov)
    assert checks == 5

    # End-to-end live cross-language test: Rust Registry -> Python Provider -> Rust Runtime -> Python Client
    exe = str(ROOT / "target" / "debug" / "uep-cli.exe")
    if not os.path.exists(exe):
        exe = str(ROOT / "target" / "release" / "uep-cli.exe")
    if not os.path.exists(exe):
        raise FileNotFoundError("Build uep-cli first via `cargo build -p uep-cli`")

    p_addr = prov.bind_and_start("127.0.0.1", 0)
    procs: list[subprocess.Popen] = []
    try:
        p_reg, reg_addr = spawn_rust_service(exe, ["serve-registry", "127.0.0.1:0"])
        procs.append(p_reg)
        reg_tok = issue_hmac_token("py_prov_1", "sys", ["provider:register:pyinv"])
        rev = prov.register_with_registry(reg_addr, "py_prov_1", p_addr, reg_tok)
        assert rev >= 1

        p_rt, rt_addr = spawn_rust_service(exe, ["serve-runtime", "127.0.0.1:0", reg_addr])
        procs.append(p_rt)

        host, port_s = rt_addr.split(":")
        cli = client.UepPythonClient(host, int(port_s))
        cli_tok = issue_hmac_token("ro_caller", "acme", ["pyinv:read"])
        ack = cli.handshake("py-sdk-test", cli_tok)

        res = cli.execute(ack["session_id"], 'return read pyinv.lookup(sku="*")')
        assert res["status"] == "Completed", f"Unexpected error: {res['error']}"
        assert isinstance(res["value"], client.UepTable)
        assert len(res["value"].rows) == 2

        # Scope enforcement: read-only principal blocked from calling Python write capability statically
        deny = cli.execute(ack["session_id"], 'return write pyinv.adjust(sku="SKU-1")')
        assert deny["status"] == "Failed" and deny["error"]["code"] == "UEP-E301"
        cli.close()
        assert len(prov.recent_provenance) >= 1
        print("[Python Provider SDK] Conformance (5/5) + live Rust Runtime <-> Python Provider passed!")
    finally:
        prov.stop()
        for p in reversed(procs):
            p.kill()
            p.wait(timeout=5)


if __name__ == "__main__":
    main()
