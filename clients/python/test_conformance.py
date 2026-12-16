"""
Cross-language conformance runner for the independent Python UEP client.
Verifies binary wire vectors and runs live multi-process TCP conformance checks
against independent Rust Registry, Provider, and Runtime OS processes.
"""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uep_client as uep

ROOT = Path(__file__).resolve().parents[2]
VECTORS_PATH = ROOT / "conformance" / "vectors.json"
DEMO_SECRET = b"uep-phase2-local-dev-hmac-secret-32b"


def issue_hmac_token(principal_id: str, tenant: str, scopes: list[str], ttl: int = 300) -> str:
    exp = int(time.time()) + ttl
    payload = f"uep1.{principal_id}.{tenant}.{exp}.{','.join(scopes)}"
    sig = hmac.new(DEMO_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_wire_vectors(vectors: dict) -> None:
    for v in vectors["wire_vectors"]:
        body = bytearray()
        uep.write_varuint(body, v["correlation_id"])
        if v["msg_type"] == "Ping":
            uep.write_varuint(body, v["nonce"])
            frame = uep.pack_frame(uep.MSG_PING, bytes(body), compress=False)
        elif v["msg_type"] == "FlowCredit":
            uep.write_varuint(body, v["credits"])
            frame = uep.pack_frame(uep.MSG_FLOW_CREDIT, bytes(body), compress=False)
        elif v["msg_type"] == "Close":
            uep.write_vstr(body, v["reason"])
            frame = uep.pack_frame(uep.MSG_CLOSE, bytes(body), compress=False)
        else:
            raise AssertionError(f"Unhandled vector msg_type: {v['msg_type']}")

        got_hex = frame.hex()
        assert got_hex == v["hex"], f"{v['name']}: expected {v['hex']}, got {got_hex}"
        mtype, decoded_body = uep.unpack_frame(bytes.fromhex(v["hex"]))
        assert len(decoded_body) > 0 and mtype in (uep.MSG_PING, uep.MSG_FLOW_CREDIT, uep.MSG_CLOSE)

    for bad in vectors["malformed_wire_vectors"]:
        try:
            uep.unpack_frame(bytes.fromhex(bad["hex"]))
            raise AssertionError(f"Expected malformed failure for {bad['name']}")
        except uep.UepWireError as err:
            assert err.code == bad["expected_error"], f"{bad['name']}: got {err.code}"

    print(f"[Python Conformance] Wire vectors & malformed frames passed ({len(vectors['wire_vectors']) + len(vectors['malformed_wire_vectors'])} checks).")


def spawn_rust_service(exe: str, args: list[str]) -> tuple[subprocess.Popen, str]:
    proc = subprocess.Popen(
        [exe, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if not line.startswith("READY "):
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"Failed starting {args}: line='{line}' stderr='{err}'")
    return proc, line.removeprefix("READY ").strip()


def run_live_conformance(vectors: dict) -> None:
    exe = str(ROOT / "target" / "debug" / "uep-cli.exe")
    if not os.path.exists(exe):
        exe = str(ROOT / "target" / "release" / "uep-cli.exe")
    if not os.path.exists(exe):
        raise FileNotFoundError("Build uep-cli first via cargo build -p uep-cli")

    procs: list[subprocess.Popen] = []
    try:
        p_reg, reg_addr = spawn_rust_service(exe, ["serve-registry", "127.0.0.1:0"])
        procs.append(p_reg)
        p_m, _ = spawn_rust_service(exe, ["serve-provider-memdb", "127.0.0.1:0", reg_addr])
        procs.append(p_m)
        p_d, _ = spawn_rust_service(exe, ["serve-provider-ds", "127.0.0.1:0", reg_addr])
        procs.append(p_d)
        p_rt, rt_addr = spawn_rust_service(exe, ["serve-runtime", "127.0.0.1:0", reg_addr])
        procs.append(p_rt)

        host, port_s = rt_addr.split(":")
        client = uep.UepPythonClient(host, int(port_s))
        tok = issue_hmac_token("py_tester", "acme", ["memdb:read", "ds:read"])
        ack = client.handshake("python-conformance", tok)
        assert ack["principal_id"] == "py_tester"
        assert client.ping(12345) == 12345

        # Cold + warm discovery checks
        d_cold = client.discover(ack["session_id"])
        assert not d_cold["unchanged"] and len(d_cold["capabilities"]) == 4
        d_warm = client.discover(ack["session_id"], known_digest=d_cold["manifest_digest"])
        assert d_warm["unchanged"] and len(d_warm["capabilities"]) == 0

        # Valid instruction fixtures
        for fx in vectors["valid_scripts"]:
            res = client.execute(ack["session_id"], fx["script"], stream_chunks=True)
            assert res["status"] == "Completed", f"{fx['name']}: {res['error']}"
            if "expected_rows" in fx:
                assert isinstance(res["value"], uep.UepTable)
                assert len(res["value"].rows) == fx["expected_rows"]
            if "expected_val_int" in fx:
                assert res["value"]["val"] == fx["expected_val_int"]

        # Invalid instruction fixtures
        for fx in vectors["invalid_scripts"]:
            res = client.execute(ack["session_id"], fx["script"])
            assert res["status"] == "Failed", f"{fx['name']} unexpectedly succeeded"
            assert res["error"]["code"] == fx["expected_error"], f"{fx['name']}: got {res['error']}"

        # Persistent Ref creation, follow-up query, and drop over TCP from Python
        ref_res = client.execute(
            ack["session_id"],
            'return read ds.load(name="events_10k") | keep(ttl=120)',
        )
        assert ref_res["status"] == "Completed"
        handle = ref_res["value"]
        assert isinstance(handle, uep.UepRef) and handle.row_count == 10000

        q_res = client.execute(
            ack["session_id"],
            'in d: Ref<Table>; return d | filter(region == "EU") | agg(c=count())',
            inputs={"d": handle},
        )
        assert q_res["status"] == "Completed"
        assert q_res["value"].rows[0][0] == 2500

        assert client.drop_ref(ack["session_id"], handle.id) is True
        client.close()
        print("[Python Conformance] Live 5-process cross-language TCP conformance passed!")
    finally:
        for p in reversed(procs):
            p.kill()
            p.wait(timeout=5)


if __name__ == "__main__":
    with open(VECTORS_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    verify_wire_vectors(data)
    run_live_conformance(data)
