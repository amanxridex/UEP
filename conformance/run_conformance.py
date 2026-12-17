#!/usr/bin/env python3
"""Unified UEP Phase 6G Conformance Orchestrator across all 6 Profiles & 3 Languages."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_step(label: str, cmd: list[str]) -> None:
    print(f"==> {label}")
    res = subprocess.run(cmd, cwd=str(ROOT), text=True)
    if res.returncode != 0:
        raise SystemExit(f"FAILED ({res.returncode}): {label}")


def main() -> None:
    cli = ROOT / "target" / "release" / ("uep-cli.exe" if sys.platform == "win32" else "uep-cli")
    if not cli.exists():
        raise SystemExit(f"Missing release binary {cli}; run `cargo build --release -p uep-cli` first.")

    run_step("1. Built-in 6-Profile Rust Conformance (core, semantic, distributed, secure, context, provider)", [str(cli), "conformance", "--profile", "all"])
    run_step("2. Cross-Language Wire Vector & Client Conformance (Python)", [sys.executable, "clients/python/test_conformance.py"])
    run_step("3. Cross-Language Wire Vector & Client Conformance (TypeScript)", ["node", "clients/typescript/test_conformance.ts"])
    run_step("4. Native Provider SDK Conformance & Live Runtime Interop (Python)", [sys.executable, "sdk/python/test_provider_conformance.py"])
    run_step("5. Native Provider SDK Conformance & Live Runtime Interop (TypeScript)", ["node", "sdk/typescript/test_provider_conformance.ts"])
    run_step("6. External Standalone Polyglot Application (Python + TypeScript Providers)", [sys.executable, "examples/standalone_inventory/run_standalone.py"])
    print("\nALL 6 UEP CONFORMANCE PROFILES & POLYGLOT CHECKS PASSED.")


if __name__ == "__main__":
    main()
