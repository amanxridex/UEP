#!/usr/bin/env python3
"""Packages ONLY distributed UEP artifacts into an isolated temp directory (NO source repo access)
and executes all adoption examples inside that clean environment to verify Phase 7B adoption.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    cli_src = ROOT / "target" / "release" / ("uep-cli.exe" if sys.platform == "win32" else "uep-cli")
    if not cli_src.exists():
        raise SystemExit(f"Build release CLI first: {cli_src}")

    bundle = Path(tempfile.mkdtemp(prefix="uep_isolated_adoption_"))
    runtime_proc = None
    try:
        (bundle / "bin").mkdir()
        (bundle / "docs").mkdir()
        shutil.copy2(cli_src, bundle / "bin" / cli_src.name)
        shutil.copy2(ROOT / "sdk" / "python" / "uep_provider_sdk.py", bundle / "uep_provider_sdk.py")
        shutil.copy2(ROOT / "clients" / "python" / "uep_client.py", bundle / "uep_client.py")
        shutil.copy2(ROOT / "sdk" / "typescript" / "uep_provider_sdk.ts", bundle / "uep_provider_sdk.ts")
        shutil.copy2(ROOT / "clients" / "typescript" / "uep_client.ts", bundle / "uep_client.ts")
        shutil.copy2(ROOT / "examples" / "adoption" / "python_provider_example.py", bundle / "python_provider_example.py")
        shutil.copy2(ROOT / "examples" / "adoption" / "typescript_provider_example.ts", bundle / "typescript_provider_example.ts")
        shutil.copy2(ROOT / "examples" / "adoption" / "direct_wire_client.py", bundle / "direct_wire_client.py")
        for doc in ("DEVELOPER_GUIDE.md", "SDK_REFERENCE.md", "CLI_REFERENCE.md", "NATIVE_AI_HOST.md"):
            if (ROOT / doc).exists():
                shutil.copy2(ROOT / doc, bundle / "docs" / doc)

        cli = str(bundle / "bin" / cli_src.name)
        # Verify CLI project scaffold, config validation, & execution completely from isolated dir
        ws = bundle / "user_project"
        subprocess.run([cli, "init", str(ws)], cwd=str(bundle), check=True)
        subprocess.run([cli, "config-validate", str(ws / "uep.toml")], cwd=str(bundle), check=True)
        subprocess.run([cli, "execute", str(ws / "pipeline.uep")], cwd=str(bundle), check=True)

        # Verify Python & TypeScript minimal providers run from clean isolated dir with ZERO repo PYTHONPATH
        subprocess.run([sys.executable, "python_provider_example.py"], cwd=str(bundle), check=True)
        subprocess.run(["node", "typescript_provider_example.ts"], cwd=str(bundle), check=True)

        # Verify raw wire-protocol direct client (zero SDK imports!) against packaged uep-cli standalone runtime
        runtime_proc = subprocess.Popen(
            [cli, "runtime", "start", "127.0.0.1:0"],
            cwd=str(bundle),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert runtime_proc.stdout is not None
        ready = runtime_proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"Expected READY, got {ready!r}"
        rt_addr = ready[len("READY "):].strip()
        subprocess.run([sys.executable, "direct_wire_client.py", rt_addr], cwd=str(bundle), check=True)
        print(f"@adoption PASS isolated_bundle={bundle}")
    finally:
        if runtime_proc is not None:
            runtime_proc.kill()
            runtime_proc.wait(timeout=5)
        shutil.rmtree(bundle, ignore_errors=True)


if __name__ == "__main__":
    main()
