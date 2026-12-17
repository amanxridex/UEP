#!/usr/bin/env python3
"""Phase 7F Production-Quality Local Distribution Packager & Provenance/SBOM Generator.

Creates clean reproducible installation archives in `dist/uep-0.7.0-rc3-windows-x86_64/`
(strictly local/private — never published to crates.io, PyPI, npm, or GitHub releases):
  1. Standalone `uep-cli.exe` + `uep-host` inference adapter
  2. Standalone Python SDK & Client wheel-ready folder (`uep_provider_sdk.py`, `uep_client.py`)
  3. Standalone TypeScript SDK & Client package (`package.json`, `uep_provider_sdk.ts`, `uep_client.ts`)
  4. Native provider examples (`examples/adoption/`, `crates/uep-sdk/examples/`)
  5. Canonical `uep.toml` config template, editor grammar (`uep.tmLanguage.json`), & Private Beta docs
  6. Offline `install.ps1` + `install.sh` + SHA-256 `CHECKSUMS.sha256` + `PROVENANCE.json`
  7. Clean-environment installation verification completely outside the development workspace.
"""

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.7.0-rc3"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    cli_bin = ROOT / "target" / "release" / ("uep-cli.exe" if os.name == "nt" else "uep-cli")
    if not cli_bin.exists():
        raise SystemExit(f"Build `cargo build --release -p uep-cli` first ({cli_bin} missing)")

    dist_root = ROOT / "dist"
    pkg_dir = dist_root / f"uep-{VERSION}-{platform.system().lower()}-{platform.machine().lower()}"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    for sub in ("bin", "config", "editor", "examples", "conformance", "docs", "sdk/python", "sdk/typescript", "sdk/rust-crate"):
        (pkg_dir / sub).mkdir(parents=True, exist_ok=True)

    # 1. Standalone CLI binary & host inference worker
    shutil.copy2(cli_bin, pkg_dir / "bin" / cli_bin.name)
    shutil.copy2(ROOT / "crates" / "uep-host" / "inference_local.py", pkg_dir / "bin" / "inference_local.py")

    # 2. Python installable local package structure (`pyproject.toml` + stdlib sources)
    shutil.copy2(ROOT / "sdk" / "python" / "uep_provider_sdk.py", pkg_dir / "sdk/python/uep_provider_sdk.py")
    shutil.copy2(ROOT / "clients" / "python" / "uep_client.py", pkg_dir / "sdk/python/uep_client.py")
    (pkg_dir / "sdk/python/pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "uep-sdk"\nversion = "0.7.0rc3"\nrequires-python = ">=3.10"\n'
        'description = "UEP Native Python Provider SDK & Wire v0.2 Client (zero external deps)"\n'
        'license = {text = "MIT OR Apache-2.0"}\n',
        encoding="utf-8",
    )

    # 3. TypeScript installable local package structure (`package.json` + TS sources)
    shutil.copy2(ROOT / "sdk" / "typescript" / "uep_provider_sdk.ts", pkg_dir / "sdk/typescript/uep_provider_sdk.ts")
    shutil.copy2(ROOT / "clients" / "typescript" / "uep_client.ts", pkg_dir / "sdk/typescript/uep_client.ts")
    (pkg_dir / "sdk/typescript/package.json").write_text(
        json.dumps({
            "name": "@uep-protocol/sdk",
            "version": VERSION,
            "type": "module",
            "license": "MIT OR Apache-2.0",
            "exports": {"./provider": "./uep_provider_sdk.ts", "./client": "./uep_client.ts"},
            "engines": {"node": ">=24.0.0"},
        }, indent=2),
        encoding="utf-8",
    )

    # 4. Rust SDK standalone crate source metadata notice + example
    shutil.copy2(ROOT / "crates" / "uep-sdk" / "Cargo.toml", pkg_dir / "sdk/rust-crate/Cargo.toml")
    shutil.copy2(ROOT / "crates" / "uep-sdk" / "examples" / "minimal_provider.rs", pkg_dir / "examples/rust_minimal_provider.rs")

    # 5. Config template, editor grammar, adoption examples, conformance vectors, & beta docs
    (pkg_dir / "config" / "uep.template.toml").write_text(
        subprocess.check_output([str(cli_bin), "help"], text=True),
        encoding="utf-8",
    )
    # Use clean init inside temp to emit canonical uep.toml cleanly
    tmp_cfg = Path(tempfile.mkdtemp())
    try:
        subprocess.run([str(cli_bin), "init", str(tmp_cfg)], check=True, stdout=subprocess.PIPE)
        shutil.copy2(tmp_cfg / "uep.toml", pkg_dir / "config" / "uep.toml")
        shutil.copy2(tmp_cfg / "pipeline.uep", pkg_dir / "config" / "pipeline.uep")
    finally:
        shutil.rmtree(tmp_cfg, ignore_errors=True)

    shutil.copy2(ROOT / "editor" / "uep.tmLanguage.json", pkg_dir / "editor/uep.tmLanguage.json")
    for fn in ("python_provider_example.py", "typescript_provider_example.ts", "direct_wire_client.py"):
        shutil.copy2(ROOT / "examples" / "adoption" / fn, pkg_dir / "examples" / fn)
    shutil.copy2(ROOT / "conformance" / "vectors.json", pkg_dir / "conformance/vectors.json")
    shutil.copy2(ROOT / "SBOM.json", pkg_dir / "SBOM.json")

    for doc in (
        "README.md", "SPECIFICATION.md", "NATIVE_AI_HOST.md", "PRIVATE_BETA_GUIDE.md",
        "INTEGRATION_GUIDE.md", "DEVELOPER_GUIDE.md", "SDK_REFERENCE.md", "CLI_REFERENCE.md",
        "CONFORMANCE_PROFILES.md", "KNOWN_LIMITATIONS.md", "COMPATIBILITY.md",
    ):
        p = ROOT / doc
        if p.exists():
            shutil.copy2(p, pkg_dir / "docs" / doc)

    # 6. Offline installer scripts (`install.ps1` / `install.sh`)
    (pkg_dir / "install.ps1").write_text(
        'param([string]$Prefix = "$env:LOCALAPPDATA\\Programs\\UEP")\n'
        'New-Item -ItemType Directory -Force -Path "$Prefix\\bin" | Out-Null\n'
        'Copy-Item "$PSScriptRoot\\bin\\*" "$Prefix\\bin\\" -Force\n'
        'Write-Host "Installed UEP CLI to $Prefix\\bin. Add to PATH: `$env:PATH = \'$Prefix\\bin;\' + `$env:PATH"\n',
        encoding="utf-8",
    )
    (pkg_dir / "install.sh").write_text(
        '#!/usr/bin/env sh\nset -e\nPREFIX="${1:-$HOME/.local/uep}"\nmkdir -p "$PREFIX/bin" "$PREFIX/sdk"\n'
        'cp -f "$(dirname "$0")"/bin/* "$PREFIX/bin/"\ncp -rf "$(dirname "$0")"/sdk/* "$PREFIX/sdk/"\n'
        'echo "Installed UEP artifacts to $PREFIX"\n',
        encoding="utf-8",
    )

    # 7. Deterministic SHA-256 checksums + SLSA-style Build Provenance JSON (excluding checksums itself)
    files = sorted(p for p in pkg_dir.rglob("*") if p.is_file())
    checksum_lines = []
    manifest = {}
    for f in files:
        rel = f.relative_to(pkg_dir).as_posix()
        digest = sha256_file(f)
        checksum_lines.append(f"{digest}  {rel}")
        manifest[rel] = {"sha256": digest, "bytes": f.stat().st_size}
    (pkg_dir / "CHECKSUMS.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    git_rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True).strip()
    prov = {
        "schema": "uep-build-provenance-v1",
        "version": VERSION,
        "git_commit": git_rev,
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
        "host_platform": platform.platform(),
        "rustc_version": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "artifact_count": len(files),
        "artifacts": manifest,
    }
    (pkg_dir / "PROVENANCE.json").write_text(json.dumps(prov, indent=2), encoding="utf-8")

    zip_path = dist_root / f"uep-{VERSION}-{platform.system().lower()}-{platform.machine().lower()}"
    archive = shutil.make_archive(str(zip_path), "zip", root_dir=str(pkg_dir))
    archive_sha = sha256_file(Path(archive))
    print(f"PACKAGED {archive} ({len(files)} files, zip_sha256={archive_sha[:16]}...)")

    # 8. Verify offline installation + execution from unpacked archive inside completely clean temp dir
    clean_dir = Path(tempfile.mkdtemp(prefix="uep_clean_install_"))
    try:
        shutil.unpack_archive(archive, clean_dir)
        installed = clean_dir / "installed"
        subprocess.run(
            ["powershell", "-ExecutionPolicy", "Bypass", "-File", str(clean_dir / "install.ps1"), "-Prefix", str(installed)],
            check=True, stdout=subprocess.PIPE, text=True,
        )
        exe = installed / "bin" / cli_bin.name
        subprocess.run([str(exe), "config-validate", str(clean_dir / "config" / "uep.toml")], check=True)
        subprocess.run([str(exe), "conformance", "--profile", "core"], check=True)
        env = dict(os.environ, PYTHONPATH=str(clean_dir / "sdk" / "python"))
        subprocess.run([sys.executable, str(clean_dir / "examples" / "python_provider_example.py")], env=env, check=True)
        print(f"@dist_verify PASS clean_install={clean_dir}")
    finally:
        shutil.rmtree(clean_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
