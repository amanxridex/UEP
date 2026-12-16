#!/usr/bin/env python3
"""Phase 5A Repository Security Hygiene, Dependency Independence & SBOM Verifier.

Generates `SBOM.json` directly from `cargo metadata` and performs comprehensive secret &
independence checks across:
  1. Working tree files
  2. Gitignored / checkpoint / log artifacts (when present)
  3. Complete Git commit history (`git rev-list --all`)
  4. Cargo resolved crate graph (verifies zero MCP / OpenAI / LangChain / CodeMode deps)
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SECRET_PATTERNS = [
    ("nvidia_api_key", re.compile(r"nvapi-[A-Za-z0-9_-]{12,}")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

FORBIDDEN_CORE_DEPS = (
    "mcp",
    "modelcontextprotocol",
    "openai",
    "langchain",
    "langgraph",
    "codemode",
    "jsonrpc",
    "openapi",
)


def generate_sbom() -> dict:
    raw = subprocess.check_output(["cargo", "metadata", "--format-version", "1"], cwd=str(ROOT), text=True)
    meta = json.loads(raw)
    ws_ids = set(meta.get("workspace_members", []))
    packages = []
    forbidden_hits = []
    for pkg in meta.get("packages", []):
        name = pkg.get("name", "")
        src = pkg.get("source") or "workspace"
        is_ws = pkg.get("id") in ws_ids
        if not is_ws:
            low = name.lower()
            if any(bad in low for bad in FORBIDDEN_CORE_DEPS):
                forbidden_hits.append(name)
        packages.append(
            {
                "name": name,
                "version": pkg.get("version"),
                "license": pkg.get("license"),
                "workspace": is_ws,
                "source": src,
            }
        )
    packages.sort(key=lambda x: (not x["workspace"], x["name"]))
    sbom = {
        "schema": "uep-sbom-v1",
        "workspace_crates": sum(1 for p in packages if p["workspace"]),
        "external_dependencies": sum(1 for p in packages if not p["workspace"]),
        "forbidden_protocol_deps_found": forbidden_hits,
        "packages": packages,
    }
    (ROOT / "SBOM.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return sbom


def scan_secrets() -> dict:
    text_exts = {".rs", ".py", ".ts", ".js", ".toml", ".json", ".jsonl", ".md", ".tla", ".cfg", ".txt", ".yml", ".yaml", ".ps1", ".sh"}
    workspace_hits = []
    files_scanned = 0
    for p in ROOT.rglob("*"):
        if not p.is_file() or ".git" in p.parts or "target" in p.parts:
            continue
        if p.suffix.lower() not in text_exts or p.name == "audit_hygiene.py":
            continue
        files_scanned += 1
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for label, rx in SECRET_PATTERNS:
            if rx.search(txt):
                workspace_hits.append({"file": str(p.relative_to(ROOT)), "pattern": label})

    revs = subprocess.check_output(["git", "rev-list", "--all"], cwd=str(ROOT), text=True).split()
    history_hits = []
    for r in revs:
        for label, _ in SECRET_PATTERNS:
            # Literal prefix grep across history trees
            prefix = {"nvidia_api_key": "nvapi-", "github_pat": "ghp_", "aws_access_key": "AKIA", "private_key_pem": "BEGIN PRIVATE KEY"}[label]
            res = subprocess.run(["git", "grep", "-I", "-n", prefix, r], cwd=str(ROOT), capture_output=True, text=True)
            for ln in res.stdout.splitlines():
                if "audit_hygiene.py" not in ln:
                    history_hits.append({"commit": r[:7], "pattern": label, "match": ln[:120]})

    return {
        "files_scanned": files_scanned,
        "commits_scanned": len(revs),
        "workspace_hits": workspace_hits,
        "history_hits": history_hits,
    }


def main() -> None:
    sbom = generate_sbom()
    secrets = scan_secrets()
    out = {
        "sbom_workspace_crates": sbom["workspace_crates"],
        "sbom_external_dependencies": sbom["external_dependencies"],
        "forbidden_protocol_deps": sbom["forbidden_protocol_deps_found"],
        "secret_scan": secrets,
    }
    print(json.dumps(out, indent=2))
    if sbom["forbidden_protocol_deps_found"] or secrets["workspace_hits"] or secrets["history_hits"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
