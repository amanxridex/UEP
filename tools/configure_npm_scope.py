#!/usr/bin/env python3
"""Configure or retarget the npm scope across all UEP workspace packages atomically."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / "packages"


def main() -> None:
    if len(sys.argv) != 2 or not sys.argv[1].startswith("@"):
        raise SystemExit("Usage: python tools/configure_npm_scope.py @<scope>")
    new_scope = sys.argv[1].rstrip("/")
    pkg_names = ["sdk", "provider", "runtime", "cli", "host", "conformance"]
    for pkg in pkg_names:
        pj = PACKAGES / pkg / "package.json"
        if not pj.exists():
            continue
        data = json.loads(pj.read_text(encoding="utf-8"))
        data["name"] = f"{new_scope}/{pkg}"
        for dep_field in ("dependencies", "peerDependencies", "optionalDependencies"):
            if dep_field in data and isinstance(data[dep_field], dict):
                updated = {}
                for k, v in data[dep_field].items():
                    if k.startswith("@") and "/" in k and k.split("/", 1)[1] in pkg_names:
                        updated[f"{new_scope}/{k.split('/', 1)[1]}"] = v
                    else:
                        updated[k] = v
                data[dep_field] = updated
        pj.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"Configured {pj}: {data['name']}")


if __name__ == "__main__":
    main()
