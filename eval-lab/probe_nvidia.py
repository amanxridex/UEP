#!/usr/bin/env python3
"""Discover and probe accessible NVIDIA NIM models for Phase 9A.
Reads NVIDIA_API_KEY from environment only; never logs or persists credentials.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://integrate.api.nvidia.com/v1"
OUT = Path(__file__).resolve().parent / "nvidia_model_probes.json"


def api_get(path: str, key: str) -> dict:
    req = urllib.request.Request(
        f"{BASE}{path}",
        headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def api_post(path: str, key: str, payload: dict, timeout: int = 30) -> tuple[int, dict, float]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            dt = (time.perf_counter() - t0) * 1000.0
            return resp.status, json.loads(resp.read().decode("utf-8")), round(dt, 1)
    except urllib.error.HTTPError as e:
        dt = (time.perf_counter() - t0) * 1000.0
        body = e.read().decode("utf-8", errors="replace")[:300]
        return e.code, {"error": body}, round(dt, 1)
    except Exception as e:
        dt = (time.perf_counter() - t0) * 1000.0
        return 0, {"error": str(e)[:200]}, round(dt, 1)


def main() -> None:
    key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not key:
        print("ERROR: NVIDIA_API_KEY is not set", file=sys.stderr)
        sys.exit(2)

    catalog = api_get("/models", key)
    all_ids = sorted(m["id"] for m in catalog.get("data", []))
    print(f"Discovered {len(all_ids)} models in /v1/models")

    # Priority historical + target families
    priority = [
        "poolside/laguna-xs-2.1",
        "qwen/qwen4-35b-a3b",
        "nvidia/nemotron-3.5-lightning-30b-a3b",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        "nvidia/nemotron-3-ultra-550b-a55b",
    ]
    families = ("deepseek", "qwen", "mistral", "kimi", "moonshot", "gemma", "nemotron", "llama", "minimax", "glm", "step")
    candidates = list(dict.fromkeys(
        [m for m in priority if m in all_ids]
        + [m for m in all_ids if any(f in m.lower() for f in families) and not any(x in m.lower() for x in ("embed", "guard", "safety", "topic", "translate", "clip", "retriever", "vl-"))]
    ))

    probes = []
    for mid in candidates:
        # 1) Standard chat probe with max_tokens=2048
        st, body, ms = api_post("/chat/completions", key, {
            "model": mid,
            "messages": [{"role": "user", "content": 'Return only JSON: {"op":"memdb.query","table":"users","limit":1}'}],
            "temperature": 0.0,
            "max_tokens": 2048,
        }, timeout=35)
        entry = {"model": mid, "status": st, "latency_ms": ms}
        if st == 200 and "choices" in body and body["choices"]:
            ch = body["choices"][0]
            msg = ch.get("message", {}) or {}
            usage = body.get("usage", {}) or {}
            details = usage.get("completion_tokens_details") or {}
            reasoning_tok = usage.get("reasoning_tokens", details.get("reasoning_tokens", 0)) or 0
            entry.update({
                "finish_reason": ch.get("finish_reason"),
                "content_len": len((msg.get("content") or "").strip()),
                "has_reasoning_content": bool(msg.get("reasoning_content")),
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "reasoning_tokens": reasoning_tok,
                "total_tokens": usage.get("total_tokens", 0),
            })
            # 2) Probe json_object support quickly
            st2, _, ms2 = api_post("/chat/completions", key, {
                "model": mid,
                "messages": [{"role": "user", "content": 'Output {"ok":true}'}],
                "temperature": 0.0,
                "max_tokens": 1024,
                "response_format": {"type": "json_object"},
            }, timeout=25)
            entry["json_object_status"] = st2
        else:
            entry["error"] = body.get("error", "")[:180]
        probes.append(entry)
        print(json.dumps(entry))

    OUT.write_text(json.dumps({"total_catalog": len(all_ids), "all_ids": all_ids, "probes": probes}, indent=2), encoding="utf-8")
    print(f"Saved {OUT}")


if __name__ == "__main__":
    main()
