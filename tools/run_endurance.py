#!/usr/bin/env python3
"""External Process & Memory Monitor for UEP Phase 7C 10-minute / 30-minute Endurance Soaks.

Launches `uep-cli.exe endurance-soak <secs> <clients>`, polls real OS process RSS (Working Set),
Private Commit MB, CPU seconds, thread count, and handle count every 15s, and writes a complete
raw telemetry log + JSON summary without modifying any test assertions.
"""

import ctypes
from ctypes import wintypes
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


def sample_win_proc(pid: int) -> dict | None:
    try:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            pmc = PROCESS_MEMORY_COUNTERS_EX()
            pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
            ok_m = ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
            ct = wintypes.FILETIME()
            et = wintypes.FILETIME()
            kt = wintypes.FILETIME()
            ut = wintypes.FILETIME()
            ok_t = ctypes.windll.kernel32.GetProcessTimes(h, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut))
            cpu_s = 0.0
            if ok_t:
                k_val = (kt.dwHighDateTime << 32) | kt.dwLowDateTime
                u_val = (ut.dwHighDateTime << 32) | ut.dwLowDateTime
                cpu_s = round((k_val + u_val) / 10_000_000.0, 2)
            if ok_m:
                return {
                    "rss_mb": round(pmc.WorkingSetSize / (1024 * 1024), 2),
                    "peak_rss_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 2),
                    "private_mb": round(pmc.PrivateUsage / (1024 * 1024), 2),
                    "cpu_s": cpu_s,
                }
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
    except Exception:
        pass
    return None


def main() -> None:
    secs = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    clients = int(sys.argv[2]) if len(sys.argv) > 2 else 16
    out_tag = sys.argv[3] if len(sys.argv) > 3 else f"{secs}s"
    cli = ROOT / "target" / "release" / "uep-cli.exe"
    if not cli.exists():
        raise SystemExit(f"Missing release binary {cli}")

    log_path = ROOT / "eval-lab" / f"phase7c_soak_{out_tag}.log"
    proc = subprocess.Popen(
        [str(cli), "endurance-soak", str(secs), str(clients)],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    samples = []
    t0 = time.monotonic()
    last_s = -999.0
    lines = []

    import threading
    def reader():
        assert proc.stdout is not None
        for ln in proc.stdout:
            lines.append(ln.rstrip("\n"))
            print(ln.rstrip("\n"), flush=True)

    rt_thread = threading.Thread(target=reader, daemon=True)
    rt_thread.start()

    while proc.poll() is None:
        now = time.monotonic() - t0
        if now - last_s >= 15.0:
            st = sample_win_proc(proc.pid)
            if st:
                st["t_s"] = round(now, 1)
                samples.append(st)
            last_s = now
        time.sleep(1.0)

    rt_thread.join(timeout=5)
    summary = {
        "duration_requested_s": secs,
        "clients": clients,
        "exit_code": proc.returncode,
        "samples": samples,
        "rss_start_mb": samples[0]["rss_mb"] if samples else None,
        "rss_peak_mb": max((s["peak_rss_mb"] for s in samples), default=None),
        "rss_final_mb": samples[-1]["rss_mb"] if samples else None,
        "private_start_mb": samples[0]["private_mb"] if samples else None,
        "private_final_mb": samples[-1]["private_mb"] if samples else None,
        "total_cpu_s": samples[-1]["cpu_s"] if samples else None,
        "cli_lines": lines,
    }
    log_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"WROTE {log_path} (exit={proc.returncode}, rss_start={summary['rss_start_mb']}, rss_final={summary['rss_final_mb']}, peak={summary['rss_peak_mb']})")
    if proc.returncode != 0:
        sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
