"""M07-T06 Content-Addressed Signal Cache & Real OS Memory Profiler.

Caches expensive signal predictions immutably under `datasets/cache/m07/` (gitignored)
keyed by `(asset_sha256, signal_name, algorithm_version, frozen_config_sha256)`.
Provides real OS Peak Working Set / Private Bytes via Win32 `GetProcessMemoryInfo`
strictly distinguished from Python `tracemalloc`.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import sys
import tracemalloc
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CACHE_DIR = ROOT / "datasets" / "cache" / "m07"

if sys.platform == "win32":
    from ctypes import wintypes

    class _PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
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


def get_process_memory_snapshot() -> dict[str, float | str]:
    """Capture true OS process memory (distinct from Python tracemalloc)."""
    if sys.platform == "win32":
        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_PROCESS_MEMORY_COUNTERS_EX),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        pmc = _PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS_EX)
        handle = kernel32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return {
                "platform": "win32_GetProcessMemoryInfo",
                "working_set_mb": round(pmc.WorkingSetSize / (1024 * 1024), 3),
                "peak_working_set_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 3),
                "private_bytes_mb": round(pmc.PrivateUsage / (1024 * 1024), 3),
                "peak_commit_mb": round(pmc.PeakPagefileUsage / (1024 * 1024), 3),
            }
    try:
        import resource  # type: ignore[import-not-found]
        ru = resource.getrusage(resource.RUSAGE_SELF)
        return {
            "platform": "posix_getrusage",
            "peak_working_set_mb": round(ru.ru_maxrss / 1024.0, 3),
        }
    except Exception:
        return {"platform": "unavailable"}


class SignalCache:
    """Content-addressed cache with immutable digest verification."""

    def __init__(self, cache_dir: Path = DEFAULT_CACHE_DIR, *, config_sha256: str) -> None:
        self.cache_dir = cache_dir
        self.config_sha256 = config_sha256
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.hits = 0
        self.misses = 0

    def _entry_path(self, asset_sha256: str, signal_name: str, algorithm_version: str) -> Path:
        raw_key = f"{asset_sha256}|{signal_name}|{algorithm_version}|{self.config_sha256}"
        key_hex = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:32]
        return self.cache_dir / f"{signal_name}_{key_hex}.json"

    def get(self, asset_sha256: str, signal_name: str, algorithm_version: str) -> dict[str, Any] | None:
        p = self._entry_path(asset_sha256, signal_name, algorithm_version)
        if not p.exists():
            self.misses += 1
            return None
        doc = json.loads(p.read_text(encoding="utf-8"))
        payload_bytes = json.dumps(doc["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sha = hashlib.sha256(payload_bytes).hexdigest()
        if doc.get("payload_sha256") != expected_sha:
            raise ValueError(f"Cache integrity mismatch for {p.name}")
        self.hits += 1
        return doc["payload"]

    def put(self, asset_sha256: str, signal_name: str, algorithm_version: str, payload: dict[str, Any]) -> Path:
        p = self._entry_path(asset_sha256, signal_name, algorithm_version)
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        doc = {
            "asset_sha256": asset_sha256,
            "signal_name": signal_name,
            "algorithm_version": algorithm_version,
            "config_sha256": self.config_sha256,
            "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "payload": payload,
        }
        p.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
        return p


def measure_with_tracemalloc_and_rss(fn: Any) -> tuple[Any, dict[str, Any]]:
    tracemalloc.start()
    before_rss = get_process_memory_snapshot()
    out = fn()
    after_rss = get_process_memory_snapshot()
    _, py_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return out, {
        "python_traced_peak_mb": round(py_peak / (1024 * 1024), 3),
        "os_before": before_rss,
        "os_after": after_rss,
    }
