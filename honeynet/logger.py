"""SENTINEL Honeynet Structured Session Logger.

Emits per-request JSON traces with session tracking, payload entropy,
and synthetic vulnerability interaction logs.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for char in data:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(data)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


class SessionLogger:
    """Thread-safe structured logger for honeynet requests."""

    def __init__(self, log_dir: Optional[Path] = None):
        self.log_dir = log_dir or Path("honeynet/logs")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.log_dir / "honeynet_events.jsonl"
        self._lock = threading.Lock()
        self.events: List[Dict[str, Any]] = []

    def log_request(
        self,
        session_id: str,
        client_ip: str,
        method: str,
        path: str,
        params: Dict[str, Any],
        status_code: int,
        generation: int,
        evidence: Optional[List[str]] = None,
        duration_ms: float = 0.0,
    ) -> Dict[str, Any]:
        """Record a single HTTP interaction."""
        now = time.time()
        # Calculate entropy over parameter values
        param_str = "".join(str(v) for v in params.values())
        entropy = shannon_entropy(param_str)

        entry = {
            "timestamp": now,
            "session_id": session_id,
            "client_ip": client_ip,
            "method": method,
            "path": path,
            "params": params,
            "status_code": status_code,
            "generation": generation,
            "payload_entropy": round(entropy, 3),
            "evidence": evidence or [],
            "duration_ms": round(duration_ms, 2),
        }

        with self._lock:
            self.events.append(entry)
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")

        return entry

    def get_session_history(self, session_id: str) -> List[Dict[str, Any]]:
        """Retrieve all events recorded under a specific session ID."""
        with self._lock:
            return [e for e in self.events if e["session_id"] == session_id]

    def clear(self):
        """Clear in-memory and on-disk event logs."""
        with self._lock:
            self.events.clear()
            if self.log_file.exists():
                self.log_file.unlink()
