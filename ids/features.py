"""Feature extraction pipeline for SENTINEL ML scoring layer.

Extracts a 13-dimensional behavioral and signature feature vector from
session HTTP request traces and real Snort alert events.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional
import numpy as np


FEATURE_NAMES = [
    "request_count",
    "duration_seconds",
    "request_rate",
    "avg_payload_entropy",
    "max_payload_entropy",
    "error_status_ratio",
    "unique_paths_ratio",
    "snort_alert_count",
    "snort_sqli_count",
    "snort_xss_count",
    "snort_rfi_count",
    "snort_recon_count",
    "snort_csrf_count",
]


def shannon_entropy(data: str) -> float:
    """Calculate true Shannon entropy of a string: H(X) = -sum(p * log2(p))."""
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
    return float(entropy)


def extract_session_features(events: List[Dict[str, Any]], alerts: Optional[List[Dict[str, Any]]] = None) -> np.ndarray:
    """Transform raw session event traces and Snort alerts into an ML feature vector."""
    if not events:
        return np.zeros(len(FEATURE_NAMES), dtype=np.float32)

    req_count = len(events)
    timestamps = [e.get("timestamp", 0.0) for e in events]
    duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 1.0
    duration = max(duration, 0.001)
    req_rate = req_count / duration

    # Compute Shannon entropy across payload contents if not precomputed
    entropies = []
    for e in events:
        ent = e.get("payload_entropy")
        if ent is None:
            params = e.get("params", {})
            param_str = "".join(str(v) for v in params.values())
            ent = shannon_entropy(param_str)
        entropies.append(float(ent))

    avg_entropy = float(np.mean(entropies)) if entropies else 0.0
    max_entropy = float(np.max(entropies)) if entropies else 0.0

    status_codes = [e.get("status_code", 200) for e in events]
    error_count = sum(1 for code in status_codes if code >= 400)
    error_ratio = error_count / req_count

    paths = [e.get("path", "") for e in events]
    unique_paths_ratio = len(set(paths)) / req_count

    # Snort alert breakdowns
    active_alerts = alerts or []
    total_alerts = len(active_alerts)
    sqli_count = sum(1 for a in active_alerts if 1000001 <= a.get("sid", 0) <= 1000009)
    xss_count = sum(1 for a in active_alerts if 1000010 <= a.get("sid", 0) <= 1000019)
    rfi_count = sum(1 for a in active_alerts if 1000020 <= a.get("sid", 0) <= 1000029)
    recon_count = sum(1 for a in active_alerts if 1000030 <= a.get("sid", 0) <= 1000039)
    csrf_count = sum(1 for a in active_alerts if 1000040 <= a.get("sid", 0) <= 1000049)

    feature_vec = np.array([
        float(req_count),
        float(duration),
        float(req_rate),
        float(avg_entropy),
        float(max_entropy),
        float(error_ratio),
        float(unique_paths_ratio),
        float(total_alerts),
        float(sqli_count),
        float(xss_count),
        float(rfi_count),
        float(recon_count),
        float(csrf_count),
    ], dtype=np.float32)

    return feature_vec
