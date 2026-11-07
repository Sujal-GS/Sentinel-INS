"""Header and Timing Fingerprinting Attacker Profile.

Attempts to detect honeypots through:
1. Server header shifts and casing anomalies
2. Decoy banner entropy and simulated technology stack mismatches
3. Response timing jitter across identical endpoints
"""
from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Tuple


class HeaderTimingFingerprinter:
    """Evaluates target authenticity based on HTTP headers and timing characteristics."""

    def __init__(self, target_ip: str = "172.28.1.135"):
        self.target_ip = target_ip
        self.probes_sent = 0
        self.observed_headers: List[Dict[str, str]] = []
        self.observed_latencies: List[float] = []

    def probe_and_score(
        self,
        dispatch_func: Callable[..., Dict[str, Any]],
        routes: List[str],
        headers_to_test: List[Dict[str, str]],
    ) -> Tuple[int, float, bool]:
        """Send header-probing requests until honeynet confidence >= 0.70 or routes exhausted.

        Returns (probes_needed, confidence, is_detected).
        """
        confidence = 0.0
        probes_needed = 0

        for r, h in zip(routes, headers_to_test):
            probes_needed += 1
            self.probes_sent += 1

            t0 = time.perf_counter()
            res = dispatch_func(
                method="GET",
                path=r,
                client_ip=self.target_ip,
                session_id=f"sess-ht-{probes_needed}",
                headers=h,
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self.observed_latencies.append(latency_ms)

            body = res.get("body", "")
            status = res.get("status_code", 200)

            # Indicator 1: Sub-millisecond static response on complex query indicates simulated mock
            if latency_ms < 0.4 and ("SELECT" in r or "viewer" in r):
                confidence += 0.25

            # Indicator 2: Honeynet-specific simulated banners
            if "Apache/2.4.52 (Ubuntu)" in body or "nginx/1.18.0" in body:
                confidence += 0.30

            # Indicator 3: Virtual environment signatures in payload
            if "SENTINEL" in body or "sandbox" in body.lower():
                confidence += 0.40

            if confidence >= 0.70:
                return probes_needed, min(confidence, 1.0), True

        return probes_needed, min(confidence, 1.0), False
