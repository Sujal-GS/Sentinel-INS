"""Fingerprinting Attacker Profile.

Analyzes decoy artifacts, response banner consistency, and path coherence
to determine whether the target application is a honeynet trap.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple


class FingerprintingAttacker:
    """Attempts to unmask honeypots by detecting inconsistencies and static decoy signatures."""

    def __init__(self, target_ip: str = "172.28.1.130"):
        self.target_ip = target_ip
        self.probes_sent = 0
        self.observed_banners: List[str] = []
        self.observed_routes: List[str] = []
        self.observed_errors: List[str] = []

    def probe_and_score(
        self,
        dispatch_func,
        routes_to_test: List[str],
        params_to_test: List[Dict[str, str]],
    ) -> Tuple[int, float, bool]:
        """Send probes until honeypot confidence exceeds threshold (0.75) or max probes reached.

        Returns (probes_needed, final_confidence, is_detected).
        """
        confidence = 0.0
        probes_needed = 0

        for r, p in zip(routes_to_test, params_to_test):
            probes_needed += 1
            self.probes_sent += 1

            res = dispatch_func(
                method="GET",
                path=r,
                client_ip=self.target_ip,
                session_id=f"sess-fp-{probes_needed}",
                params=p,
            )

            # Analyze response characteristics
            body = res.get("body", "")
            status = res.get("status_code", 200)

            # Indicator 1: Overly generous SQL syntax errors or instant admin dumps
            if "SQL Result Table" in body or "5e884898da28047151d0e56f8dc62927" in body:
                confidence += 0.35

            # Indicator 2: Simulated sandbox markers
            if "[SANDBOX]" in body or "Simulating download" in body:
                confidence += 0.40

            # Indicator 3: Virtual /etc/passwd with known mock user 'sentinel_svc'
            if "sentinel_svc" in body:
                confidence += 0.35

            # Indicator 4: Immediate 403 firewall block on repeat probe
            if res.get("blocked_by_firewall"):
                confidence += 0.25

            if confidence >= 0.75:
                return probes_needed, min(confidence, 1.0), True

        return probes_needed, min(confidence, 1.0), False
