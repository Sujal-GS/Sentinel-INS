"""SENTINEL Closed-Loop Orchestrator.

Wires Honeynet -> IDS -> PKI Control Channel -> Response Engine -> Firewall + Decoy Mutation.
Captures nanosecond-resolution per-hop latencies for empirical benchmarking.
"""
from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from honeynet.app import create_honeynet_app
from honeynet.logger import SessionLogger
from honeynet.mutation import MutationEngine
from ids.detector import IntegratedDetector
from pki.ca import SentinelCA
from pki.channel import SecureChannelEndpoint
from pki.hybrid_pqc import PQC_BACKEND_AVAILABLE
from response.dispatcher import ResponseDispatcher
from response.firewall import DryRunDriver
from response.policy import ResponsePolicy
from schema.models import ActionType, AttackStage, EncryptedEnvelope, MutateCmd, Verdict, parse_payload


class LatencyTelemetry:
    """Records per-hop timestamp breakdown for closed-loop response latency."""

    def __init__(self):
        self.records: List[Dict[str, float]] = []

    def record_hop(
        self,
        session_id: str,
        t_request: float,
        t_detected: float,
        t_encrypted: float,
        t_decrypted: float,
        t_action_applied: float,
        t_mutated: float,
    ):
        entry = {
            "session_id": session_id,
            "t0_request": t_request,
            "t1_detected": t_detected,
            "t2_encrypted": t_encrypted,
            "t3_decrypted": t_decrypted,
            "t4_action_applied": t_action_applied,
            "t5_mutated": t_mutated,
            # Delays in milliseconds
            "detection_ms": (t_detected - t_request) * 1000.0,
            "pki_encrypt_ms": (t_encrypted - t_detected) * 1000.0,
            "pki_decrypt_ms": (t_decrypted - t_encrypted) * 1000.0,
            "firewall_ms": (t_action_applied - t_decrypted) * 1000.0,
            "mutation_ms": (t_mutated - t_action_applied) * 1000.0,
            "total_loop_ms": (t_mutated - t_request) * 1000.0,
        }
        self.records.append(entry)


class SentinelClosedLoop:
    """Integrated closed-loop system connecting all 4 subsystems."""

    def __init__(
        self,
        initial_seed: int = 1000,
        firewall_driver: Optional[BaseFirewallDriver] = None,
        use_hybrid_pqc: bool = True,
    ):
        # 1. Initialize PKI Hierarchy
        self.ca = SentinelCA()
        self.ca.initialize_hierarchy()

        ids_priv, ids_cert = self.ca.issue_service_cert("ids.sentinel.local")
        resp_priv, resp_cert = self.ca.issue_service_cert("response.sentinel.local")

        self.ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, self.ca)
        self.resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, self.ca)

        # Establish PKI Session Keys (Hybrid ECDH + ML-KEM-768 or Classic ECDH)
        self.use_hybrid_pqc = use_hybrid_pqc and PQC_BACKEND_AVAILABLE
        if self.use_hybrid_pqc:
            init_cert, init_eph, init_pqc = self.ids_ep.initiate_hybrid_handshake()
            resp_cert, resp_eph, resp_ct = self.resp_ep.accept_hybrid_handshake(
                "ids-01", init_cert, init_eph, init_pqc
            )
            self.ids_ep.complete_hybrid_handshake("response-01", resp_cert, resp_eph, resp_ct)
        else:
            init_cert, init_eph = self.ids_ep.initiate_handshake()
            resp_cert_pem, resp_eph = self.resp_ep.accept_handshake("ids-01", init_cert, init_eph)
            self.ids_ep.complete_handshake("response-01", resp_cert_pem, resp_eph)

        # 2. Initialize Subsystems
        self.blocked_sessions: Set[str] = set()
        self.mutation_engine = MutationEngine(initial_seed=initial_seed)
        self.session_logger = SessionLogger()
        self.detector = IntegratedDetector()
        self.firewall = firewall_driver or DryRunDriver()
        self.policy = ResponsePolicy()
        self.dispatcher = ResponseDispatcher(firewall_driver=self.firewall, policy=self.policy)

        # Telemetry
        self.telemetry = LatencyTelemetry()
        self.loop_events: List[Dict[str, Any]] = []

        self.honeynet_app = create_honeynet_app(
            mutation_engine=self.mutation_engine,
            session_logger=self.session_logger,
            on_request_callback=self._handle_live_honeynet_request,
            firewall_check_callback=self._check_firewall_blocked,
        )
        self.client = self.honeynet_app.test_client()

    def _check_firewall_blocked(self, client_ip: str, session_id: str) -> bool:
        """Check whether a client IP or session has been blocked by the firewall."""
        if session_id in self.blocked_sessions:
            return True
        for rid, rule in self.firewall.active_rules.items():
            if rule.target == client_ip and rule.action_type == ActionType.BLOCK and not rule.is_expired():
                return True
        return False

    def _handle_live_honeynet_request(
        self,
        method: str,
        path: str,
        remote_addr: str,
        session_id: str,
        params: Dict[str, Any],
        status_code: int,
        headers: Dict[str, str],
        evidence: Optional[List[str]] = None,
    ):
        """Asynchronously feed live socket HTTP traffic into the closed-loop defense pipeline."""
        # Avoid duplicate ingestion if invoked via dispatch_request
        if headers.get("X-Internal-Dispatch") == "1":
            return

        # Map loopback browser traffic to a virtual attacker subnet IP so safelist is preserved
        effective_ip = headers.get("X-Forwarded-For")
        if not effective_ip or effective_ip in ["127.0.0.1", "::1", "localhost"]:
            effective_ip = f"172.28.1.{100 + (len(self.loop_events) % 150)}"

        t0_request = time.perf_counter()
        verdict = self.detector.process_request(
            session_id=session_id,
            client_ip=effective_ip,
            method=method,
            path=path,
            params=params,
            status_code=status_code,
            headers=headers,
        )
        t1_detected = time.perf_counter()

        if verdict:
            verdict_dict = json.loads(verdict.model_dump_json())
            envelope = self.ids_ep.encrypt_and_sign("response-01", verdict_dict)
            t2_encrypted = time.perf_counter()

            decrypted_dict = self.resp_ep.verify_and_decrypt(envelope)
            ingested_verdict = parse_payload(decrypted_dict)
            assert isinstance(ingested_verdict, Verdict)
            t3_decrypted = time.perf_counter()

            rule, mutate_cmd = self.policy.evaluate_verdict(ingested_verdict)
            applied_rule = self.firewall.apply_action(
                action_type=rule.action_type,
                target=rule.target,
                ttl=rule.ttl,
                reason=rule.reason,
            )
            t4_action_applied = time.perf_counter()

            if rule.action_type == ActionType.BLOCK:
                self.blocked_sessions.add(session_id)

            if mutate_cmd:
                self.mutation_engine.mutate(mutate_cmd.seed, surfaces=[s.value for s in mutate_cmd.surfaces])
            t5_mutated = time.perf_counter()

            self.telemetry.record_hop(
                session_id=session_id,
                t_request=t0_request,
                t_detected=t1_detected,
                t_encrypted=t2_encrypted,
                t_decrypted=t3_decrypted,
                t_action_applied=t4_action_applied,
                t_mutated=t5_mutated,
            )

            self.loop_events.append({
                "session_id": session_id,
                "client_ip": effective_ip,
                "verdict": verdict.model_dump(),
                "rule": applied_rule.to_dict(),
                "mutate_cmd": mutate_cmd.model_dump() if mutate_cmd else None,
                "generation": self.mutation_engine.state.generation,
            })

    def dispatch_request(
        self,
        method: str,
        path: str,
        client_ip: str,
        session_id: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Dispatch a single client request through the authenticated closed-loop."""
        params = params or {}
        req_headers = dict(headers or {})
        req_headers["X-Session-ID"] = session_id
        req_headers["X-Internal-Dispatch"] = "1"

        # Gate 1: App-level fallback check if kernel drop was not active
        for rid, rule in self.firewall.active_rules.items():
            if rule.target == client_ip:
                if rule.action_type == ActionType.BLOCK and not rule.is_expired():
                    return {
                        "status_code": 403,
                        "blocked_by_firewall": True,
                        "body": "[App-Level Fallback Block] HTTP 403 Forbidden: IP Blocked by SENTINEL Autonomous Firewall",
                        "loop_executed": False,
                    }

        # Step 0: Request arrival at Honeynet
        t0_request = time.perf_counter()

        if method.upper() == "GET":
            query_str = "&".join(f"{k}={v}" for k, v in params.items())
            full_path = f"{path}?{query_str}" if query_str else path
            resp = self.client.get(full_path, headers=req_headers)
        else:
            resp = self.client.post(path, data=params, headers=req_headers)

        status_code = resp.status_code
        body = resp.get_data(as_text=True)

        # Step 1: Honeynet Telemetry Ingestion & IDS Classification
        verdict = self.detector.process_request(
            session_id=session_id,
            client_ip=client_ip,
            method=method,
            path=path,
            params=params,
            status_code=status_code,
            headers=req_headers,
        )
        t1_detected = time.perf_counter()

        loop_executed = False
        applied_rule = None
        dispatched_mutate = None

        if verdict:
            # Step 2: Encrypt & Sign Verdict over PKI Channel
            verdict_dict = json.loads(verdict.model_dump_json())
            envelope = self.ids_ep.encrypt_and_sign("response-01", verdict_dict)
            t2_encrypted = time.perf_counter()

            # Step 3: Response Engine Ingestion & Decryption
            decrypted_dict = self.resp_ep.verify_and_decrypt(envelope)
            ingested_verdict = parse_payload(decrypted_dict)
            assert isinstance(ingested_verdict, Verdict)
            t3_decrypted = time.perf_counter()

            # Step 4: Policy Evaluation & Firewall Actuation
            rule, mutate_cmd = self.policy.evaluate_verdict(ingested_verdict)
            applied_rule = self.firewall.apply_action(
                action_type=rule.action_type,
                target=rule.target,
                ttl=rule.ttl,
                reason=rule.reason,
            )
            t4_action_applied = time.perf_counter()

            # Step 5: Decoy Mutation Feedback
            if mutate_cmd:
                self.mutation_engine.mutate(mutate_cmd.seed, surfaces=[s.value for s in mutate_cmd.surfaces])
                dispatched_mutate = mutate_cmd
            t5_mutated = time.perf_counter()

            # Record high-resolution hop telemetry
            self.telemetry.record_hop(
                session_id=session_id,
                t_request=t0_request,
                t_detected=t1_detected,
                t_encrypted=t2_encrypted,
                t_decrypted=t3_decrypted,
                t_action_applied=t4_action_applied,
                t_mutated=t5_mutated,
            )
            loop_executed = True

            self.loop_events.append({
                "session_id": session_id,
                "client_ip": client_ip,
                "verdict": verdict.model_dump(),
                "rule": applied_rule.to_dict(),
                "mutate_cmd": mutate_cmd.model_dump() if mutate_cmd else None,
                "generation": self.mutation_engine.state.generation,
            })

        return {
            "status_code": status_code,
            "blocked_by_firewall": False,
            "body": body,
            "loop_executed": loop_executed,
            "verdict": verdict.model_dump() if verdict else None,
            "rule": applied_rule.to_dict() if applied_rule else None,
            "mutate_cmd": dispatched_mutate.model_dump() if dispatched_mutate else None,
        }
