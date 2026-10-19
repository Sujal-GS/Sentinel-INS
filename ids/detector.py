"""SENTINEL Integrated Detection Engine.

Unifies Snort 3 signature matching and ML scoring to produce
strongly typed, authenticated Verdict control messages.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ids.features import extract_session_features
from ids.model import SentinelMLModel
from ids.snort.snort3_engine import Snort3Engine
from schema.models import AttackStage, Verdict


class IntegratedDetector:
    """Combines Snort 3 rule inspection with ML behavioral scoring."""

    def __init__(self, snort_engine: Optional[Snort3Engine] = None, ml_model: Optional[SentinelMLModel] = None):
        self.snort = snort_engine or Snort3Engine()
        self.ml_model = ml_model or SentinelMLModel()
        if not self.ml_model.is_trained:
            self.ml_model.load_or_train()

        # Session tracking state: session_id -> list of raw request events
        self.session_events: Dict[str, List[Dict[str, Any]]] = {}
        self.session_alerts: Dict[str, List[Dict[str, Any]]] = {}

    def process_request(
        self,
        session_id: str,
        client_ip: str,
        method: str,
        path: str,
        params: Dict[str, Any],
        status_code: int = 200,
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[Verdict]:
        """Inspect a single request event, update session history, and evaluate for verdict."""
        # 1. Run Snort 3 inspection
        alerts = self.snort.inspect_request(method, path, params, headers)

        if session_id not in self.session_events:
            self.session_events[session_id] = []
            self.session_alerts[session_id] = []

        now = time.time()
        event_entry = {
            "timestamp": now,
            "session_id": session_id,
            "client_ip": client_ip,
            "method": method,
            "path": path,
            "params": params,
            "status_code": status_code,
            "payload_entropy": len(set("".join(str(v) for v in params.values()))),
        }
        self.session_events[session_id].append(event_entry)
        self.session_alerts[session_id].extend(alerts)

        # 2. Extract Session Features
        all_events = self.session_events[session_id]
        all_alerts = self.session_alerts[session_id]
        feature_vec = extract_session_features(all_events, all_alerts)

        # 3. ML Scoring
        pred_stage_str, pred_soph, confidence = self.ml_model.predict(feature_vec)

        # Snort is primary detector: only emit Verdict if alerts triggered or high confidence exploit
        if all_alerts or pred_stage_str in [AttackStage.EXPLOITATION.value, AttackStage.EXFILTRATION.value]:
            evidence_sids = [f"SNORT_SID_{a['sid']}:{a['msg']}" for a in all_alerts]
            if not evidence_sids:
                evidence_sids = [f"ML_ANOMALY_STAGE_{pred_stage_str}"]

            verdict = Verdict(
                session_id=session_id,
                src_ip=client_ip,
                stage=AttackStage(pred_stage_str),
                sophistication=pred_soph,
                confidence=confidence,
                evidence=evidence_sids[:5],
                timestamp=now,
            )
            return verdict

        return None
