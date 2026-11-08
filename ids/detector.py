"""SENTINEL Integrated Detection Engine.

Unifies Snort signature matching and ML scoring to produce
strongly typed, authenticated Verdict control messages.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ids.features import extract_session_features, shannon_entropy
from ids.model import SentinelMLModel
from ids.snort.snort3_engine import Snort3Engine
from schema.models import AttackStage, Verdict


class IntegratedDetector:
    """Combines Snort rule inspection with ML behavioral scoring."""

    def __init__(self, snort_engine: Optional[Snort3Engine] = None, ml_model: Optional[SentinelMLModel] = None):
        self.snort = snort_engine or Snort3Engine()
        self.ml_model = ml_model or SentinelMLModel()
        if not self.ml_model.is_trained:
            self.ml_model.load_or_train()

        # Session tracking state: session_id -> list of raw request events
        self.session_events: Dict[str, List[Dict[str, Any]]] = {}
        self.session_alerts: Dict[str, List[Dict[str, Any]]] = {}
        self.actioned_alert_counts: Dict[str, int] = {}

    def clear_session(self, session_id: str):
        """Reset state and alert counters for a specific session."""
        self.session_events.pop(session_id, None)
        self.session_alerts.pop(session_id, None)
        self.actioned_alert_counts.pop(session_id, None)

    def clear_all_sessions(self):
        """Reset all active session histories and alert counters."""
        self.session_events.clear()
        self.session_alerts.clear()
        self.actioned_alert_counts.clear()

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
        # 1. Run Snort inspection
        alerts = self.snort.inspect_request(method, path, params, headers)

        if session_id not in self.session_events:
            self.session_events[session_id] = []
            self.session_alerts[session_id] = []
            self.actioned_alert_counts[session_id] = 0

        now = time.time()
        param_str = "".join(str(v) for v in params.values())
        entropy_val = shannon_entropy(param_str)

        event_entry = {
            "timestamp": now,
            "session_id": session_id,
            "client_ip": client_ip,
            "method": method,
            "path": path,
            "params": params,
            "status_code": status_code,
            "payload_entropy": entropy_val,
        }
        self.session_events[session_id].append(event_entry)
        self.session_alerts[session_id].extend(alerts)

        # 2. Extract Session Features
        all_events = self.session_events[session_id]
        all_alerts = self.session_alerts[session_id]
        feature_vec = extract_session_features(all_events, all_alerts)

        # 3. ML Scoring
        pred_stage_str, pred_soph, confidence = self.ml_model.predict(feature_vec)

        # Elevate stage to EXPLOITATION if definitive exploit signatures (SQLi, XSS, LFI/RFI, CSRF) were triggered
        has_exploit_sig = sum(1 for a in all_alerts if 1000001 <= a.get("sid", 0) <= 1000049) > 0
        if has_exploit_sig and pred_stage_str in [AttackStage.RECONNAISSANCE.value, AttackStage.PROBING.value]:
            pred_stage_str = AttackStage.EXPLOITATION.value
            pred_soph = max(2, pred_soph)

        # Attack confirmation logic:
        # Only confirm attack if there are NEW alerts for this session since last verdict
        prev_actioned = self.actioned_alert_counts.get(session_id, 0)
        has_new_alerts = len(all_alerts) > prev_actioned

        is_attack_confirmed = (
            has_new_alerts and (
                pred_stage_str in [AttackStage.EXPLOITATION.value, AttackStage.EXFILTRATION.value]
                or (pred_soph >= 1 and len(all_alerts) >= 1)
                or (len(all_alerts) >= 2)
            )
        )

        if is_attack_confirmed:
            self.actioned_alert_counts[session_id] = len(all_alerts)
            evidence_sids = [f"SNORT_SID_{a['sid']}:{a['msg']}" for a in all_alerts]
            if not evidence_sids:
                evidence_sids = [f"ML_ANOMALY_STAGE_{pred_stage_str}"]

            verdict = Verdict(
                session_id=session_id,
                src_ip=client_ip,
                stage=AttackStage(pred_stage_str),
                sophistication=max(1, min(5, pred_soph)),
                confidence=confidence,
                evidence=evidence_sids[:5],
                timestamp=now,
            )
            return verdict

        return None
