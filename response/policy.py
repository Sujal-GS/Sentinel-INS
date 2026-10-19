"""SENTINEL Autonomous Response Policy Engine.

Translates intrusion verdicts into defensive firewall actions
and triggers honeynet surface mutations.
"""
from __future__ import annotations

import random
import time
from typing import Optional, Tuple
from schema.models import Action, ActionType, AttackStage, MutateCmd, SurfaceType, Verdict


class ResponsePolicy:
    """Defines automated containment policies based on attack stage and sophistication."""

    def __init__(self, default_block_ttl: int = 3600, default_throttle_ttl: int = 1800):
        self.default_block_ttl = default_block_ttl
        self.default_throttle_ttl = default_throttle_ttl
        self._seed_counter = 50000

    def evaluate_verdict(self, verdict: Verdict) -> Tuple[Action, Optional[MutateCmd]]:
        """Map an IDS verdict to an Action and optional MutateCmd."""
        now = time.time()
        stage = verdict.stage
        soph = verdict.sophistication

        if stage in [AttackStage.EXPLOITATION, AttackStage.EXFILTRATION]:
            # Hard containment: Block IP and mutate Honeynet attack surface
            action = Action(
                action_type=ActionType.BLOCK,
                target=verdict.src_ip,
                ttl=self.default_block_ttl,
                reason=f"CRITICAL: Active {stage.value} by sophistication {soph}/5 attacker",
                timestamp=now,
            )

            self._seed_counter += random.randint(100, 999)
            mutate_cmd = MutateCmd(
                seed=self._seed_counter,
                surfaces=[
                    SurfaceType.ROUTES,
                    SurfaceType.PARAM_NAMES,
                    SurfaceType.FAKE_CREDS,
                    SurfaceType.FILE_PATHS,
                    SurfaceType.BANNERS,
                ],
                timestamp=now,
            )
            return action, mutate_cmd

        elif stage == AttackStage.PROBING:
            # Moderate containment: Throttle connection rate
            action = Action(
                action_type=ActionType.THROTTLE,
                target=verdict.src_ip,
                ttl=self.default_throttle_ttl,
                reason=f"WARNING: Probing behavior detected (sophistication {soph}/5)",
                timestamp=now,
            )
            return action, None

        else:  # RECONNAISSANCE
            # Passive deception: Redirect or isolate
            action = Action(
                action_type=ActionType.REDIRECT,
                target=verdict.src_ip,
                ttl=7200,
                reason="INFORMATIONAL: Reconnaissance detected. Redirecting to Labyrinth honeynet",
                timestamp=now,
            )
            return action, None
