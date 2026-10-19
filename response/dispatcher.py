"""SENTINEL Response Engine Dispatcher.

Coordinates verdict ingestion, policy evaluation, firewall rule application,
and honeynet mutation triggering.
"""
from __future__ import annotations

import json
from typing import Callable, Dict, List, Optional, Tuple
import requests

from response.firewall import BaseFirewallDriver, DryRunDriver, FirewallRule
from response.policy import ResponsePolicy
from schema.models import Action, ActionType, MutateCmd, Verdict


class ResponseDispatcher:
    """Orchestrates autonomous neutralization and honeynet adaptation."""

    def __init__(
        self,
        firewall_driver: Optional[BaseFirewallDriver] = None,
        policy: Optional[ResponsePolicy] = None,
        honeynet_mutate_url: Optional[str] = None,
    ):
        self.firewall = firewall_driver or DryRunDriver()
        self.policy = policy or ResponsePolicy()
        self.honeynet_mutate_url = honeynet_mutate_url
        self.history: List[Dict[str, any]] = []

    def handle_verdict(self, verdict: Verdict) -> Tuple[FirewallRule, Optional[MutateCmd]]:
        """Process an IDS verdict: apply firewall policy and dispatch mutation if warranted."""
        action, mutate_cmd = self.policy.evaluate_verdict(verdict)

        # Apply firewall rule
        rule = self.firewall.apply_action(
            action_type=action.action_type,
            target=action.target,
            ttl=action.ttl,
            reason=action.reason,
        )

        mutation_success = False
        if mutate_cmd and self.honeynet_mutate_url:
            try:
                resp = requests.post(
                    self.honeynet_mutate_url,
                    json=json.loads(mutate_cmd.model_dump_json()),
                    timeout=2.0
                )
                mutation_success = (resp.status_code == 200)
            except Exception:
                mutation_success = False

        record = {
            "verdict": verdict.model_dump(),
            "rule": rule.to_dict(),
            "mutate_cmd": mutate_cmd.model_dump() if mutate_cmd else None,
            "mutation_dispatched": mutation_success,
        }
        self.history.append(record)
        return rule, mutate_cmd
