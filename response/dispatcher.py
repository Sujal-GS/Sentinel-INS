"""SENTINEL Response Engine Dispatcher.

Coordinates verdict ingestion, policy evaluation, firewall rule application,
and honeynet mutation triggering.
"""
from __future__ import annotations

import json
from typing import Callable, Dict, List, Optional, Tuple
import requests

from cryptography import x509

from response.firewall import BaseFirewallDriver, DryRunDriver, FirewallRule
from response.policy import ResponsePolicy
from schema.models import Action, ActionType, EncryptedEnvelope, MutateCmd, Verdict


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

    def handle_encrypted_envelope(
        self,
        envelope: EncryptedEnvelope,
        endpoint: Any,  # SecureChannelEndpoint
    ) -> Tuple[FirewallRule, Optional[MutateCmd]]:
        """Verify sender authorization, decrypt envelope, and execute verdict."""
        # Role & identity verification: Only authenticated IDS services can issue verdicts
        if envelope.sender_id != "ids-01":
            raise PermissionError(
                f"Unauthorized verdict sender '{envelope.sender_id}': only certified IDS endpoints may submit verdicts."
            )

        peer_cert = endpoint.active_peer_certs.get(envelope.sender_id)
        if not peer_cert:
            raise PermissionError(f"No active certificate session for sender '{envelope.sender_id}'.")

        # Verify Common Name on sender certificate is strictly IDS
        cert_cn = None
        for attr in peer_cert.subject:
            if attr.oid == x509.oid.NameOID.COMMON_NAME:
                cert_cn = attr.value
                break

        if cert_cn != "ids.sentinel.local":
            raise PermissionError(
                f"Certificate CN '{cert_cn}' does not possess IDS authority to issue neutralization verdicts."
            )

        decrypted_dict = endpoint.verify_and_decrypt(envelope)
        verdict = Verdict.model_validate(decrypted_dict)
        return self.handle_verdict(verdict)

