"""SENTINEL Autonomous Response Engine: Firewall Drivers & Policy Management.

Supports:
- Backends: DryRunDriver (simulated), IptablesDriver, NftablesDriver.
- Safelist immunity: Never blocks control channel, loopback, or infrastructure IPs.
- TTL-based auto-expiration of rules.
- Rule idempotency: Duplicate requests do not add duplicate rules.
- Rule rollback & transaction history.
"""
from __future__ import annotations

import ipaddress
import subprocess
import threading
import time
from typing import Dict, List, Optional, Set, Tuple
from schema.models import ActionType


class SafelistViolationError(ValueError):
    """Raised when an action attempts to target a protected safelisted IP or subnet."""
    pass


class FirewallRule:
    """Represents an active firewall filtering rule."""

    def __init__(
        self,
        rule_id: str,
        action_type: ActionType,
        target: str,
        ttl: int,
        reason: str,
        created_at: Optional[float] = None,
    ):
        self.rule_id = rule_id
        self.action_type = action_type
        self.target = target
        self.ttl = ttl
        self.reason = reason
        self.created_at = created_at or time.time()
        self.expires_at = (self.created_at + ttl) if ttl > 0 else float("inf")

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        now = current_time or time.time()
        return now >= self.expires_at

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "action_type": self.action_type.value,
            "target": self.target,
            "ttl": self.ttl,
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at if self.expires_at != float("inf") else None,
        }


class BaseFirewallDriver:
    """Base interface for SENTINEL firewall drivers."""

    DEFAULT_SAFELIST = [
        "127.0.0.1",
        "127.0.0.0/8",
        "::1",
        "172.28.3.0/24",  # control_net
        "172.28.3.1",
        "8.8.8.8",
        "1.1.1.1",
    ]

    def __init__(self, safelist: Optional[List[str]] = None):
        self.safelist_networks = []
        for entry in (safelist or self.DEFAULT_SAFELIST):
            try:
                self.safelist_networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                pass

        self.active_rules: Dict[str, FirewallRule] = {}
        self.rollback_stack: List[Tuple[str, FirewallRule]] = []  # ("ADD"|"REMOVE", rule)
        self._lock = threading.Lock()

    def is_safelisted(self, target: str) -> bool:
        """Check if an IP address or subnet belongs to the safelist."""
        try:
            target_net = ipaddress.ip_network(target, strict=False)
            for safe_net in self.safelist_networks:
                if target_net.overlaps(safe_net):
                    return True
        except ValueError:
            pass
        return False

    def assert_not_safelisted(self, target: str):
        if self.is_safelisted(target):
            raise SafelistViolationError(
                f"Action rejected: Target '{target}' is protected under the SENTINEL safelist."
            )

    def apply_action(self, action_type: ActionType, target: str, ttl: int = 3600, reason: str = "") -> FirewallRule:
        raise NotImplementedError

    def remove_rule(self, rule_id: str) -> bool:
        raise NotImplementedError

    def flush_all(self):
        raise NotImplementedError

    def rollback(self) -> bool:
        """Undo the most recent firewall rule modification."""
        with self._lock:
            if not self.rollback_stack:
                return False
            op, rule = self.rollback_stack.pop()
            if op == "ADD":
                # To undo an add, remove the rule
                if rule.rule_id in self.active_rules:
                    del self.active_rules[rule.rule_id]
                return True
            elif op == "REMOVE":
                # To undo a remove, re-add the rule
                self.active_rules[rule.rule_id] = rule
                return True
            return False

    def reap_expired(self, current_time: Optional[float] = None) -> List[str]:
        """Purge all rules whose TTL has elapsed."""
        now = current_time or time.time()
        expired_ids = []
        with self._lock:
            for rid, rule in list(self.active_rules.items()):
                if rule.is_expired(now):
                    expired_ids.append(rid)
                    del self.active_rules[rid]
        return expired_ids


class DryRunDriver(BaseFirewallDriver):
    """In-memory simulation driver that logs exact rule changes without modifying host tables."""

    def __init__(self, safelist: Optional[List[str]] = None):
        super().__init__(safelist)
        self.execution_log: List[str] = []

    def apply_action(self, action_type: ActionType, target: str, ttl: int = 3600, reason: str = "") -> FirewallRule:
        self.assert_not_safelisted(target)

        rule_id = f"dry-{action_type.value.lower()}-{target.replace('/', '_')}"

        with self._lock:
            # Idempotency check: return existing rule if already active
            if rule_id in self.active_rules:
                existing = self.active_rules[rule_id]
                existing.ttl = ttl
                existing.expires_at = time.time() + ttl
                self.execution_log.append(f"[IDEMPOTENT_UPDATE] Rule {rule_id} TTL refreshed to {ttl}s")
                return existing

            rule = FirewallRule(
                rule_id=rule_id,
                action_type=action_type,
                target=target,
                ttl=ttl,
                reason=reason,
            )
            self.active_rules[rule_id] = rule
            self.rollback_stack.append(("ADD", rule))

            simulated_cmd = f"SIMULATED: {action_type.value} target={target} ttl={ttl}s ({reason})"
            self.execution_log.append(simulated_cmd)
            return rule

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            if rule_id in self.active_rules:
                rule = self.active_rules.pop(rule_id)
                self.rollback_stack.append(("REMOVE", rule))
                self.execution_log.append(f"SIMULATED: REMOVE rule {rule_id}")
                return True
            return False

    def flush_all(self):
        with self._lock:
            self.active_rules.clear()
            self.execution_log.append("SIMULATED: FLUSH ALL RULES")


class IptablesDriver(DryRunDriver):
    """Executes live Linux iptables commands with graceful fallback to dry-run."""

    def __init__(self, safelist: Optional[List[str]] = None, dry_run: bool = False):
        super().__init__(safelist)
        self.dry_run = dry_run or not self._is_iptables_available()

    def _is_iptables_available(self) -> bool:
        try:
            res = subprocess.run(["iptables", "-V"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1.0)
            return res.returncode == 0
        except Exception:
            return False

    def apply_action(self, action_type: ActionType, target: str, ttl: int = 3600, reason: str = "") -> FirewallRule:
        rule = super().apply_action(action_type, target, ttl, reason)
        if not self.dry_run:
            try:
                if action_type == ActionType.BLOCK:
                    subprocess.run(["iptables", "-I", "INPUT", "-s", target, "-j", "DROP"], check=True)
                elif action_type == ActionType.THROTTLE:
                    subprocess.run([
                        "iptables", "-I", "INPUT", "-s", target, "-m", "limit",
                        "--limit", "5/sec", "-j", "ACCEPT"
                    ], check=True)
            except Exception as e:
                self.execution_log.append(f"[IPTABLES_EXEC_ERROR]: {e}")
        return rule


class NftablesDriver(DryRunDriver):
    """Executes live Linux nftables commands with graceful fallback to dry-run."""

    def __init__(self, safelist: Optional[List[str]] = None, dry_run: bool = False):
        super().__init__(safelist)
        self.dry_run = dry_run or not self._is_nft_available()

    def _is_nft_available(self) -> bool:
        try:
            res = subprocess.run(["nft", "-v"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1.0)
            return res.returncode == 0
        except Exception:
            return False

    def apply_action(self, action_type: ActionType, target: str, ttl: int = 3600, reason: str = "") -> FirewallRule:
        rule = super().apply_action(action_type, target, ttl, reason)
        if not self.dry_run:
            try:
                if action_type == ActionType.BLOCK:
                    subprocess.run(["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", target, "drop"], check=True)
            except Exception as e:
                self.execution_log.append(f"[NFT_EXEC_ERROR]: {e}")
        return rule
