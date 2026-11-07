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
    """Executes live Linux nftables commands with graceful fallback to dry-run.
    
    Supports both native Linux environments (e.g. NET_ADMIN containers) and
    Windows host environments leveraging WSL2 root kernel execution.
    """

    TABLE_NAME = "sentinel_filter"

    def __init__(self, safelist: Optional[List[str]] = None, dry_run: bool = False):
        super().__init__(safelist)
        self.cmd_prefix = self._resolve_cmd_prefix()
        self.dry_run = dry_run or (self.cmd_prefix is None)
        self.last_enforcement_latency_ms: float = 0.0
        if not self.dry_run:
            self._ensure_table_and_chain()

    def _resolve_cmd_prefix(self) -> Optional[List[str]]:
        # 1. Check direct native nft command (e.g. Linux container or host)
        try:
            res = subprocess.run(["nft", "-v"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1.0)
            if res.returncode == 0:
                return ["nft"]
        except Exception:
            pass

        # 2. Check WSL Linux kernel nft execution (for Windows hosts)
        try:
            res = subprocess.run(["wsl", "-u", "root", "-d", "Ubuntu", "--", "nft", "-v"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15.0)
            if res.returncode == 0:
                return ["wsl", "-u", "root", "-d", "Ubuntu", "--", "sh", "-c"]
        except Exception:
            pass

        return None

    def _run_nft(self, nft_command_str: str) -> subprocess.CompletedProcess:
        if not self.cmd_prefix:
            raise RuntimeError("nftables execution requested but no nft binary or WSL environment is available.")
        if "wsl" in self.cmd_prefix:
            cmd = self.cmd_prefix + [f"nft {nft_command_str}"]
        else:
            cmd = ["sh", "-c", f"nft {nft_command_str}"]
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)

    def _ensure_table_and_chain(self):
        try:
            dump = self.dump_ruleset()
            if "chain input" in dump and "@blocked_ips" in dump:
                return
            self._run_nft(f"add table inet {self.TABLE_NAME}")
            self._run_nft(f"add set inet {self.TABLE_NAME} blocked_ips '{{ type ipv4_addr; flags timeout; counter; }}'")
            self._run_nft(f"add chain inet {self.TABLE_NAME} input '{{ type filter hook input priority 0; policy accept; }}'")
            self._run_nft(f"add rule inet {self.TABLE_NAME} input ip saddr @blocked_ips counter drop")
        except Exception as e:
            self.execution_log.append(f"[NFT_INIT_WARNING]: {e}")

    def apply_action(self, action_type: ActionType, target: str, ttl: int = 3600, reason: str = "") -> FirewallRule:
        rule = super().apply_action(action_type, target, ttl, reason)
        if not self.dry_run:
            self._ensure_table_and_chain()
            t0 = time.time()
            try:
                if action_type == ActionType.BLOCK:
                    # Apply live drop rule in kernel with packet accounting counter and kernel-enforced TTL
                    clean_ip = target.split("/")[0]
                    timeout_clause = f" timeout {ttl}s" if ttl > 0 else ""
                    self._run_nft(f"add element inet {self.TABLE_NAME} blocked_ips '{{ {clean_ip}{timeout_clause} }}'")
                elif action_type == ActionType.THROTTLE:
                    self._run_nft(f"add rule inet {self.TABLE_NAME} input ip saddr {target} limit rate 5/second counter accept")
                self.last_enforcement_latency_ms = (time.time() - t0) * 1000.0
                self.execution_log.append(f"[NFT_LIVE_APPLIED] {action_type.value} target={target} (TTL: {ttl}s) in {self.last_enforcement_latency_ms:.2f}ms")
            except Exception as e:
                self.execution_log.append(f"[NFT_EXEC_ERROR]: {e}")
        return rule

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            if rule_id in self.active_rules:
                rule = self.active_rules[rule_id]
                clean_ip = rule.target.split("/")[0]
                if not self.dry_run:
                    try:
                        self._run_nft(f"delete element inet {self.TABLE_NAME} blocked_ips '{{ {clean_ip} }}'")
                        self.execution_log.append(f"[NFT_LIVE_REMOVED] Unbanned {clean_ip}")
                    except Exception as e:
                        self.execution_log.append(f"[NFT_REMOVE_ERROR]: {e}")
        res = super().remove_rule(rule_id)
        if len(self.active_rules) == 0:
            self.teardown()
        return res

    def dump_ruleset(self) -> str:
        """Returns the current live sentinel_filter table (never touches or lists other tables)."""
        if self.dry_run:
            return "Dry-run mode active. No live nftables ruleset."
        try:
            res = self._run_nft(f"list table inet {self.TABLE_NAME}")
            return res.stdout
        except Exception:
            return ""

    def list_ruleset(self) -> str:
        """Returns the global nftables ruleset (for auditing table isolation and teardown)."""
        if self.dry_run:
            return ""
        try:
            res = self._run_nft("list ruleset")
            return res.stdout
        except Exception:
            return ""

    def teardown(self):
        """Shared teardown: deletes table inet sentinel_filter completely from the kernel."""
        super().flush_all()
        if not self.dry_run:
            try:
                self._run_nft(f"delete table inet {self.TABLE_NAME}")
                self.execution_log.append(f"[NFT_TEARDOWN] Deleted table inet {self.TABLE_NAME}")
            except Exception as e:
                self.execution_log.append(f"[NFT_TEARDOWN_NOTE]: {e}")

    def flush_all(self):
        self.teardown()


