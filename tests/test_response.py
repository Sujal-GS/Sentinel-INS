"""Unit and Integration Tests for SENTINEL Autonomous Response Engine Subsystem."""
import time
import pytest

from response.dispatcher import ResponseDispatcher
from response.firewall import DryRunDriver, NftablesDriver, SafelistViolationError
from response.policy import ResponsePolicy
from schema.models import ActionType, AttackStage, Verdict


@pytest.fixture
def response_engine():
    driver = DryRunDriver()
    policy = ResponsePolicy(default_block_ttl=3600, default_throttle_ttl=1800)
    dispatcher = ResponseDispatcher(firewall_driver=driver, policy=policy)
    return driver, policy, dispatcher


def test_firewall_rule_injection(response_engine):
    driver, _, _ = response_engine
    rule = driver.apply_action(ActionType.BLOCK, "172.28.1.100", ttl=600, reason="Manual block")
    assert rule.action_type == ActionType.BLOCK
    assert rule.target == "172.28.1.100"
    assert rule.rule_id in driver.active_rules


def test_safelist_immunity(response_engine):
    driver, _, _ = response_engine

    # Loopback IP
    with pytest.raises(SafelistViolationError):
        driver.apply_action(ActionType.BLOCK, "127.0.0.1", ttl=3600)

    # Control network IP
    with pytest.raises(SafelistViolationError):
        driver.apply_action(ActionType.BLOCK, "172.28.3.50", ttl=3600)

    # Control network gateway
    with pytest.raises(SafelistViolationError):
        driver.apply_action(ActionType.BLOCK, "172.28.3.1", ttl=3600)


def test_rule_idempotency(response_engine):
    driver, _, _ = response_engine
    rule1 = driver.apply_action(ActionType.BLOCK, "172.28.1.105", ttl=300)
    rule2 = driver.apply_action(ActionType.BLOCK, "172.28.1.105", ttl=600)

    assert rule1.rule_id == rule2.rule_id
    assert len(driver.active_rules) == 1
    # Check that TTL was updated
    assert driver.active_rules[rule1.rule_id].ttl == 600


def test_ttl_expiration(response_engine):
    driver, _, _ = response_engine
    rule = driver.apply_action(ActionType.THROTTLE, "172.28.1.110", ttl=1)
    assert not rule.is_expired()

    time.sleep(1.1)
    assert rule.is_expired()
    expired_ids = driver.reap_expired()
    assert rule.rule_id in expired_ids
    assert rule.rule_id not in driver.active_rules


def test_rule_rollback(response_engine):
    driver, _, _ = response_engine
    driver.apply_action(ActionType.BLOCK, "172.28.1.200", ttl=3600)
    assert len(driver.active_rules) == 1

    rolled_back = driver.rollback()
    assert rolled_back is True
    assert len(driver.active_rules) == 0


def test_verdict_to_action_policy(response_engine):
    _, _, dispatcher = response_engine

    # Probing verdict -> THROTTLE, no mutation
    v_probe = Verdict(
        session_id="s-p1",
        src_ip="172.28.1.75",
        stage=AttackStage.PROBING,
        sophistication=2,
        confidence=0.88
    )
    rule_probe, mut_probe = dispatcher.handle_verdict(v_probe)
    assert rule_probe.action_type == ActionType.THROTTLE
    assert mut_probe is None

    # Exploitation verdict -> BLOCK + MUTATE
    v_exploit = Verdict(
        session_id="s-e1",
        src_ip="172.28.1.99",
        stage=AttackStage.EXPLOITATION,
        sophistication=4,
        confidence=0.96
    )
    rule_exp, mut_exp = dispatcher.handle_verdict(v_exploit)
    assert rule_exp.action_type == ActionType.BLOCK
    assert mut_exp is not None
    assert mut_exp.seed > 0


def test_live_nftables_kernel_enforcement():
    """Verify that NftablesDriver(dry_run=False) directly actuates the Linux kernel netfilter set.
    
    Checks direct set membership via 'nft list set inet sentinel_filter blocked_ips',
    and verifies that teardown completely removes the table from 'nft list ruleset'.
    """
    driver = NftablesDriver(dry_run=False)
    assert driver.dry_run is False, "NftablesDriver must run in LIVE mode (dry_run=False)"
    assert driver.cmd_prefix is not None, "nft command prefix must be resolved"

    target_ip = "172.28.1.199"
    try:
        # 1. Apply live BLOCK action
        rule = driver.apply_action(
            ActionType.BLOCK,
            target=target_ip,
            ttl=120,
            reason="Pytest Live Kernel Test"
        )
        assert rule.action_type == ActionType.BLOCK

        # 2. Query kernel set directly via 'nft list set inet sentinel_filter blocked_ips'
        set_res = driver._run_nft("list set inet sentinel_filter blocked_ips")
        set_dump = set_res.stdout
        assert target_ip in set_dump, f"Target IP {target_ip} missing from kernel set: {set_dump}"
        assert "flags timeout" in set_dump, "Set must have timeout flag configured"
        assert "counter" in set_dump, "Set must have counter configured"

        # 3. Remove rule (triggers auto-teardown when last rule removed)
        removed = driver.remove_rule(rule.rule_id)
        assert removed is True

    finally:
        driver.teardown()

    # 4. Assert table inet sentinel_filter is completely deleted from global ruleset
    ruleset_after = driver.list_ruleset()
    assert "sentinel_filter" not in ruleset_after, f"sentinel_filter table still present after teardown: {ruleset_after}"


def test_nftables_teardown_cleans_ruleset():
    """Verify that teardown removes table inet sentinel_filter for each action and setup is idempotent."""
    driver = NftablesDriver(dry_run=False)

    # 1. Test BLOCK action and teardown
    driver.apply_action(ActionType.BLOCK, "172.28.1.195", ttl=60, reason="Block test")
    assert "sentinel_filter" in driver.list_ruleset()
    driver.teardown()
    assert "sentinel_filter" not in driver.list_ruleset(), "Ruleset must be clean after BLOCK teardown"

    # 2. Test THROTTLE action and teardown (Idempotent re-initialization)
    driver.apply_action(ActionType.THROTTLE, "172.28.1.196", ttl=60, reason="Throttle test")
    assert "sentinel_filter" in driver.list_ruleset()
    driver.teardown()
    assert "sentinel_filter" not in driver.list_ruleset(), "Ruleset must be clean after THROTTLE teardown"

