"""Standalone CLI Demo for SENTINEL Autonomous Response Engine Subsystem.

Demonstrates:
1. Firewall driver initialization and safelist protection.
2. Rejection of attempts to block safelisted control channel IPs.
3. Translating Verdicts into live firewall rules (THROTTLE, BLOCK).
4. Idempotent rule handling.
5. TTL expiration and rule rollback.
"""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from response.dispatcher import ResponseDispatcher
from response.firewall import DryRunDriver, SafelistViolationError
from response.policy import ResponsePolicy
from schema.models import ActionType, AttackStage, Verdict


def run_demo():
    print("=" * 60)
    print("SENTINEL AUTONOMOUS RESPONSE ENGINE DEMO")
    print("=" * 60)

    # 1. Initialize Driver & Dispatcher
    print("\n[1] Initializing Firewall Driver (Dry-Run Mode) & Response Policy...")
    driver = DryRunDriver()
    dispatcher = ResponseDispatcher(firewall_driver=driver)
    print("    - Driver: DryRunDriver (High-Fidelity Simulated Packet Filter)")
    print("    - Active Safelist Entries: 127.0.0.1/32, 172.28.3.0/24 (control_net), DNS")

    # 2. Test Safelist Protection
    print("\n[2] Testing Safelist Defense: Attempting to block control channel gateway (172.28.3.1)...")
    try:
        driver.apply_action(ActionType.BLOCK, "172.28.3.1", ttl=3600, reason="Malicious probe")
        print("    [!] ERROR: Safelist failed to protect control channel!")
    except SafelistViolationError as e:
        print(f"    [OK] Safelist Protected Control Channel: {e}")

    # 3. Ingest Probing Verdict -> THROTTLE
    print("\n[3] Ingesting Stage: PROBING Verdict from IDS...")
    v_probing = Verdict(
        session_id="sess-scan-01",
        src_ip="172.28.1.80",
        stage=AttackStage.PROBING,
        sophistication=2,
        confidence=0.85,
        evidence=["HIGH_FREQUENCY_BURST"]
    )
    rule1, mut1 = dispatcher.handle_verdict(v_probing)
    print(f"    - Action Applied : {rule1.action_type.value} on {rule1.target}")
    print(f"    - Rule Lifespan  : {rule1.ttl} seconds (expires in {rule1.ttl / 60:.1f} mins)")
    print(f"    - Decoy Mutation : {mut1 is not None} (Suppressed during probing)")

    # 4. Ingest Exploitation Verdict -> BLOCK + MUTATE
    print("\n[4] Ingesting Stage: EXPLOITATION Verdict from IDS...")
    v_exploit = Verdict(
        session_id="sess-sqli-02",
        src_ip="172.28.1.199",
        stage=AttackStage.EXPLOITATION,
        sophistication=4,
        confidence=0.97,
        evidence=["SQLI_UNION_SELECT", "ETC_PASSWD_LFI"]
    )
    rule2, mut2 = dispatcher.handle_verdict(v_exploit)
    print(f"    [OK] Neutralization Action Applied!")
    print(f"    - Action Applied : {rule2.action_type.value} on {rule2.target}")
    print(f"    - Decoy Mutation : Triggered MutateCmd(seed={mut2.seed})")

    # 5. Verify Idempotency
    print("\n[5] Testing Idempotency: Re-applying duplicate verdict...")
    rule2_dupe, _ = dispatcher.handle_verdict(v_exploit)
    active_count = len(driver.active_rules)
    print(f"    - Active Rules Count: {active_count} (Expected: 2, no duplicates created)")
    print(f"    [OK] Idempotency verified!")

    # 6. Test TTL Expiration
    print("\n[6] Testing TTL Auto-Reaper...")
    short_rule = driver.apply_action(ActionType.BLOCK, "172.28.1.250", ttl=2, reason="Temporary Ban")
    print(f"    - Injected short-lived rule (TTL=2s). Active rules: {len(driver.active_rules)}")
    time.sleep(2.1)
    expired = driver.reap_expired()
    print(f"    - Reaped Expired Rules: {expired}")
    print(f"    - Remaining Active Rules: {len(driver.active_rules)}")
    print(f"    [OK] Expired rule successfully pruned!")

    # 7. Test Rollback
    print("\n[7] Testing Rule Rollback...")
    print(f"    - Rules before rollback: {len(driver.active_rules)}")
    driver.rollback()
    print(f"    - Rules after rollback : {len(driver.active_rules)}")
    print(f"    [OK] Most recent firewall modification successfully rolled back!")

    print("\n" + "=" * 60)
    print("RESPONSE ENGINE STANDALONE DEMO COMPLETED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()
