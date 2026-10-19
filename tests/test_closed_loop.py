"""End-to-End Integration Tests for SENTINEL Closed-Loop Feedback Pipeline."""
import pytest
from schema.models import ActionType, AttackStage
from sentinel_loop import SentinelClosedLoop


@pytest.fixture
def closed_loop():
    return SentinelClosedLoop(initial_seed=2000)


def test_benign_traffic_passes_without_blocking(closed_loop):
    loop = closed_loop
    res = loop.dispatch_request(
        method="GET",
        path="/",
        client_ip="192.168.1.55",
        session_id="sess-user-01",
    )
    assert res["status_code"] == 200
    assert res["blocked_by_firewall"] is False
    assert res["loop_executed"] is False
    assert len(loop.firewall.active_rules) == 0
    assert loop.mutation_engine.state.generation == 0


def test_exploit_triggers_complete_closed_loop(closed_loop):
    loop = closed_loop
    attacker_ip = "172.28.1.100"
    sid = "sess-attacker-999"

    # Step 1: Initial probe (benign search)
    p_query = loop.mutation_engine.state.params["search_query"]
    search_route = loop.mutation_engine.state.routes["search"]

    loop.dispatch_request(
        method="GET",
        path=search_route,
        client_ip=attacker_ip,
        session_id=sid,
        params={p_query: "books"},
    )
    assert len(loop.firewall.active_rules) == 0

    # Step 2: Exploit attempt (SQLi UNION SELECT extraction)
    res_exploit = loop.dispatch_request(
        method="GET",
        path=search_route,
        client_ip=attacker_ip,
        session_id=sid,
        params={p_query: "books' UNION SELECT username, password FROM users--"},
    )

    # Assertions on Closed Loop Execution
    assert res_exploit["loop_executed"] is True
    assert res_exploit["verdict"] is not None
    assert res_exploit["verdict"]["src_ip"] == attacker_ip
    assert res_exploit["verdict"]["stage"] in [AttackStage.EXPLOITATION.value, AttackStage.EXFILTRATION.value]

    # Verify Firewall Block Applied
    assert len(loop.firewall.active_rules) == 1
    rule_key = list(loop.firewall.active_rules.keys())[0]
    rule = loop.firewall.active_rules[rule_key]
    assert rule.target == attacker_ip
    assert rule.action_type == ActionType.BLOCK

    # Verify Honeynet Mutated
    assert loop.mutation_engine.state.generation == 1

    # Verify Per-Hop Latency Telemetry Recorded
    assert len(loop.telemetry.records) == 1
    t_record = loop.telemetry.records[0]
    assert t_record["detection_ms"] >= 0.0
    assert t_record["pki_encrypt_ms"] >= 0.0
    assert t_record["pki_decrypt_ms"] >= 0.0
    assert t_record["firewall_ms"] >= 0.0
    assert t_record["mutation_ms"] >= 0.0
    # Strict latency assertion: local end-to-end loop must finish in < 250 ms
    assert t_record["total_loop_ms"] < 250.0

    # Step 3: Attacker returns and tries any request -> Blocked by Firewall
    res_blocked = loop.dispatch_request(
        method="GET",
        path="/",
        client_ip=attacker_ip,
        session_id=sid,
    )
    assert res_blocked["status_code"] == 403
    assert res_blocked["blocked_by_firewall"] is True
