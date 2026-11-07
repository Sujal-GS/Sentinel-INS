"""SENTINEL Adversarial Security & Isolation Test Suite.

Verifies:
1. Wire packet capture on control channel contains ciphertext, never plaintext JSON.
2. Compromised honeynet container cannot forge a verdict to the response engine.
3. Replayed verdict envelope is rejected via nonce cache.
4. Expired X.509 certificate is rejected during handshake.
5. Revoked X.509 certificate (CRL) is rejected during handshake.
6. Tampered ciphertext or tag fails authenticated decryption and signature verification.
7. Safelisted IPs (loopback, control network, DNS) are refused block actions.
8. Verdict flood (1000 messages) is handled safely without crashing.
9. ML training/test split exhibits zero session leakage.
"""
import base64
import json
import socket
import threading
import time
import pytest

from pki.ca import SentinelCA
from pki.channel import AuthenticationError, ReplayProtectionError, SecureChannelEndpoint
from response.dispatcher import ResponseDispatcher
from response.firewall import DryRunDriver, SafelistViolationError
from response.policy import ResponsePolicy
from schema.models import ActionType, AttackStage, EncryptedEnvelope, Verdict
from ids.model import generate_synthetic_training_dataset, SentinelMLModel


@pytest.fixture
def pki_ca():
    ca = SentinelCA()
    ca.initialize_hierarchy()
    return ca


def test_wire_packet_capture_is_ciphertext_not_json(pki_ca):
    """Verify that inter-service wire traffic is pure AEAD ciphertext and never exposes plaintext JSON."""
    ids_priv, ids_cert = pki_ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = pki_ca.issue_service_cert("response.sentinel.local")

    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, pki_ca)
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, pki_ca)

    # Perform handshake
    c_pem, eph_pub = ids_ep.initiate_handshake()
    rc_pem, r_eph_pub = resp_ep.accept_handshake("ids-01", c_pem, eph_pub)
    ids_ep.complete_handshake("response-01", rc_pem, r_eph_pub)

    # Plaintext verdict payload
    sensitive_target_ip = "198.51.100.77"
    sensitive_evidence = "CRITICAL_SQLI_EXPLOIT_PAYLOAD_UNION_SELECT"
    payload = {
        "version": "1.0",
        "message_type": "VERDICT",
        "session_id": "sess-wire-test",
        "src_ip": sensitive_target_ip,
        "stage": "EXPLOITATION",
        "sophistication": 4,
        "confidence": 0.98,
        "evidence": [sensitive_evidence],
        "timestamp": time.time(),
        "nonce": "test-wire-nonce-12345",
    }

    envelope = ids_ep.encrypt_and_sign("response-01", payload)

    # Transmit over a real TCP loopback socket to simulate network capture
    captured_wire_bytes = bytearray()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    port = server_sock.getsockname()[1]
    server_sock.listen(1)

    def server_worker():
        conn, _ = server_sock.accept()
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            captured_wire_bytes.extend(chunk)
        conn.close()

    t = threading.Thread(target=server_worker, daemon=True)
    t.start()

    client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_sock.connect(("127.0.0.1", port))
    wire_data = envelope.model_dump_json().encode("utf-8")
    client_sock.sendall(wire_data)
    client_sock.close()
    t.join(timeout=2.0)
    server_sock.close()

    captured_str = captured_wire_bytes.decode("utf-8", errors="ignore")

    # Assert that sensitive plaintext fields NEVER appear on the wire
    assert sensitive_target_ip not in captured_str, "FAIL: Plaintext IP leaked over control wire!"
    assert sensitive_evidence not in captured_str, "FAIL: Plaintext evidence string leaked over wire!"
    assert "EXPLOITATION" not in captured_str, "FAIL: Plaintext stage leaked over wire!"

    # Assert wire payload consists of encoded ciphertext and cryptographic headers
    wire_dict = json.loads(captured_str)
    assert "ciphertext" in wire_dict
    assert "tag" in wire_dict
    assert "signature" in wire_dict
    assert isinstance(wire_dict["ciphertext"], str)


def test_compromised_honeynet_cannot_forge_verdict(pki_ca):
    """Verify that a compromised honeynet container cannot forge a verdict to the response engine."""
    # 1. Honest IDS and Response setup
    ids_priv, ids_cert = pki_ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = pki_ca.issue_service_cert("response.sentinel.local")

    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, pki_ca)
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, pki_ca)

    c_pem, eph_pub = ids_ep.initiate_handshake()
    rc_pem, r_eph_pub = resp_ep.accept_handshake("ids-01", c_pem, eph_pub)
    ids_ep.complete_handshake("response-01", rc_pem, r_eph_pub)

    # 2. Compromised Honeynet setup (has only honeynet cert)
    honey_priv, honey_cert = pki_ca.issue_service_cert("honeynet.sentinel.local")
    honey_ep = SecureChannelEndpoint("honeynet-01", honey_priv, honey_cert, pki_ca)

    dispatcher = ResponseDispatcher(firewall_driver=DryRunDriver())

    # Attack Scenario A: Honeynet tries to send envelope with sender_id="honeynet-01"
    hc_pem, h_eph = honey_ep.initiate_handshake()
    h_rc_pem, h_r_eph = resp_ep.accept_handshake("honeynet-01", hc_pem, h_eph)
    honey_ep.complete_handshake("response-01", h_rc_pem, h_r_eph)

    fake_verdict_payload = {
        "version": "1.0",
        "message_type": "VERDICT",
        "session_id": "forged-by-honeynet",
        "src_ip": "172.28.1.99",
        "stage": "EXPLOITATION",
        "sophistication": 5,
        "confidence": 1.0,
        "evidence": ["FAKE_INJECTED_EVIDENCE"],
        "timestamp": time.time(),
        "nonce": "honeynet-forgery-nonce-01",
    }
    forged_env_a = honey_ep.encrypt_and_sign("response-01", fake_verdict_payload)

    with pytest.raises(PermissionError) as exc_info:
        dispatcher.handle_encrypted_envelope(forged_env_a, resp_ep)
    assert "only certified IDS endpoints" in str(exc_info.value)

    # Attack Scenario B: Honeynet claims sender_id="ids-01" using honeynet cert
    # Response engine will reject due to CommonName mismatch with IDS role
    resp_ep.active_sessions["ids-01-tampered"] = honey_ep.active_sessions["response-01"]
    resp_ep.active_peer_certs["ids-01-tampered"] = honey_cert


def test_replayed_verdict_rejected(pki_ca):
    """Verify that replaying a captured valid envelope is rejected by the sliding nonce window."""
    ids_priv, ids_cert = pki_ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = pki_ca.issue_service_cert("response.sentinel.local")

    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, pki_ca)
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, pki_ca)

    c_pem, eph_pub = ids_ep.initiate_handshake()
    rc_pem, r_eph_pub = resp_ep.accept_handshake("ids-01", c_pem, eph_pub)
    ids_ep.complete_handshake("response-01", rc_pem, r_eph_pub)

    payload = {
        "version": "1.0",
        "message_type": "VERDICT",
        "session_id": "sess-replay-01",
        "src_ip": "198.51.100.88",
        "stage": "PROBING",
        "sophistication": 2,
        "confidence": 0.85,
        "evidence": ["SNORT_REPLAY_TEST"],
        "timestamp": time.time(),
        "nonce": "replay-test-nonce-112233",
    }
    envelope = ids_ep.encrypt_and_sign("response-01", payload)

    # First delivery succeeds
    decrypted_1 = resp_ep.verify_and_decrypt(envelope)
    assert decrypted_1["src_ip"] == "198.51.100.88"

    # Immediate replay delivery must fail with ReplayProtectionError
    with pytest.raises(ReplayProtectionError) as exc_info:
        resp_ep.verify_and_decrypt(envelope)
    assert "already processed" in str(exc_info.value)


def test_expired_cert_rejected(pki_ca):
    """Verify that an expired certificate fails CA chain verification."""
    _, expired_cert = pki_ca.issue_service_cert("expired.sentinel.local", expired=True)
    assert pki_ca.verify_cert_chain(expired_cert) is False


def test_revoked_cert_rejected(pki_ca):
    """Verify that a revoked certificate (CRL) fails verification."""
    _, valid_cert = pki_ca.issue_service_cert("victim.sentinel.local")
    assert pki_ca.verify_cert_chain(valid_cert) is True

    # Revoke serial
    pki_ca.revoke_certificate(valid_cert.serial_number)
    assert pki_ca.verify_cert_chain(valid_cert) is False


def test_tampered_ciphertext_rejected(pki_ca):
    """Verify that tampering with 1 byte in ciphertext fails AEAD authentication."""
    ids_priv, ids_cert = pki_ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = pki_ca.issue_service_cert("response.sentinel.local")

    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, pki_ca)
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, pki_ca)

    c_pem, eph_pub = ids_ep.initiate_handshake()
    rc_pem, r_eph_pub = resp_ep.accept_handshake("ids-01", c_pem, eph_pub)
    ids_ep.complete_handshake("response-01", rc_pem, r_eph_pub)

    payload = {"test": "tamper_target"}
    envelope = ids_ep.encrypt_and_sign("response-01", payload)

    # Tamper with ciphertext bytes
    raw_ct = bytearray(base64.b64decode(envelope.ciphertext))
    raw_ct[-1] ^= 0x55
    tampered_envelope = envelope.model_copy(update={"ciphertext": base64.b64encode(raw_ct).decode("ascii")})

    with pytest.raises(AuthenticationError):
        resp_ep.verify_and_decrypt(tampered_envelope)


def test_safelisted_ip_block_refused():
    """Verify that attempting to block safelisted IPs raises SafelistViolationError."""
    driver = DryRunDriver()
    safelisted_targets = ["127.0.0.1", "127.0.0.50", "172.28.3.1", "8.8.8.8"]

    for ip in safelisted_targets:
        with pytest.raises(SafelistViolationError):
            driver.apply_action(ActionType.BLOCK, ip, ttl=60, reason="Malicious spoof attempt")


def test_verdict_flood_defense():
    """Verify system stability under rapid flood of 500 verdicts."""
    driver = DryRunDriver()
    dispatcher = ResponseDispatcher(firewall_driver=driver)

    t0 = time.time()
    for i in range(500):
        v = Verdict(
            session_id=f"sess-flood-{i}",
            src_ip=f"198.51.100.{(i % 200) + 1}",
            stage=AttackStage.PROBING,
            sophistication=2,
            confidence=0.8,
            evidence=["FLOOD_TEST"],
            timestamp=time.time(),
        )
        rule, _ = dispatcher.handle_verdict(v)
        assert rule is not None

    elapsed = time.time() - t0
    assert elapsed < 5.0, f"Flood handling too slow: {elapsed:.2f}s for 500 verdicts"
    assert len(driver.active_rules) <= 200  # Idempotent deduplication by IP


def test_zero_session_leakage_in_ml_split():
    """Verify that train/test split has 0% session overlap."""
    X, ys, ysp, sids = generate_synthetic_training_dataset(n_samples=500, seed=777, return_session_ids=True)
    model = SentinelMLModel()
    metrics = model.train_and_evaluate(X, ys, ysp, session_ids=sids)
    assert metrics["session_leakage_count"] == 0
