"""Standalone CLI Demo for SENTINEL PKI Subsystem.

Demonstrates:
1. CA hierarchy initialization (Root CA -> Intermediate CA).
2. Service certificate issuance for IDS and Response Engine.
3. Mutual TLS-style ephemeral ECDH handshake with PFS.
4. Transmission of a signed & encrypted Verdict message.
5. Replay attack rejection.
"""
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pki.ca import SentinelCA
from pki.channel import AuthenticationError, ReplayProtectionError, SecureChannelEndpoint
from schema.models import AttackStage, Verdict


def run_demo():
    print("=" * 60)
    print("SENTINEL CUSTOM PKI CONTROL CHANNEL DEMO")
    print("=" * 60)

    # 1. Initialize CA
    print("[1] Initializing Two-Tier CA Hierarchy...")
    ca = SentinelCA()
    ca.initialize_hierarchy()
    print("    - Root CA created: Subject =", ca.root_cert.subject.rfc4514_string())
    print("    - Intermediate CA created: Subject =", ca.intermediate_cert.subject.rfc4514_string())

    # 2. Issue Service Certificates
    print("\n[2] Issuing Leaf Service Certificates...")
    ids_priv, ids_cert = ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = ca.issue_service_cert("response.sentinel.local")
    print("    - Certificate issued: ids.sentinel.local (Serial: {})".format(hex(ids_cert.serial_number)))
    print("    - Certificate issued: response.sentinel.local (Serial: {})".format(hex(resp_cert.serial_number)))

    # 3. Create Secure Channel Endpoints
    ids_endpoint = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, ca)
    resp_endpoint = SecureChannelEndpoint("response-01", resp_priv, resp_cert, ca)

    # 4. Perform Mutual Authentication & Ephemeral ECDH Key Agreement
    print("\n[3] Executing Mutual Auth & Ephemeral ECDH Key Agreement (PFS)...")
    t0 = time.perf_counter()
    init_cert, init_eph_pub = ids_endpoint.initiate_handshake()
    resp_cert_pem, resp_eph_pub = resp_endpoint.accept_handshake("ids-01", init_cert, init_eph_pub)
    ids_endpoint.complete_handshake("response-01", resp_cert_pem, resp_eph_pub)
    handshake_time_ms = (time.perf_counter() - t0) * 1000.0

    print(f"    [OK] Mutual authentication verified successfully!")
    print(f"    [OK] AES-256-GCM session keys established in {handshake_time_ms:.2f} ms")

    # 5. Encrypt, Sign, and Transmit a Sample Verdict
    print("\n[4] Encrypting and Signing Control Payload (Verdict)...")
    verdict = Verdict(
        session_id="sess-honeynet-demo-44",
        src_ip="172.28.1.55",
        stage=AttackStage.EXPLOITATION,
        sophistication=4,
        confidence=0.98,
        evidence=["SQLI_UNION_SELECT", "SHELL_PROBE_RFI"]
    )
    envelope = ids_endpoint.encrypt_and_sign("response-01", json.loads(verdict.model_dump_json()))
    print(f"    - Envelope Nonce : {envelope.nonce}")
    print(f"    - Key ID         : {envelope.key_id}")
    print(f"    - Ciphertext     : {envelope.ciphertext[:32]}... ({len(envelope.ciphertext)} chars)")
    print(f"    - GCM Tag (16B)  : {envelope.tag}")
    print(f"    - ECDSA Sig (DER): {envelope.signature[:32]}...")

    # 6. Decrypt and Authenticate at Receiver
    print("\n[5] Decrypting and Authenticating at Response Engine...")
    decrypted_verdict = resp_endpoint.verify_and_decrypt(envelope)
    print(f"    [OK] Signature verified against ids.sentinel.local certificate!")
    print(f"    [OK] AES-GCM tag verified! Decrypted content:")
    print(f"      Session: {decrypted_verdict['session_id']}, IP: {decrypted_verdict['src_ip']}, Stage: {decrypted_verdict['stage']}")

    # 7. Test Replay Attack
    print("\n[6] Security Defense: Replaying identical envelope...")
    try:
        resp_endpoint.verify_and_decrypt(envelope)
        print("    [!] ERROR: Replay attack succeeded unexpectedly!")
    except ReplayProtectionError as e:
        print(f"    [OK] Replay Attack Blocked: {e}")

    print("\n" + "=" * 60)
    print("PKI STANDALONE DEMO COMPLETED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()
