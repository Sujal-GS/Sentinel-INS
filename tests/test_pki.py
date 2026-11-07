"""Comprehensive Unit and Negative Security Tests for SENTINEL PKI Subsystem."""
import base64
import copy
import datetime
import time
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pki.ca import SentinelCA
from pki.channel import AuthenticationError, ReplayProtectionError, SecureChannelEndpoint


@pytest.fixture
def ca_hierarchy():
    ca = SentinelCA()
    ca.initialize_hierarchy()
    return ca


@pytest.fixture
def active_session_endpoints(ca_hierarchy):
    ca = ca_hierarchy
    ids_priv, ids_cert = ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = ca.issue_service_cert("response.sentinel.local")

    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, ca)
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, ca)

    # Perform handshake
    init_cert, init_eph = ids_ep.initiate_handshake()
    resp_cert_pem, resp_eph = resp_ep.accept_handshake("ids-01", init_cert, init_eph)
    ids_ep.complete_handshake("response-01", resp_cert_pem, resp_eph)

    return ids_ep, resp_ep, ca


def test_ca_hierarchy_creation(ca_hierarchy):
    """Verify Root CA and Intermediate CA initialization and properties."""
    ca = ca_hierarchy
    assert ca.root_cert is not None
    assert ca.intermediate_cert is not None
    assert ca.intermediate_cert.issuer == ca.root_cert.subject


def test_successful_handshake_and_exchange(active_session_endpoints):
    """Verify mutual auth, ephemeral ECDH key agreement, and AES-GCM encryption/decryption."""
    ids_ep, resp_ep, _ = active_session_endpoints

    sample_payload = {"session_id": "s-123", "action": "BLOCK", "score": 0.95}
    envelope = ids_ep.encrypt_and_sign("response-01", sample_payload)

    decrypted = resp_ep.verify_and_decrypt(envelope)
    assert decrypted == sample_payload


def test_negative_forged_certificate_rejected(ca_hierarchy):
    """Verify that a certificate issued by an unauthorized/rogue CA is rejected."""
    ca = ca_hierarchy
    rogue_key = ec.generate_private_key(ec.SECP256R1())
    rogue_subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Rogue Attacker CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    # Rogue CA signs a forged cert for response-01
    forged_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "response.sentinel.local")]))
        .issuer_name(rogue_subject)
        .public_key(rogue_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(rogue_key, hashes.SHA256())
    )

    ids_priv, ids_cert = ca.issue_service_cert("ids.sentinel.local")
    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, ca)

    forged_cert_pem = forged_cert.public_bytes(serialization.Encoding.PEM)
    eph_pub_bytes = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Responder attempt to accept handshake with forged cert
    resp_priv, resp_cert = ca.issue_service_cert("response.sentinel.local")
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, ca)

    with pytest.raises(AuthenticationError, match="failed verification"):
        resp_ep.accept_handshake("ids-01", forged_cert_pem, eph_pub_bytes)


def test_negative_expired_certificate_rejected(ca_hierarchy):
    """Verify that an expired certificate is rejected during handshake."""
    ca = ca_hierarchy
    expired_priv, expired_cert = ca.issue_service_cert("ids.sentinel.local", expired=True)

    resp_priv, resp_cert = ca.issue_service_cert("response.sentinel.local")
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, ca)

    expired_cert_pem = expired_cert.public_bytes(serialization.Encoding.PEM)
    eph_pub = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with pytest.raises(AuthenticationError, match="failed verification"):
        resp_ep.accept_handshake("ids-01", expired_cert_pem, eph_pub)


def test_negative_revoked_certificate_rejected(ca_hierarchy):
    """Verify that a revoked certificate (in CRL) is rejected."""
    ca = ca_hierarchy
    service_priv, service_cert = ca.issue_service_cert("ids.sentinel.local")
    ca.revoke_certificate(service_cert.serial_number)
    assert ca.is_revoked(service_cert.serial_number)

    resp_priv, resp_cert = ca.issue_service_cert("response.sentinel.local")
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, ca)

    cert_pem = service_cert.public_bytes(serialization.Encoding.PEM)
    eph_pub = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with pytest.raises(AuthenticationError, match="failed verification"):
        resp_ep.accept_handshake("ids-01", cert_pem, eph_pub)


def test_negative_tampered_ciphertext_rejected(active_session_endpoints):
    """Verify that flipping any bit in the ciphertext causes authentication failure."""
    ids_ep, resp_ep, _ = active_session_endpoints

    sample_payload = {"cmd": "ISOLATE", "ip": "172.28.1.99"}
    envelope = ids_ep.encrypt_and_sign("response-01", sample_payload)

    # Tamper with ciphertext by altering characters
    raw_ct = list(base64.b64decode(envelope.ciphertext))
    raw_ct[-1] ^= 0x01  # flip lowest bit of ciphertext
    envelope.ciphertext = base64.b64encode(bytes(raw_ct)).decode("ascii")

    with pytest.raises(AuthenticationError):
        resp_ep.verify_and_decrypt(envelope)


def test_negative_replayed_message_rejected(active_session_endpoints):
    """Verify that replaying a previously received message is caught by nonce cache."""
    ids_ep, resp_ep, _ = active_session_endpoints

    sample_payload = {"cmd": "BLOCK", "ip": "172.28.1.50"}
    envelope = ids_ep.encrypt_and_sign("response-01", sample_payload)

    # First delivery succeeds
    resp_ep.verify_and_decrypt(envelope)

    # Replay of the exact same envelope fails
    with pytest.raises(ReplayProtectionError, match="Replay detected"):
        resp_ep.verify_and_decrypt(envelope)


def test_negative_expired_timestamp_rejected(active_session_endpoints):
    """Verify that a message with an expired timestamp is rejected by freshness check."""
    ids_ep, resp_ep, _ = active_session_endpoints

    sample_payload = {"cmd": "THROTTLE", "ip": "172.28.1.10"}
    envelope = ids_ep.encrypt_and_sign("response-01", sample_payload)

    # Backdate timestamp by 60 seconds (window is 30s)
    envelope.timestamp = time.time() - 60.0

    with pytest.raises(ReplayProtectionError, match="outside freshness window"):
        resp_ep.verify_and_decrypt(envelope)


def test_classical_rsa_and_diffie_hellman():
    """Verify syllabus classical crypto: RSA-2048 (OAEP, PSS) and Diffie-Hellman (RFC 3526 MODP 2048)."""
    from pki.classical_pki import ClassicalRSAPKI, FiniteFieldDiffieHellman

    # 1. RSA-2048 encryption / decryption
    rsa_a = ClassicalRSAPKI(2048)
    rsa_b = ClassicalRSAPKI(2048)
    msg = b"SENTINEL_SYLLABUS_TEST_PAYLOAD"
    ct = rsa_b.encrypt_oaep(msg)
    pt = rsa_b.decrypt_oaep(ct)
    assert pt == msg

    # 2. RSA-PSS signature & tamper resistance
    sig = rsa_a.sign_pss(msg)
    assert rsa_a.verify_pss(msg, sig) is True
    assert rsa_a.verify_pss(msg + b"_TAMPER", sig) is False

    # 3. RFC 3526 Diffie-Hellman Key Agreement
    alice_dh = FiniteFieldDiffieHellman()
    bob_dh = FiniteFieldDiffieHellman()
    k_alice = alice_dh.compute_shared_key(bob_dh.public_value)
    k_bob = bob_dh.compute_shared_key(alice_dh.public_value)
    assert k_alice == k_bob
    assert len(k_alice) == 32


def test_hybrid_pqc_channel_handshake(ca_hierarchy):
    """Verify live SecureChannelEndpoint hybrid ECDH + ML-KEM-768 handshake and AEAD transport."""
    from pki.hybrid_pqc import PQC_BACKEND_AVAILABLE
    if not PQC_BACKEND_AVAILABLE:
        pytest.skip("pqcrypto not installed")

    ca = ca_hierarchy
    ids_priv, ids_cert = ca.issue_service_cert("ids-hybrid.sentinel.local")
    resp_priv, resp_cert = ca.issue_service_cert("response-hybrid.sentinel.local")

    ids_ep = SecureChannelEndpoint("ids-h", ids_priv, ids_cert, ca)
    resp_ep = SecureChannelEndpoint("resp-h", resp_priv, resp_cert, ca)

    init_cert, init_eph, init_pqc = ids_ep.initiate_hybrid_handshake()
    resp_cert_pem, resp_eph, resp_ct = resp_ep.accept_hybrid_handshake("ids-h", init_cert, init_eph, init_pqc)
    ids_ep.complete_hybrid_handshake("resp-h", resp_cert_pem, resp_eph, resp_ct)

    assert ids_ep.active_sessions["resp-h"] == resp_ep.active_sessions["ids-h"]

    payload = {"command": "BLOCK", "ip": "198.51.100.99"}
    envelope = ids_ep.encrypt_and_sign("resp-h", payload)
    decrypted = resp_ep.verify_and_decrypt(envelope)
    assert decrypted == payload
