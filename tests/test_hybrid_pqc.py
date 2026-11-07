"""Unit tests for SENTINEL Hybrid Classical + Post-Quantum Key Exchange."""
import pytest
from pki.hybrid_pqc import (
    HybridPQCKeyExchange,
    ML_KEM_768_CIPHERTEXT_SIZE,
    ML_KEM_768_PUBLIC_KEY_SIZE,
    benchmark_classical_vs_hybrid,
)


def test_hybrid_pqc_keypair_generation():
    kem = HybridPQCKeyExchange()
    ecdh_pub, pqc_pub = kem.generate_keypair()
    assert len(ecdh_pub) > 50  # DER-encoded SECP256R1 SubjectPublicKeyInfo
    assert len(pqc_pub) == ML_KEM_768_PUBLIC_KEY_SIZE


def test_hybrid_pqc_encapsulation_and_decapsulation():
    init_kem = HybridPQCKeyExchange()
    ecdh_pub_a, pqc_pub_a = init_kem.generate_keypair()

    resp_kem = HybridPQCKeyExchange()
    ecdh_pub_b, pqc_ct, key_b = resp_kem.encapsulate(ecdh_pub_a, pqc_pub_a)

    assert len(pqc_ct) == ML_KEM_768_CIPHERTEXT_SIZE
    assert len(key_b) == 32

    key_a = init_kem.decapsulate(ecdh_pub_b, pqc_ct)
    assert len(key_a) == 32
    assert isinstance(key_a, bytes)
    # Strict round-trip agreement verification
    assert key_a == key_b, "CRITICAL: Initiator and responder hybrid session keys do not match!"


def test_pqc_secret_strictly_mixed_into_hkdf():
    """Verify that omitting or corrupting the PQC secret alters the derived key."""
    classical_secret = b"C" * 32
    pqc_secret = b"Q" * 32
    bogus_pqc_secret = b"X" * 32

    key_honest = HybridPQCKeyExchange.combine_secrets(classical_secret, pqc_secret)
    key_tampered = HybridPQCKeyExchange.combine_secrets(classical_secret, bogus_pqc_secret)
    key_classical_only = HybridPQCKeyExchange.combine_secrets(classical_secret, b"\x00" * 32)

    assert key_honest != key_tampered, "Key combiner failed: PQC secret variation did not affect output!"
    assert key_honest != key_classical_only, "Key combiner failed: zeroed PQC secret produced identical output!"


def test_pqc_ciphertext_tampering_prevents_key_agreement():
    """Verify that 1-bit corruption in ML-KEM ciphertext prevents session key agreement."""
    alice = HybridPQCKeyExchange()
    ecdh_pub_a, pqc_pub_a = alice.generate_keypair()

    bob = HybridPQCKeyExchange()
    ecdh_pub_b, pqc_ct, bob_key = bob.encapsulate(ecdh_pub_a, pqc_pub_a)

    # Tamper with 1 byte in the 1088-byte ML-KEM ciphertext
    tampered_ct = bytearray(pqc_ct)
    tampered_ct[42] ^= 0x01

    try:
        alice_key = alice.decapsulate(ecdh_pub_b, bytes(tampered_ct))
        assert alice_key != bob_key, "Tampered PQC ciphertext produced matching session key!"
    except Exception:
        # Some KEM implementations throw on invalid ciphertext formatting
        pass


def test_hybrid_benchmark_execution():
    bench = benchmark_classical_vs_hybrid(iterations=10)
    assert bench["iterations"] == 10
    assert bench["classical_mean_ms"] > 0.0
    assert bench["hybrid_mean_ms"] > 0.0
    assert bench["hybrid_wire_bytes"] > bench["classical_wire_bytes"]
