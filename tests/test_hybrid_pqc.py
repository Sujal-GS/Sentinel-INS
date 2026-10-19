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


def test_hybrid_benchmark_execution():
    bench = benchmark_classical_vs_hybrid(iterations=10)
    assert bench["iterations"] == 10
    assert bench["classical_mean_ms"] > 0.0
    assert bench["hybrid_mean_ms"] > 0.0
    assert bench["hybrid_wire_bytes"] > bench["classical_wire_bytes"]
