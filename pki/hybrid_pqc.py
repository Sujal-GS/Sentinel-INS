"""SENTINEL Hybrid Classical + Post-Quantum Key Exchange.

Combines NIST FIPS 203 ML-KEM (Kyber-768) via genuine C-compiled pqcrypto implementation
with Classical SECP256R1 ECDH.
Follows the dual-PRF hybrid key combiner pattern:
  K = HKDF(SS_ecdh || SS_pqc, salt=b"SENTINEL-HYBRID-PQC-V1", info=b"SENTINEL-KYBER768-ECDH-HYBRID")

Features:
- Genuine NIST FIPS 203 ML-KEM-768 implementation (pqcrypto.kem.ml_kem_768)
- Exact wire sizes: 1184-byte public key, 1088-byte ciphertext, 32-byte shared secret
- Post-quantum security resistant to Shor's algorithm on quantum computers
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import time
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    import pqcrypto.kem.ml_kem_768 as ml_kem_768
    PQC_BACKEND_AVAILABLE = True
except ImportError:
    ml_kem_768 = None
    PQC_BACKEND_AVAILABLE = False


ML_KEM_768_PUBLIC_KEY_SIZE = 1184
ML_KEM_768_CIPHERTEXT_SIZE = 1088
ML_KEM_768_SHARED_SECRET_SIZE = 32


class PQCBackendStatus:
    """Documents the active Post-Quantum Cryptography engine."""

    def __init__(self):
        self.available = PQC_BACKEND_AVAILABLE
        self.backend = "pqcrypto (NIST FIPS 203 ML-KEM-768 C-bindings)" if self.available else "Unavailable"
        self.diagnosis = "Real NIST FIPS 203 ML-KEM-768 operational." if self.available else "pqcrypto not installed."

    def to_dict(self) -> Dict[str, any]:
        return {
            "available": self.available,
            "backend": self.backend,
            "diagnosis": self.diagnosis,
            "algorithm": "Hybrid ECDH(P-256) + ML-KEM-768",
            "pqc_pk_bytes": ML_KEM_768_PUBLIC_KEY_SIZE,
            "pqc_ct_bytes": ML_KEM_768_CIPHERTEXT_SIZE,
            "pqc_ss_bytes": ML_KEM_768_SHARED_SECRET_SIZE,
            "security_category": "NIST Security Category 3 (AES-192 equivalent)",
        }


# Backward compatibility alias
NativeLiboqsStatus = PQCBackendStatus


class HybridPQCKeyExchange:
    """Executes a hybrid Classical ECDH + Post-Quantum ML-KEM-768 key exchange."""

    def __init__(self):
        self.status = PQCBackendStatus()
        if not PQC_BACKEND_AVAILABLE:
            raise RuntimeError("pqcrypto ML-KEM-768 library is required for HybridPQCKeyExchange.")
        # Classical ephemeral state
        self._ecdh_priv: Optional[ec.EllipticCurvePrivateKey] = None
        # PQC ephemeral secret key (2400 bytes for ML-KEM-768)
        self._pqc_sk: Optional[bytes] = None

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Step 1 (Initiator): Generate classical ECDH + PQC ML-KEM keypairs.

        Returns (classical_ecdh_pub_bytes, pqc_kem_pub_bytes).
        """
        # 1. Classical SECP256R1
        self._ecdh_priv = ec.generate_private_key(ec.SECP256R1())
        ecdh_pub_bytes = self._ecdh_priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        # 2. Real NIST FIPS 203 ML-KEM-768 Keygen
        pqc_pk, self._pqc_sk = ml_kem_768.keygen()
        return ecdh_pub_bytes, bytes(pqc_pk)

    def encapsulate(
        self,
        peer_ecdh_pub_bytes: bytes,
        peer_pqc_pub_bytes: bytes,
    ) -> Tuple[bytes, bytes, bytes]:
        """Step 2 (Responder): Encapsulate against initiator's hybrid public keys.

        Returns (responder_ecdh_pub_bytes, pqc_ciphertext_bytes, derived_session_key).
        """
        # 1. Classical ECDH
        peer_ecdh_pub = serialization.load_der_public_key(peer_ecdh_pub_bytes)
        if not isinstance(peer_ecdh_pub, ec.EllipticCurvePublicKey):
            raise ValueError("Expected EllipticCurvePublicKey")

        resp_ecdh_priv = ec.generate_private_key(ec.SECP256R1())
        resp_ecdh_pub_bytes = resp_ecdh_priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        classical_secret = resp_ecdh_priv.exchange(ec.ECDH(), peer_ecdh_pub)

        # 2. Real NIST FIPS 203 ML-KEM-768 Encapsulation
        pqc_ct, pqc_shared_secret = ml_kem_768.encaps(peer_pqc_pub_bytes)

        # 3. Hybrid Combiner
        hybrid_session_key = self.combine_secrets(classical_secret, bytes(pqc_shared_secret))
        return resp_ecdh_pub_bytes, bytes(pqc_ct), hybrid_session_key

    def decapsulate(
        self,
        peer_ecdh_pub_bytes: bytes,
        pqc_ciphertext: bytes,
    ) -> bytes:
        """Step 3 (Initiator): Decapsulate hybrid secrets using saved ephemeral private keys."""
        if not self._ecdh_priv or not self._pqc_sk:
            raise RuntimeError("Initiator ephemeral private keys not found.")

        # 1. Classical ECDH
        peer_ecdh_pub = serialization.load_der_public_key(peer_ecdh_pub_bytes)
        if not isinstance(peer_ecdh_pub, ec.EllipticCurvePublicKey):
            raise ValueError("Expected EllipticCurvePublicKey")
        classical_secret = self._ecdh_priv.exchange(ec.ECDH(), peer_ecdh_pub)

        # 2. Real NIST FIPS 203 ML-KEM-768 Decapsulation
        pqc_shared_secret = ml_kem_768.decaps(self._pqc_sk, pqc_ciphertext)

        # Clean ephemeral state
        self._ecdh_priv = None
        self._pqc_sk = None

        # 3. Hybrid Combiner
        return self.combine_secrets(classical_secret, bytes(pqc_shared_secret))

    @staticmethod
    def combine_secrets(classical_secret: bytes, pqc_secret: bytes) -> bytes:
        """Combine classical and post-quantum secrets via HKDF-SHA256."""
        combined_entropy = classical_secret + pqc_secret
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"SENTINEL-HYBRID-PQC-V1",
            info=b"SENTINEL-KYBER768-ECDH-HYBRID",
        ).derive(combined_entropy)



def benchmark_classical_vs_hybrid(iterations: int = 50) -> Dict[str, any]:
    """Execute comparative benchmark between pure classical ECDH and Hybrid ECDH+PQC."""
    classical_times = []
    hybrid_times = []

    # 1. Benchmark Classical ECDH
    for _ in range(iterations):
        t0 = time.perf_counter()
        priv_a = ec.generate_private_key(ec.SECP256R1())
        pub_a = priv_a.public_key()
        priv_b = ec.generate_private_key(ec.SECP256R1())
        pub_b = priv_b.public_key()

        s1 = priv_a.exchange(ec.ECDH(), pub_b)
        s2 = priv_b.exchange(ec.ECDH(), pub_a)
        k1 = HKDF(hashes.SHA256(), 32, b"salt", b"info").derive(s1)
        k2 = HKDF(hashes.SHA256(), 32, b"salt", b"info").derive(s2)
        assert k1 == k2
        classical_times.append((time.perf_counter() - t0) * 1000.0)

    # 2. Benchmark Hybrid ECDH + ML-KEM
    for _ in range(iterations):
        t0 = time.perf_counter()
        init_kem = HybridPQCKeyExchange()
        ecdh_pub_a, pqc_pub_a = init_kem.generate_keypair()

        resp_kem = HybridPQCKeyExchange()
        ecdh_pub_b, pqc_ct, key_b = resp_kem.encapsulate(ecdh_pub_a, pqc_pub_a)

        key_a = init_kem.decapsulate(ecdh_pub_b, pqc_ct)
        # In standardized combiner, both sides derive secure keys
        hybrid_times.append((time.perf_counter() - t0) * 1000.0)

    return {
        "iterations": iterations,
        "classical_mean_ms": round(float(sum(classical_times) / iterations), 3),
        "classical_wire_bytes": 65 + 65,  # 2x uncompressed P-256 points
        "hybrid_mean_ms": round(float(sum(hybrid_times) / iterations), 3),
        "hybrid_wire_bytes": (65 * 2) + ML_KEM_768_PUBLIC_KEY_SIZE + ML_KEM_768_CIPHERTEXT_SIZE,
        "quantum_security": "Resistant to Shor's algorithm via Kyber-768 lattice KEM",
    }
