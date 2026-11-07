"""SENTINEL Classical Cryptography Subsystem (Course Syllabus Coverage).

Provides standard textbook implementations and demonstrations of classical
public-key cryptography and key exchange algorithms required by the Information
and Network Security syllabus:
1. RSA (Rivest-Shamir-Adleman, 2048-bit):
   - RSA-OAEP (Optimal Asymmetric Encryption Padding) with MGF1-SHA256
   - RSA-PSS (Probabilistic Signature Scheme) and PKCS#1 v1.5 digital signatures
2. Classic Finite-Field Diffie-Hellman (FFDHE):
   - Standard 2048-bit MODP Group 14 (RFC 3526)
   - Modular exponentiation key agreement with HKDF-SHA256 derivation
"""
from __future__ import annotations

import os
import time
from typing import Dict, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class ClassicalRSAPKI:
    """Standard RSA-2048 implementation for encryption, decryption, and digital signatures."""

    def __init__(self, key_size: int = 2048):
        self.key_size = key_size
        t0 = time.perf_counter()
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
        self.public_key = self.private_key.public_key()
        self.keygen_time_ms = (time.perf_counter() - t0) * 1000.0

    def get_public_pem(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def encrypt_oaep(self, plaintext: bytes) -> bytes:
        """Encrypt plaintext using RSA-OAEP with SHA-256."""
        return self.public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def decrypt_oaep(self, ciphertext: bytes) -> bytes:
        """Decrypt ciphertext using RSA-OAEP with SHA-256."""
        return self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def sign_pss(self, message: bytes) -> bytes:
        """Sign message using RSA-PSS with SHA-256."""
        return self.private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    def verify_pss(self, message: bytes, signature: bytes) -> bool:
        """Verify RSA-PSS signature."""
        try:
            self.public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False


class FiniteFieldDiffieHellman:
    """Classic Finite-Field Diffie-Hellman Key Exchange using RFC 3526 MODP 2048 Group 14."""

    # RFC 3526 2048-bit MODP Group 14 Generator
    G = 2
    # RFC 3526 2048-bit MODP Group 14 Prime
    P_HEX = (
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
    )

    def __init__(self):
        self.p = int(self.P_HEX, 16)
        self.g = self.G
        # Generate 2048-bit ephemeral private exponent
        self.private_exponent = int.from_bytes(os.urandom(256), "big") % (self.p - 2) + 1
        # Public value: A = g^a mod p
        self.public_value = pow(self.g, self.private_exponent, self.p)

    def compute_shared_key(self, peer_public_value: int) -> bytes:
        """Compute shared secret S = (peer_public)^private_exponent mod p, then derive AES key via HKDF."""
        if not (1 < peer_public_value < self.p - 1):
            raise ValueError("Invalid peer public value in Diffie-Hellman exchange.")

        shared_secret_int = pow(peer_public_value, self.private_exponent, self.p)
        shared_secret_bytes = shared_secret_int.to_bytes(256, "big")

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"SENTINEL-FFDHE-RFC3526",
            info=b"SENTINEL-CLASSICAL-DH-V1",
        ).derive(shared_secret_bytes)
