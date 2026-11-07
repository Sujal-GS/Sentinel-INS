"""SENTINEL Secure Channel Protocol Endpoint.

Implements:
1. Mutual authentication with X.509 certs validated against Intermediate CA.
2. Ephemeral ECDH (SECP256R1) key exchange with Perfect Forward Secrecy (PFS).
3. HKDF-SHA256 key derivation.
4. AES-256-GCM authenticated encryption.
5. Digital signatures with ECDSA P-256.
6. Replay protection (128-bit nonces, sliding-window cache) and timestamp freshness validation.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time
from typing import Dict, Optional, Set, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pki.ca import SentinelCA
from pki.hybrid_pqc import HybridPQCKeyExchange, PQC_BACKEND_AVAILABLE
from schema.models import EncryptedEnvelope, generate_nonce


class ReplayProtectionError(ValueError):
    """Raised when a message is replayed or out of freshness window."""
    pass


class AuthenticationError(ValueError):
    """Raised when certificate or signature verification fails."""
    pass


class SecureChannelEndpoint:
    """Represents a participating service endpoint on the SENTINEL control channel."""

    def __init__(
        self,
        service_id: str,
        private_key: ec.EllipticCurvePrivateKey,
        certificate: x509.Certificate,
        ca: SentinelCA,
        freshness_window_seconds: float = 30.0,
    ):
        self.service_id = service_id
        self.private_key = private_key
        self.certificate = certificate
        self.ca = ca
        self.freshness_window_seconds = freshness_window_seconds

        # Active established sessions: peer_id -> session_key (bytes, 32 bytes)
        self.active_sessions: Dict[str, bytes] = {}
        self.active_peer_certs: Dict[str, x509.Certificate] = {}

        # Ephemeral keypair for ongoing handshake
        self._ephemeral_private_key: Optional[ec.EllipticCurvePrivateKey] = None

        # Replay protection: cache of seen nonces (with timestamps for pruning)
        self._seen_nonces: Dict[str, float] = {}

    def initiate_handshake(self) -> Tuple[bytes, bytes]:
        """Step 1 (Initiator): Generate ephemeral ECDH keypair and return

        (own_certificate_pem, ephemeral_public_bytes).
        """
        self._ephemeral_private_key = ec.generate_private_key(ec.SECP256R1())
        eph_pub_bytes = self._ephemeral_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cert_pem = self.certificate.public_bytes(serialization.Encoding.PEM)
        return cert_pem, eph_pub_bytes

    def accept_handshake(
        self,
        peer_id: str,
        peer_cert_pem: bytes,
        peer_eph_pub_bytes: bytes,
    ) -> Tuple[bytes, bytes]:
        """Step 2 (Responder): Validate peer certificate, compute shared secret,

        generate responder ephemeral keypair, and derive session key.
        """
        peer_cert = x509.load_pem_x509_certificate(peer_cert_pem)
        if not self.ca.verify_cert_chain(peer_cert):
            raise AuthenticationError(f"Peer certificate for {peer_id} failed verification.")

        # Load peer ephemeral public key
        peer_eph_pub = serialization.load_der_public_key(peer_eph_pub_bytes)
        if not isinstance(peer_eph_pub, ec.EllipticCurvePublicKey):
            raise ValueError("Expected EllipticCurvePublicKey for ephemeral ECDH.")

        # Generate own ephemeral keypair
        own_eph_priv = ec.generate_private_key(ec.SECP256R1())
        shared_secret = own_eph_priv.exchange(ec.ECDH(), peer_eph_pub)

        # Derive 256-bit AES-GCM session key using HKDF
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"SENTINEL-PFS-V1",
            info=f"{self.service_id}:{peer_id}".encode("utf-8"),
        ).derive(shared_secret)

        self.active_sessions[peer_id] = session_key
        self.active_peer_certs[peer_id] = peer_cert

        own_eph_pub_bytes = own_eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        own_cert_pem = self.certificate.public_bytes(serialization.Encoding.PEM)
        return own_cert_pem, own_eph_pub_bytes

    def complete_handshake(
        self,
        peer_id: str,
        peer_cert_pem: bytes,
        peer_eph_pub_bytes: bytes,
    ):
        """Step 3 (Initiator): Validate responder certificate and derive symmetric session key."""
        if not self._ephemeral_private_key:
            raise RuntimeError("No active handshake initiated.")

        peer_cert = x509.load_pem_x509_certificate(peer_cert_pem)
        if not self.ca.verify_cert_chain(peer_cert):
            raise AuthenticationError(f"Peer certificate for {peer_id} failed verification.")

        peer_eph_pub = serialization.load_der_public_key(peer_eph_pub_bytes)
        if not isinstance(peer_eph_pub, ec.EllipticCurvePublicKey):
            raise ValueError("Expected EllipticCurvePublicKey for ephemeral ECDH.")

        shared_secret = self._ephemeral_private_key.exchange(ec.ECDH(), peer_eph_pub)

        # Derive 256-bit AES-GCM session key using HKDF
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"SENTINEL-PFS-V1",
            info=f"{peer_id}:{self.service_id}".encode("utf-8"),
        ).derive(shared_secret)

        self.active_sessions[peer_id] = session_key
        self.active_peer_certs[peer_id] = peer_cert
        self._ephemeral_private_key = None  # PFS: discard ephemeral private key

    def initiate_hybrid_handshake(self) -> Tuple[bytes, bytes, bytes]:
        """Step 1 (Hybrid Initiator): Generate ephemeral ECDH + ML-KEM-768 keypairs.

        Returns (own_certificate_pem, ephemeral_ecdh_pub_bytes, ml_kem_pub_bytes).
        """
        if not PQC_BACKEND_AVAILABLE:
            raise RuntimeError("pqcrypto ML-KEM-768 backend is required for hybrid handshake.")
        self._hybrid_engine = HybridPQCKeyExchange()
        eph_ecdh_bytes, ml_kem_pk_bytes = self._hybrid_engine.generate_keypair()
        cert_pem = self.certificate.public_bytes(serialization.Encoding.PEM)
        return cert_pem, eph_ecdh_bytes, ml_kem_pk_bytes

    def accept_hybrid_handshake(
        self,
        peer_id: str,
        peer_cert_pem: bytes,
        peer_ecdh_pub_bytes: bytes,
        peer_ml_kem_pub_bytes: bytes,
    ) -> Tuple[bytes, bytes, bytes]:
        """Step 2 (Hybrid Responder): Validate peer certificate, encapsulate ML-KEM,

        and derive post-quantum hybrid session key.
        Returns (own_certificate_pem, responder_ecdh_pub_bytes, ml_kem_ciphertext_bytes).
        """
        if not PQC_BACKEND_AVAILABLE:
            raise RuntimeError("pqcrypto ML-KEM-768 backend is required for hybrid handshake.")
        peer_cert = x509.load_pem_x509_certificate(peer_cert_pem)
        if not self.ca.verify_cert_chain(peer_cert):
            raise AuthenticationError(f"Peer certificate for {peer_id} failed verification.")

        resp_engine = HybridPQCKeyExchange()
        resp_ecdh_pub, ml_kem_ct, session_key = resp_engine.encapsulate(
            peer_ecdh_pub_bytes, peer_ml_kem_pub_bytes
        )
        self.active_sessions[peer_id] = session_key
        self.active_peer_certs[peer_id] = peer_cert

        own_cert_pem = self.certificate.public_bytes(serialization.Encoding.PEM)
        return own_cert_pem, resp_ecdh_pub, ml_kem_ct

    def complete_hybrid_handshake(
        self,
        peer_id: str,
        peer_cert_pem: bytes,
        peer_ecdh_pub_bytes: bytes,
        peer_ml_kem_ct_bytes: bytes,
    ):
        """Step 3 (Hybrid Initiator): Validate responder cert, decapsulate ML-KEM,

        and derive post-quantum hybrid session key.
        """
        if not hasattr(self, "_hybrid_engine") or self._hybrid_engine is None:
            raise RuntimeError("No active hybrid handshake initiated.")

        peer_cert = x509.load_pem_x509_certificate(peer_cert_pem)
        if not self.ca.verify_cert_chain(peer_cert):
            raise AuthenticationError(f"Peer certificate for {peer_id} failed verification.")

        session_key = self._hybrid_engine.decapsulate(peer_ecdh_pub_bytes, peer_ml_kem_ct_bytes)
        self.active_sessions[peer_id] = session_key
        self.active_peer_certs[peer_id] = peer_cert
        self._hybrid_engine = None  # PFS: discard ephemeral private state

    def encrypt_and_sign(
        self,
        recipient_id: str,
        payload: dict,
    ) -> EncryptedEnvelope:
        """Encrypt payload with AES-256-GCM and sign envelope headers with ECDSA."""
        if recipient_id not in self.active_sessions:
            raise KeyError(f"No active secure session established with {recipient_id}")

        session_key = self.active_sessions[recipient_id]
        raw_plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")

        # 96-bit AES-GCM IV/nonce
        iv = os.urandom(12)
        aesgcm = AESGCM(session_key)
        # Encrypt: ciphertext contains the 16-byte GCM tag appended at the end
        full_ciphertext = aesgcm.encrypt(iv, raw_plaintext, associated_data=None)
        actual_ciphertext = full_ciphertext[:-16]
        tag = full_ciphertext[-16:]

        nonce = generate_nonce()
        timestamp = time.time()
        key_id = f"aes-gcm-{session_key[:4].hex()}"

        # Sign canonical header fields + ciphertext + iv
        sig_data = (
            f"{self.service_id}:{recipient_id}:{nonce}:{timestamp}:"
            f"{base64.b64encode(iv).decode('ascii')}:"
            f"{base64.b64encode(actual_ciphertext).decode('ascii')}"
        ).encode("utf-8")

        signature_bytes = self.private_key.sign(
            sig_data,
            ec.ECDSA(hashes.SHA256())
        )

        # Store IV inside ciphertext bundle: iv (12 bytes) + actual_ciphertext
        wire_ciphertext = base64.b64encode(iv + actual_ciphertext).decode("ascii")

        return EncryptedEnvelope(
            version="1.0",
            sender_id=self.service_id,
            recipient_id=recipient_id,
            key_id=key_id,
            nonce=nonce,
            timestamp=timestamp,
            ciphertext=wire_ciphertext,
            tag=base64.b64encode(tag).decode("ascii"),
            signature=base64.b64encode(signature_bytes).decode("ascii"),
        )

    def verify_and_decrypt(
        self,
        envelope: EncryptedEnvelope,
    ) -> dict:
        """Validate envelope, check replay/freshness, verify signature, and decrypt payload."""
        now = time.time()

        # 1. Freshness Check
        if abs(now - envelope.timestamp) > self.freshness_window_seconds:
            raise ReplayProtectionError(
                f"Message timestamp {envelope.timestamp} is outside freshness window "
                f"({self.freshness_window_seconds}s, drift={abs(now - envelope.timestamp):.2f}s)"
            )

        # 2. Replay Cache Check
        self._prune_expired_nonces(now)
        if envelope.nonce in self._seen_nonces:
            raise ReplayProtectionError(f"Replay detected: nonce {envelope.nonce} already processed.")
        self._seen_nonces[envelope.nonce] = now

        # 3. Peer Certificate & Session Verification
        sender_id = envelope.sender_id
        if sender_id not in self.active_sessions or sender_id not in self.active_peer_certs:
            raise KeyError(f"No active secure session established with sender {sender_id}")

        peer_cert = self.active_peer_certs[sender_id]
        peer_pub_key = peer_cert.public_key()
        if not isinstance(peer_pub_key, ec.EllipticCurvePublicKey):
            raise AuthenticationError("Peer public key is not an EllipticCurvePublicKey.")

        # Decode ciphertext bundle
        raw_bundle = base64.b64decode(envelope.ciphertext)
        if len(raw_bundle) < 12:
            raise ValueError("Ciphertext bundle too short to contain IV.")
        iv = raw_bundle[:12]
        actual_ciphertext = raw_bundle[12:]

        # 4. Signature Verification
        sig_data = (
            f"{envelope.sender_id}:{envelope.recipient_id}:{envelope.nonce}:{envelope.timestamp}:"
            f"{base64.b64encode(iv).decode('ascii')}:"
            f"{base64.b64encode(actual_ciphertext).decode('ascii')}"
        ).encode("utf-8")

        raw_sig = base64.b64decode(envelope.signature)
        try:
            peer_pub_key.verify(raw_sig, sig_data, ec.ECDSA(hashes.SHA256()))
        except Exception as e:
            raise AuthenticationError(f"Digital signature verification failed: {e}")

        # 5. Authenticated Decryption (AES-256-GCM)
        session_key = self.active_sessions[sender_id]
        raw_tag = base64.b64decode(envelope.tag)
        aesgcm = AESGCM(session_key)

        try:
            plaintext = aesgcm.decrypt(iv, actual_ciphertext + raw_tag, associated_data=None)
        except Exception as e:
            raise AuthenticationError(f"Authenticated decryption failed (tag mismatch/tampered): {e}")

        return json.loads(plaintext.decode("utf-8"))

    def _prune_expired_nonces(self, current_time: float):
        """Remove nonces older than the freshness window."""
        cutoff = current_time - self.freshness_window_seconds
        expired = [n for n, ts in self._seen_nonces.items() if ts < cutoff]
        for n in expired:
            del self._seen_nonces[n]
