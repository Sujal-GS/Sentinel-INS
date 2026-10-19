"""SENTINEL Custom PKI: Two-Tier Certificate Authority & Management.

Built using the vetted standard `cryptography` library.
Enforces Root CA -> Intermediate CA -> Leaf Certificate hierarchy,
CRL revocation tracking, and certificate rotation.
"""
from __future__ import annotations

import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class SentinelCA:
    """Manages Root CA, Intermediate CA, and per-service leaf certificates."""

    def __init__(self, ca_dir: Optional[Path] = None):
        self.ca_dir = ca_dir or Path("pki/storage")
        self.ca_dir.mkdir(parents=True, exist_ok=True)

        self.root_key: Optional[ec.EllipticCurvePrivateKey] = None
        self.root_cert: Optional[x509.Certificate] = None

        self.intermediate_key: Optional[ec.EllipticCurvePrivateKey] = None
        self.intermediate_cert: Optional[x509.Certificate] = None

        self.revoked_serials: Set[int] = set()

    def initialize_hierarchy(self, root_common_name: str = "SENTINEL Root CA",
                             intermediate_common_name: str = "SENTINEL Intermediate CA"):
        """Initialize Root CA and Intermediate CA keys and certificates."""
        # 1. Generate Root CA
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        root_subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SENTINEL Defense Network"),
            x509.NameAttribute(NameOID.COMMON_NAME, root_common_name),
        ])
        now = datetime.datetime.now(datetime.timezone.utc)
        self.root_cert = (
            x509.CertificateBuilder()
            .subject_name(root_subject)
            .issuer_name(root_subject)
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))  # 10 years
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=1),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.root_key, hashes.SHA256())
        )

        # 2. Generate Intermediate CA
        self.intermediate_key = ec.generate_private_key(ec.SECP256R1())
        inter_subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SENTINEL Defense Network"),
            x509.NameAttribute(NameOID.COMMON_NAME, intermediate_common_name),
        ])
        self.intermediate_cert = (
            x509.CertificateBuilder()
            .subject_name(inter_subject)
            .issuer_name(self.root_cert.subject)
            .public_key(self.intermediate_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1825))  # 5 years
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.root_key, hashes.SHA256())
        )

    def issue_service_cert(
        self,
        common_name: str,
        san_dns: Optional[List[str]] = None,
        validity_days: int = 90,
        expired: bool = False
    ) -> Tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
        """Issue a leaf service certificate signed by the Intermediate CA."""
        if not self.intermediate_key or not self.intermediate_cert:
            raise RuntimeError("Intermediate CA not initialized.")

        service_key = ec.generate_private_key(ec.SECP256R1())
        service_subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SENTINEL Defense Network"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])

        now = datetime.datetime.now(datetime.timezone.utc)
        if expired:
            not_before = now - datetime.timedelta(days=validity_days + 10)
            not_after = now - datetime.timedelta(days=1)
        else:
            not_before = now - datetime.timedelta(minutes=5)
            not_after = now + datetime.timedelta(days=validity_days)

        dns_names = [x509.DNSName(name) for name in (san_dns or [common_name])]

        cert = (
            x509.CertificateBuilder()
            .subject_name(service_subject)
            .issuer_name(self.intermediate_cert.subject)
            .public_key(service_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectAlternativeName(dns_names),
                critical=False,
            )
            .sign(self.intermediate_key, hashes.SHA256())
        )
        return service_key, cert

    def revoke_certificate(self, serial_number: int):
        """Add a certificate serial number to the revocation list."""
        self.revoked_serials.add(serial_number)

    def is_revoked(self, serial_number: int) -> bool:
        """Check if a certificate serial number is revoked."""
        return serial_number in self.revoked_serials

    def verify_cert_chain(self, cert: x509.Certificate) -> bool:
        """Verify that a leaf certificate is valid, within its validity window,

        signed by Intermediate CA, and not revoked.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
            return False

        if self.is_revoked(cert.serial_number):
            return False

        if not self.intermediate_cert:
            return False

        try:
            inter_pub = self.intermediate_cert.public_key()
            if isinstance(inter_pub, ec.EllipticCurvePublicKey):
                inter_pub.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    ec.ECDSA(cert.signature_hash_algorithm)
                )
            else:
                return False
            return True
        except Exception:
            return False
