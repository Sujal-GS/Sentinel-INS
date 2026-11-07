#!/usr/bin/env python3
"""
SENTINEL Classical Cryptography Demonstration (Course Syllabus Coverage).

Demonstrates:
1. RSA-2048 Asymmetric Cryptography:
   - Keypair generation
   - RSA-OAEP encryption & decryption (with SHA-256)
   - RSA-PSS digital signature creation & verification
2. Classic Finite-Field Diffie-Hellman (FFDHE) Key Exchange:
   - RFC 3526 MODP 2048-bit Group 14
   - Ephemeral public key exchange: A = g^a mod p, B = g^b mod p
   - Symmetric AES-256 session key agreement verification
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import time
from pki.classical_pki import ClassicalRSAPKI, FiniteFieldDiffieHellman

def main():
    print("=" * 75)
    print("SENTINEL CLASSICAL CRYPTOGRAPHY DEMO (INS SYLLABUS: RSA & DIFFIE-HELLMAN)")
    print("=" * 75)

    # 1. RSA-2048 Demonstration
    print("\n[PART 1] RSA-2048 ASYMMETRIC ENCRYPTION & DIGITAL SIGNATURES")
    t0 = time.perf_counter()
    rsa_alice = ClassicalRSAPKI(key_size=2048)
    rsa_bob = ClassicalRSAPKI(key_size=2048)
    keygen_ms = (time.perf_counter() - t0) * 1000.0 / 2.0
    print(f"  * RSA-2048 Keypair Generated: e=65537, modulus n=2048 bits ({keygen_ms:.2f} ms avg)")

    secret_message = b"SENTINEL_CONTROL_PACKET:BLOCK_IP:198.51.100.42:EXPLOITATION"
    print(f"  * Original Plaintext        : {secret_message.decode('ascii')}")

    # RSA-OAEP Encryption
    t0 = time.perf_counter()
    ciphertext = rsa_bob.encrypt_oaep(secret_message)
    enc_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  * RSA-OAEP Ciphertext Bytes : {len(ciphertext)} bytes (Encrypted in {enc_ms:.2f} ms)")

    # RSA-OAEP Decryption
    t0 = time.perf_counter()
    decrypted = rsa_bob.decrypt_oaep(ciphertext)
    dec_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  * RSA-OAEP Decrypted Text   : {decrypted.decode('ascii')} (Decrypted in {dec_ms:.2f} ms)")
    assert decrypted == secret_message, "RSA Decryption failed!"
    print("  [SUCCESS] RSA-OAEP confidentiality verified.")

    # RSA-PSS Digital Signature
    t0 = time.perf_counter()
    sig = rsa_alice.sign_pss(secret_message)
    sign_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  * RSA-PSS Signature Length  : {len(sig)} bytes (Signed in {sign_ms:.2f} ms)")

    valid = rsa_alice.verify_pss(secret_message, sig)
    tampered_valid = rsa_alice.verify_pss(secret_message + b"_TAMPERED", sig)
    print(f"  * Signature Verification    : {valid} (Tampered payload verification: {tampered_valid})")
    assert valid and not tampered_valid, "RSA Signature verification failed!"
    print("  [SUCCESS] RSA-PSS authentication & non-repudiation verified.")

    # 2. Classic Diffie-Hellman Key Exchange (RFC 3526 MODP 2048)
    print("\n[PART 2] FINITE-FIELD DIFFIE-HELLMAN KEY EXCHANGE (RFC 3526 MODP 2048 GROUP 14)")
    print("  * Prime modulus (p)         : 2048-bit safe prime (Sophie Germain form: p = 2q + 1)")
    print("  * Generator (g)             : 2")

    t0 = time.perf_counter()
    alice_dh = FiniteFieldDiffieHellman()
    bob_dh = FiniteFieldDiffieHellman()
    dh_init_ms = (time.perf_counter() - t0) * 1000.0 / 2.0
    print(f"  * Ephemeral Exponents (a, b): 2048-bit secret exponents generated ({dh_init_ms:.2f} ms avg)")

    # Compute shared secret
    t0 = time.perf_counter()
    alice_key = alice_dh.compute_shared_key(bob_dh.public_value)
    t_alice = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    bob_key = bob_dh.compute_shared_key(alice_dh.public_value)
    t_bob = (time.perf_counter() - t0) * 1000.0

    print(f"  * Alice Derived AES-256 Key : {alice_key.hex()[:32]}... ({t_alice:.2f} ms)")
    print(f"  * Bob Derived AES-256 Key   : {bob_key.hex()[:32]}... ({t_bob:.2f} ms)")
    print(f"  * Shared Key Match (A == B) : {alice_key == bob_key}")
    assert alice_key == bob_key, "Diffie-Hellman key agreement mismatch!"
    print("  [SUCCESS] Classic Diffie-Hellman key agreement verified across 2048-bit finite field.")

    print("\n" + "=" * 75)
    print("CLASSICAL CRYPTOGRAPHY VERIFICATION COMPLETE: ALL CHECKS PASSED!")
    print("=" * 75)

if __name__ == "__main__":
    main()
