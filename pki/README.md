# SENTINEL PKI Control Channel Subsystem

**Lead Engineer:** Sujal G S  
**Course Unit:** Public-Key Cryptography, Key Management, and Authenticated Channels (INS CB2102-1)

---

## 1. Overview & Architecture

The SENTINEL PKI Control Channel is the cryptographic backbone of the system. It secures inter-subsystem control payloads (detection verdicts, firewall actions, and mutation commands) without sitting in the data path.

### Cryptographic Primitives Employed:
- **Asymmetric Signatures & Identity:** ECDSA over NIST P-256 (`SECP256R1`) curve with SHA-256 digests.
- **Key Hierarchy:** Self-signed Root CA issuing an Intermediate CA, which issues leaf service certificates (`ids.sentinel.local`, `response.sentinel.local`, `honeynet.sentinel.local`).
- **Key Agreement:** Ephemeral Elliptic Curve Diffie-Hellman (ECDH) on `SECP256R1`, providing Perfect Forward Secrecy (PFS).
- **Key Derivation:** HKDF-SHA256 (RFC 5869) expanding shared secrets with unique salt and service contexts.
- **Authenticated Symmetric Encryption:** AES-256-GCM (Galois/Counter Mode) with 96-bit unique IVs and 128-bit authentication tags.
- **Replay & Freshness Protection:** 128-bit cryptographic random nonces with sliding-window cache, and $\pm 30\text{s}$ timestamp freshness window.
- **Stretch Feature (Post-Quantum):** Hybrid Classical ECDH + NIST FIPS 203 ML-KEM (Kyber-768 via `liboqs`).

---

## 2. Running Standalone Demo & Tests

```bash
# Run standalone PKI demo
python pki/demo_pki.py

# Run comprehensive PKI tests (including negative security tests)
pytest tests/test_pki.py -v
```
