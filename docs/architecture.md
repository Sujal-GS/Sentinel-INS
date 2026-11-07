# SENTINEL System Architecture Specification

## 1. Executive Overview

**SENTINEL** (Self-Healing, Encrypted Network Threat Interception, Neutralization & Evasive Labyrinth) is an autonomous, closed-loop network security architecture that unifies:
1. **Deception Technology:** An adaptive honeynet ("Labyrinth") with synthetic web vulnerabilities (SQLi, XSS, CSRF, RFI) and seed-controlled deterministic mutation.
2. **Network Intrusion Detection & ML Classification:** Snort-compatible rule engine (Python emulation) augmented by a Gradient Boosting session classifier that scores attack stage and sophistication.
3. **Autonomous Response Orchestration:** A policy engine that dynamically injects and expires firewall rules (nftables/iptables/dry-run) and issues signed mutation commands.
4. **Cryptographic Control Plane:** A custom PKI hierarchy (Root CA + Intermediate CA) establishing mutually-authenticated, ephemeral ECDH session keys and AES-256-GCM encryption with replay protection, plus hybrid classical/post-quantum (NIST FIPS 203 ML-KEM-768 via `pqcrypto`) key exchange.

---

## 2. Component Detail & Operational Flow

```
[ External / Attacker Pool ]
          │
          │ HTTP / Inbound Probe (Port 8080)
          ▼
┌─────────────────────────────────────────────────────────────┐
│ 1. ADAPTIVE HONEYNET ("Labyrinth")                          │
│    • Synthetic surfaces: Login, Search, Comments, Doc Viewer│
│    • Emulated Vulnerabilities: SQLi, XSS, CSRF, RFI        │
│    • Deterministic Mutation Engine (Seed-driven)            │
│    • Structured JSON Session Logger                         │
└──────────────┬──────────────────────────────────────────────┘
               │
               │ Session Telemetry & Request Feeds
               ▼
┌─────────────────────────────────────────────────────────────┐
│ 2. ML + SNORT-COMPATIBLE IDS ENGINE ("Interception")        │
│    • Snort 3 Syntax Rule Engine (Python Emulation)          │
│    • Session Feature Aggregator (Entropy, Burst, Signatures)│
│    • Lightweight Gradient-Boosted Classifier                │
│    • Outputs: Verdict (Stage, Sophistication, Confidence)   │
└──────────────┬──────────────────────────────────────────────┘
               │
               │ Signed & Encrypted Verdict (Port 5001)
               │ [ECDSA Signature + Ephemeral ECDH AES-256-GCM]
               ▼
┌─────────────────────────────────────────────────────────────┐
│ 3. AUTONOMOUS RESPONSE ENGINE ("Neutralization")            │
│    • Cryptographic Message Validation (Nonce, Time, Sig)    │
│    • Dynamic Policy Engine: BLOCK / THROTTLE / REDIRECT     │
│    • Multi-Backend Firewall: nftables / iptables / dry-run  │
│    • TTL Auto-Expiration & Safelist Isolation               │
└──────────────┬──────────────────────────────────────────────┘
               │
               │ Signed MutateCmd(Seed, Surfaces)
               ▼
[ 1. Honeynet: Mutates endpoints, parameters, fake data & banners ]
```

---

## 3. Cryptographic Separation

The PKI control plane runs out-of-band across `control_net` (`172.28.3.0/24`). No management or verdict payload is transmitted unencrypted or unauthenticated. The compromise of any individual honeynet container surface cannot compromise the private keys of the Response Engine or Root/Intermediate CA.
Every inter-module message includes:
- Monotonic timestamp (checked against clock-drift window: $\pm 30\text{ seconds}$).
- Cryptographic 128-bit random nonce checked against an in-memory sliding-window replay filter.
- SHA-256 digest signed with sender's ECDSA P-256 key.
- AES-256-GCM authenticated ciphertext and 16-byte authentication tag.
