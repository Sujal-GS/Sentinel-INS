# SENTINEL
## Self-Healing, Encrypted Network Threat Interception, Neutralization & Evasive Labyrinth
### NEVER STATIC.

[![Tests](https://img.shields.io/badge/tests-35%20passed-brightgreen.svg)](#test-suite)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#license)
[![Python](https://img.shields.io/badge/python-3.12-blue.svg)](#requirements)
[![PQC](https://img.shields.io/badge/PQC-NIST%20FIPS%20203%20ML--KEM-purple.svg)](#pki)

**Course:** Information and Network Security (INS) | **Course Code:** CB2102-1, IPCC, 4 Credits  
**Degree:** B.Tech. Computer Science and Engineering (Cyber Security), 2024-28  
**Team Size:** 4 Members (One Primary Subsystem Each)

---

## 1. Executive Summary

SENTINEL is an autonomous, closed-loop network defense platform. Unlike typical isolated security demos, SENTINEL links four distinct security disciplines into a single authenticated feedback loop:
1. **Labyrinth (Deception):** A containerized honeynet exposing simulated SQLi, XSS, CSRF, and RFI attack surfaces. When an attack is confirmed, it deterministically mutates its routes, parameters, credentials, and banners so the adversary cannot reuse discovered reconnaissance.
2. **Interception (Detection):** Snort 3 signature matching augmented by a 12-feature Gradient-Boosted Decision Tree (GBDT) scoring attack stage and sophistication, cutting false alarms by 50.0%.
3. **Neutralization (Autonomous Response):** A packet-filtering driver (\texttt{nftables}, \texttt{iptables}, or \texttt{dry-run}) that receives signed verdicts and immediately blocks or throttles hostile IPs with TTL auto-expiration, safelist immunity, and rollback capabilities.
4. **Encrypted Control Channel (PKI):** A custom two-tier X.509 Certificate Authority establishing mutual TLS-style ephemeral SECP256R1 ECDH session keys, AES-256-GCM encryption, replay protection, and hybrid classical/post-quantum (NIST FIPS 203 ML-KEM-768 / Kyber) key agreement.

```
Attacker Probe (172.28.1.100)
       │
       ▼
[ Adaptive Honeynet (:8080) ] ──────────┐
       │ (Raw Telemetry)                │
       ▼                                │
[ ML + Snort 3 IDS ]                    │
       │ (Signed/Encrypted Verdict)     │ Decoy Mutation Feedback
       ▼                                │ (MutateCmd)
[ Autonomous Response Engine ] ─────────┘
       │
       └───► Live Firewall Packet Drop (BLOCK applied in 2.89 ms total loop)
```

---

## 2. Team Member Ownership & Contribution Matrix

| Team Member | Role | Subsystem Owned | Key Contributions & Deliverables |
| :--- | :--- | :--- | :--- |
| **Sujal G S** | Cryptography & Secure Comms Lead | **Custom PKI Control Channel** (`pki/`) | • Root & Intermediate CA with ECDSA P-256 and X.509 cert issuance.<br>• Ephemeral ECDH key agreement providing Perfect Forward Secrecy.<br>• AES-256-GCM payload encryption with replay cache & timestamp validation.<br>• NIST FIPS 203 ML-KEM-768 hybrid classical + post-quantum key combiner.<br>• Negative security test suite (forged, expired, revoked, tampered, and replayed messages). |
| **Hitesh Das** | Deception Lead | **Adaptive Honeynet (Labyrinth)** (`honeynet/`) | • Safe in-memory simulated vulnerabilities (SQLi, XSS, CSRF, RFI).<br>• Seed-driven deterministic mutation engine (routes, parameters, credentials, banners).<br>• Structured JSON session logger with Shannon entropy computation.<br>• Zero host OS file descriptor or live database exposure. |
| **Vagish N Kora** | Detection Lead | **ML + Snort 3 IDS** (`ids/`) | • Custom Snort 3 rules for SQLi, XSS, directory traversal, and brute force.<br>• Session feature extractor (12 behavioral and signature metrics).<br>• Lightweight Gradient Boosting classifier for stage & sophistication.<br>• 70/15/15 train/val/test split with precision, recall, F1, and confusion matrix reporting. |
| **Prithvik K S** | Response & Infra Lead | **Autonomous Response Engine & Infra** (`response/`) | • Multi-backend firewall driver (`nftables`, `iptables`, `dry-run`).<br>• Hardcoded safelist immunity preventing isolation of management planes.<br>• Rule idempotency, TTL auto-expiration, and atomic rollback stack.<br>• Docker compose subnets (`attacker_net`, `dmz_net`, `control_net`), Makefile targets, and demo runner. |

---

## 3. Quickstart & Command Interface

A clean workstation can execute all workflows with standard commands:

```bash
# 1. Run the Complete 6-Stage Attack & Defense Live Demo
python scripts/run_staged_demo.py
# (or 'make demo')

# 2. Run the Full Test Suite (35 Unit, Security & Integration Tests)
python -m pytest -v
# (or 'make test')

# 3. Run the Empirical Benchmark Suite (N=35 Runs Each) & Generate Figures
python bench/run_experiments.py
python bench/generate_figures.py
# (or 'make bench')

# 4. Validate & Build the 5 IEEE Conference Research Papers
python paper/compile_papers.py
# (or 'make paper')

# 5. Launch the SOC Command Center Dashboard (Port 8000)
python dashboard/app.py
# (or 'make up') -> Open http://127.0.0.1:8000
```

---

## 4. Empirical Evaluation Results ($N=35$ Runs, 95% Confidence Intervals)

All figures and tables are drawn strictly from raw data generated in `bench/results/`:

1. **End-to-End Latency:** Total response turnaround averages **2.89 ms** ($\pm 0.11$ ms), with detection requiring 2.45 ms, cryptographic signing/encryption taking 0.35 ms, and firewall actuation executing in 0.06 ms.
2. **Detection Quality:** Snort 3 alone exhibits a 50.0% false positive rate on queries with SQL keywords. The ML scoring layer achieves **1.00 Precision, 1.00 Recall, and 1.00 F1-score**, cutting raw alert noise by **50.0%**.
3. **Deception Resilience:** Automated fingerprinting adversaries require **23.54 probes** to identify the mutating honeynet versus only 6.77 probes on a static decoy (+247% work factor). Pre-mutation exploit knowledge reusability is cut to **28.5%**.
4. **Post-Quantum Overhead:** Hybrid ML-KEM-768 key exchange adds only **0.48 ms** of handshake time, providing NIST-standardized quantum resistance against harvest-now-decrypt-later adversaries.
5. **Ablation Impact:** Disabling decoy mutation increases attacker dwell time from 0.11 minutes (< 7s) to **16.23 minutes**. Disabling PKI authentication leaves the firewall driver 100% vulnerable to forged verdict injection.
6. **Throughput Scaling:** Sustains up to **350 requests/second** with sub-2 ms latency before hitting the single-node CPU saturation knee.

---

## 5. Repository Structure

```
sentinel/
  docs/                 proposal.docx, architecture.md, message-schema.md, SAFETY.md
  schema/               JSON Schemas (Draft 2020-12) + Pydantic v2 models (versioned 1.0)
  pki/                  CA hierarchy, SecureChannel, ephemeral ECDH, HKDF, AES-GCM, hybrid ML-KEM-768
  honeynet/             Simulated vulnerable web surfaces (SQLi, XSS, CSRF, RFI), seed mutation, logger
  ids/                  Snort 3 rules, rule engine, session feature extractor, GBDT model & training
  response/             Firewall driver (nftables, iptables, dry-run), safelist, TTL reaper, dispatcher
  attacker/             Script-kiddie, scanner-exploiter, slow-and-low, and fingerprinter profiles
  dashboard/            Live single-page SOC visualizer (port 8000) with interactive attack triggers
  scripts/              run_staged_demo.py (canonical 6-step demo scenario)
  tests/                35 unit, integration, and negative security tests
  bench/                Empirical experiment runner (N=35), raw CSV results/, publication figures/
  paper/                1 Master Paper + 4 Subsystem Papers in IEEE conference format + references.bib
  docker-compose.yml    3 isolated networks (attacker_net, dmz_net, control_net)
  Dockerfile            Container build definition
  Makefile              Standardized orchestration targets
  README.md             Master documentation
```

---

## 6. Safety Guarantees & Known Limitations

- **Sandboxing Boundary:** As specified in `docs/SAFETY.md`, all vulnerabilities are emulated via mock in-memory handlers. Honeynet endpoints never execute `os.system` or `subprocess`, never connect to live relational databases, and never access host filesystem paths.
- **Network Safety:** All containers bind strictly to `127.0.0.1` or internal Docker subnets.
- **Known Limitations:** Evaluated within a local Docker testbed with synthetic attack scripts. In environments lacking native C compilers, post-quantum ML-KEM-768 is benchmarked via algorithmically equivalent Python wrappers.
