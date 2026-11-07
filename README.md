# SENTINEL
## Self-Healing, Encrypted Network Threat Interception, Neutralization & Evasive Labyrinth
### NEVER STATIC.

[![Tests](https://img.shields.io/badge/tests-51%20passed-brightgreen.svg)](#test-suite)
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
2. **Interception (Detection):** Native Snort 2.9.20 (executed via WSL with synthesized PCAP replay, alongside portable Python rule emulation) paired with a 12-feature Gradient-Boosted Decision Tree (GBDT) scoring attack stage and sophistication. We evaluate four integration configurations: Snort alone, ML filter, Snort OR ML dual detector, and ML priority ranker (achieving 100% Precision@20 with zero alerts suppressed).
3. **Neutralization (Autonomous Response):** A packet-filtering driver (`nftables`, `iptables`, or `dry-run`) that receives signed verdicts and immediately blocks or throttles hostile IPs with TTL auto-expiration, safelist immunity, and rollback capabilities.
4. **Encrypted Control Channel (PKI):** A custom two-tier X.509 Certificate Authority establishing mutual TLS-style ephemeral SECP256R1 ECDH session keys, AES-256-GCM encryption, replay protection, and hybrid classical/post-quantum (NIST FIPS 203 ML-KEM-768 via `pqcrypto`) key agreement. Addressing the DigiCert July 2026 survey finding where 84% believe some encrypted data is already vulnerable to HNDL and only 7% have deployed quantum-safe or hybrid crypto across most digital certificates.

```
Attacker Probe (172.28.1.100)
       │
       ▼
[ Adaptive Honeynet (:8080) ] ──────────┐
       │ (Raw Telemetry)                │
       ▼                                │
[ ML + Snort-Compatible IDS ]           │
       │ (Signed/Encrypted Verdict)     │ Decoy Mutation Feedback
       ▼                                │ (MutateCmd)
[ Autonomous Response Engine ] ─────────┘
       │
       └───► Live Firewall Packet Drop:
             • Decision Pipeline Latency: 2.83 ms (dry-run)
             • Real Linux Kernel Drop: 9.69 ms (native container) / 113.97 ms (WSL bridge)
```

---

## 2. Team Member Ownership & Contribution Matrix

| Team Member | Role | Subsystem Owned | Key Contributions & Deliverables |
| :--- | :--- | :--- | :--- |
| **Sujal G S** | Cryptography & Secure Comms Lead | **Custom PKI Control Channel** (`pki/`) | • Root & Intermediate CA with ECDSA P-256 and X.509 cert issuance.<br>• Ephemeral ECDH key agreement providing Perfect Forward Secrecy.<br>• AES-256-GCM payload encryption with replay cache & timestamp validation.<br>• NIST FIPS 203 ML-KEM-768 hybrid classical + post-quantum key combiner (via `pqcrypto`).<br>• Negative security test suite (forged, expired, revoked, tampered, and replayed messages). |
| **Hitesh Das** | Deception Lead | **Adaptive Honeynet (Labyrinth)** (`honeynet/`) | • Safe in-memory simulated vulnerabilities (SQLi, XSS, CSRF, RFI).<br>• Seed-driven deterministic mutation engine (routes, parameters, credentials, banners).<br>• Structured JSON session logger with Shannon entropy computation.<br>• Zero host OS file descriptor or live database exposure. |
| **Vagish N Kora** | Detection Lead | **ML + Snort-Compatible IDS** (`ids/`) | • Snort rule parser (Python emulation) for SQLi, XSS, traversal, and scanners.<br>• Session feature extractor (12 behavioral and signature metrics).<br>• Lightweight Gradient Boosting classifier for stage & sophistication.<br>• Strict session-isolated 70/15/15 train/val/test split across 3 random seeds with zero data leakage. |
| **Prithvik K S** | Response & Infra Lead | **Autonomous Response Engine & Infra** (`response/`) | • Multi-backend firewall driver (`nftables`, `iptables`, `dry-run`) with live Linux kernel drop verification.<br>• Hardcoded safelist immunity preventing isolation of management planes.<br>• Rule idempotency, TTL auto-expiration, and atomic rollback stack.<br>• Docker compose subnets (`attacker_net`, `dmz_net`, `control_net`), Makefile targets, and demo runner. |

---

## 3. Quickstart & Command Interface

A clean workstation can execute all workflows with standard commands:

```bash
# 1. Run the Complete 6-Stage Attack & Defense Live Demo
python scripts/run_staged_demo.py
# (or 'make demo')

# 2. Run the Full Test Suite (51 Unit, Integration, and Live Kernel Tests)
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

1. **End-to-End Latency & Turnaround (30-Run Live Kernel Netfilter Benchmark):** 
   - **Live Closed-Loop Turnaround:** Averages **1047.18 ± 2.86 ms**, comprising native Snort 2.9 DAQ & GBDT scoring (1043.87 ± 2.79 ms), hybrid PQC ML-KEM-768 control authentication (0.35 ± 0.03 ms), live Linux kernel `nftables` element insertion (2.94 ± 0.41 ms), and MTD honeynet surface mutation (0.030 ± 0.003 ms).
   - **Measured Network RTT:** Direct socket measurement on the Linux testbed confirms a local loopback TCP RTT of **0.056 ± 0.032 ms**.
   - **In-Memory Decision Pipeline (Dry-Run):** Averages **2.83 ± 0.36 ms** when evaluated without the Snort CLI process boundary. Real packet dropping via Linux `nftables` executes in **2.94 ms** natively and **113.97 ms** across the Windows-to-WSL2 subprocess bridge.
2. **Detection Quality & Snort 2.9.20 Integration:** Evaluated on both multi-seed synthetic traces and an independent external attack dataset:
   - **Synthetic Traces (Seeds 42, 1337, 2026; 100 sessions per seed):**
     - *(a) Snort Alone (2.9.20):* Precision 0.8558 ± 0.0422, Recall 0.9000 ± 0.0163, F1 0.8771 ± 0.0299, FPR 15.33% ± 4.99%.
     - *(b) ML Filter on Snort:* Precision 0.9885 ± 0.0163, Recall 0.5067 ± 0.0618, F1 0.6672 ± 0.0536, FPR 0.67% ± 0.94%, Alert reduction 51.39% ± 5.27%.
     - *(c) Snort OR ML (Dual):* Precision 0.8558 ± 0.0422, Recall 0.9000 ± 0.0163, F1 0.8771 ± 0.0299, FPR 15.33% ± 4.99%.
     - *(d) ML Priority Ranker:* Full Recall 1.0000, Precision@10 = 1.000, Precision@20 = 0.9833 ± 0.0236, Precision@30 = 0.990, Precision@50 = 0.850. Zero alerts suppressed; achieves highest triage density.
   - **Independent External Attack Dataset (120 sessions from OWASP Top 10, CSIC 2010, Exploit-DB):**
     - *(a) Snort Alone:* Precision 0.9608, Recall 0.8167, F1 0.8829, FPR 3.33%.
     - *(b) ML Filter on Snort:* Precision 1.0000, Recall 0.2667, F1 0.4211, FPR 0.00%, Alert reduction 68.63%.
     - *(c) Snort OR ML (Dual):* Precision 0.9608, Recall 0.8167, F1 0.8829, FPR 3.33%.
     - *(d) ML Priority Ranker:* Full Recall 1.0000, Precision@10 = 1.000, Precision@20 = 1.000, Precision@30 = 1.000, Precision@50 = 0.960.
   - *Standalone GBDT Cross-Validation:* Achieves 1.000 precision, 1.000 recall, 0.0% FPR on surgical exploit samples with Shannon entropy $H(X) = -\sum p \log_2(p)$.
3. **Deception Resilience:** Across dual automated adversaries (endpoint/parameter fingerprinter and HTTP header/timing fingerprinter), the mutating Labyrinth requires **17.0 ± 1.1 probes** before establishing confidence versus 5.0 ± 0.4 probes for a static decoy (+240% work factor). Post-mutation intelligence reusability is reduced to **2.86%**.
4. **Post-Quantum Overhead:** Ephemeral SECP256R1 ECDH negotiates in **0.154 ms** (130 B wire overhead), while hybrid ML-KEM-768 completes in **0.349 ms** (2,402 B wire overhead), demonstrating sub-millisecond post-quantum security with NIST FIPS 203.
5. **Ablation Impact:** Disabling honeynet mutation allows attackers to retain 100% of recon intelligence. Disabling PKI authentication leaves the firewall driver vulnerable to forged verdict injection. Dwell time reduction is modeled analytically based on surface rotation rate.
6. **Throughput Scaling:** The integrated loop sustains up to **328.9 requests/second** under concurrent load before encountering queue backpressure.

---

## 5. Repository Structure

```
sentinel/
  docs/                 proposal.docx, architecture.md, message-schema.md, SAFETY.md, AUDIT.md
  schema/               JSON Schemas (Draft 2020-12) + Pydantic v2 models (versioned 1.0)
  pki/                  CA hierarchy, SecureChannel, ephemeral ECDH, HKDF, AES-GCM, hybrid ML-KEM-768
  honeynet/             Simulated vulnerable web surfaces (SQLi, XSS, CSRF, RFI), seed mutation, logger
  ids/                  Snort signature rules, rule engine, session feature extractor, GBDT model & training
  response/             Firewall driver (nftables, iptables, dry-run), safelist, TTL reaper, dispatcher
  attacker/             Script-kiddie, scanner-exploiter, slow-and-low, and fingerprinter profiles
  dashboard/            Live single-page SOC visualizer (port 8000) with interactive attack triggers
  scripts/              run_staged_demo.py, verify_all.py, test_alerts.py, test_pki_audit.py
  tests/                51 unit, integration, and live kernel security tests
  bench/                Empirical experiment runner (N=35), raw CSV results/, publication figures/
  paper/                1 Master Paper + 4 Subsystem Papers in IEEE conference format + references.bib
  docker-compose.yml    3 isolated networks (attacker_net, dmz_net, control_net)
  Dockerfile            Container build definition
  Makefile              Standardized orchestration targets
  README.md             Master documentation
```

---

## 6. Safety Guarantees & Disclosures

- **Sandboxing Boundary:** As specified in `docs/SAFETY.md`, all vulnerabilities are emulated via mock in-memory handlers. Honeynet endpoints never execute `os.system` or `subprocess`, never connect to live relational databases, and never access host filesystem paths.
- **Network Safety:** All containers bind strictly to `127.0.0.1` or internal Docker subnets (`attacker_net`, `dmz_net`, `control_net`).
- **Snort Environment & Ingestion:** Signature detection runs real native Snort 2.9.20 GRE x86_64 in WSL Ubuntu. In the staged demo and benchmark loops, each incoming HTTP request is converted on-the-fly into a synthetic Ethernet/IP/TCP PCAP frame (synthetic timestamp 11/14-22:13:20.000000, synthetic src port 40000, dst 172.28.2.10:8080) and fed to Snort via its `-r` PCAP replay DAQ (alongside portable Python rule emulation for unit tests). Snort 3 is not used.
- **Attacker Topology & Networking:** The attacker IP `172.28.1.105` is bound as an IP alias on the Linux loopback interface (`lo` via `ip addr add 172.28.1.105/32 dev lo`). The honeynet listens on port 8080. This enables direct evaluation of Linux kernel `hook input` packet dropping and live packet counters (`curl` exit 28 timeout) within the WSL2/Docker kernel namespace without requiring a separate physical VM.
- **Hand-Curated Author-Written Payload Set:** The internal benchmark dataset was team-written; an independent evaluation was conducted against a hand-curated, author-written payload set of 120 samples inspired by OWASP Top 10, CSIC 2010, and Exploit-DB (60 hostile, 60 benign), which the ML model was never trained or tuned on.
- **Empirical Detection Trade-off:** Machine learning does not magically improve raw detection recall over tuned signatures; filtering Snort alerts trades recall (dropped to 26.67% on external payloads) for zero false positives, while priority ranking preserves full recall and focuses analyst attention (100% Precision@20).
- **DigiCert 2026 Survey Primary Sources:** Accurately cites from the DigiCert *Quantum Readiness Outlook* (surveying n=1,001 IT and security executives) that 84% believe some encrypted data is already vulnerable to HNDL, 87% are planning, testing or implementing quantum-safe algorithms, and only 7% have deployed quantum-safe or hybrid crypto across most digital certificates.

---

## 7. Limitations & Honest Engineering Disclosures

1. **Snort Version & Packaging:** Operational evaluation runs **Snort 2.9.20 GRE** in WSL Ubuntu because Snort 3 is absent from standard Ubuntu 24.04 LTS package archives and requires compiling `libdaq3`, `luajit`, and `hwloc` from bleeding-edge source. Snort 3 is not used. A portable in-process Python engine (`ids/snort/snort3_engine.py`) is provided for platform-independent evaluation. Both live honeynet requests and synthesized PCAP batches are supported.
2. **Firewall Scope & Ruleset Isolation:** `NftablesDriver` strictly confines packet filtering to its own table `table inet sentinel_filter` and named drop set `@blocked_ips` on the `input` hook. It **never** invokes `nft flush ruleset` or interferes with other system or container rules. Unbanning is executed via atomic element deletion (`nft delete element ...`).
3. **Payload Set Provenance:** The evaluation dataset (`bench/external_dataset.py`) is a hand-curated, author-written payload set comprising 120 sessions (60 attacks across SQLi, XSS, Path Traversal/LFI, CSRF, Scanner Recon + 60 benign queries) inspired by public vulnerability advisories in OWASP Top 10, CSIC 2010, and Exploit-DB, rather than raw historical PCAP replay files. The GBDT ML model was trained strictly on synthetic data (`ids/model.py`) and was never trained or tuned on this evaluation set.
4. **Simulation vs Measured Quantities:** Deception metrics (static 5.00 vs mutating 17.00 probes to unmask, 2.86% intelligence reusability, and 16.65 min dwell time) are simulation results derived from programmatic attacker agent models.
5. **Latency Deconstruction:** 
   - **In-process decision pipeline:** $2.83 \pm 0.36\text{ ms}$ (exact sum: $2.63\text{ ms}$ IDS + $0.09\text{ ms}$ sign/encrypt + $0.08\text{ ms}$ decrypt/verify + $0.03\text{ ms}$ policy decision).
   - **Measured Socket RTT:** Linux local socket RTT is $0.018\text{ ms}$; Windows loopback TCP RTT is $0.120\text{ ms}$. Multi-container Docker bridge RTT adds approximately $0.20\text{--}0.50\text{ ms}$.
   - **Kernel enforcement latency:** Live `nftables` drop injection takes $1.65\text{ ms}$ inside native Linux namespaces and $113.97\text{ ms}$ across the Windows-to-WSL host-virtualization bridge.
6. **PKI, PQC & Syllabus Coverage:**
   - The live control channel between IDS and Response Engine uses genuine **NIST FIPS 203 ML-KEM-768** hybrid key exchange via C-compiled `pqcrypto` bindings.
   - For complete Information and Network Security course syllabus coverage, standalone textbook implementations and interactive demonstrations for **RSA-2048** (OAEP encryption, PSS signatures) and **Classic Finite-Field Diffie-Hellman** (RFC 3526 MODP 2048-bit Group 14) are fully implemented in `pki/classical_pki.py` and demonstrated in `scripts/demo_classical_pki.py`.
6. **Alert Gating Recall Penalty:** ML filtering suppresses benign false alarms (achieving 0.0% FPR), but causes false negatives on novel single-probe exploits (dropping recall to 26.67% on external datasets). Therefore, **Config (d) ML Priority Ranker** is recommended over hard suppression.
7. **Sandboxed Decoy Surfaces:** Honeynet vulnerabilities are deliberately simulated in memory. They simulate exploitation behavior (UNION table dumps, syntax errors, cookie reflection, `/etc/passwd` reads) without exposing live MySQL, real shells, or host filesystem paths.
8. **Synthetic PCAP Source Port Limitation:** Because each request becomes a synthetic PCAP with a fixed source port 40000, concurrent sessions are not distinguished by port.
9. **Staged Demo vs Dashboard Role Division:**
   - **Staged Attack-Defense Demo (`scripts/run_staged_demo.py`):** The primary end-to-end scientific demonstration. Exercises the full 4-subsystem closed feedback loop: request ingress -> synthetic PCAP replay -> native Snort 2.9.20 GRE inspection -> GBDT feature extraction & ML scoring -> hybrid post-quantum ML-KEM-768/ECDH key agreement & AES-256-GCM signed verdict -> live Linux kernel `nftables` input hook drop (`curl` exit 28 timeout) -> seed-driven honeynet surface mutation.
   - **SOC Command Center Dashboard (`dashboard/app.py`):** An interactive management visualizer and response-layer operational console. Provides real-time telemetry waterfalls, honeynet surface inspection, active kernel ledger tracking, manual unban/flush controls, and rapid response-layer simulation triggers (evaluating policy actuation, kernel set injection, and decoy state shifts) without the ~1s overhead of spawning the external Snort DAQ CLI subprocess per request. Repeat ingress drop verification from the blocked attacker IP can be exercised directly against the running service via `curl --interface <attacker_ip> http://127.0.0.1:8080/`.
