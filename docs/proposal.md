# SENTINEL
## Self-Healing, Encrypted Network Threat Interception, Neutralization & Evasive Labyrinth
### NEVER STATIC.
**Project Report / Proposal**  
**Course:** Information and Network Security (INS) | **Course Code:** CB2102-1  
**Degree:** B.Tech. Computer Science and Engineering (Cyber Security), 2024-28  
**Team Size:** 4  
- Sujal G S (Cryptography & Secure Comms Lead)
- Hitesh Das (Deception Lead)
- Vagish N Kora (Detection Lead)
- Prithvik K S (Response & Infra Lead)

---

## 1. Project Identity

| Field | Detail |
| :--- | :--- |
| **Project name** | SENTINEL |
| **Full form** | Self-Healing, Encrypted Network Threat Interception, Neutralization & Evasive Labyrinth |
| **Parent course** | Information and Network Security (INS), Course Code CB2102-1, IPCC, 4 credits |
| **Team size** | 4 members, one primary subsystem each |
| **Category** | Applied cybersecurity systems project — cryptography + intrusion detection + deception + autonomous response |
| **One-line pitch** | A network defense system that lures attackers into a self-mutating fake environment, detects and classifies their behaviour with an ML-augmented IDS, and automatically rewrites its own firewall rules in real time — all coordinated over a custom PKI-secured control channel. |

### 1.1 What each letter stands for

| Letter | Word | Maps to |
| :--- | :--- | :--- |
| **S** | Self-Healing | The honeynet regenerating its vulnerable surface after every attack |
| **E** | Encrypted | The custom PKI control channel (RSA/ECC/Diffie-Hellman, optional PQC) |
| **N** | Network | Overall scope — this is a network defense system |
| **T** | Threat | What the Snort + ML engine scores and classifies |
| **I** | Interception | The IDS catching and classifying attacker behaviour |
| **N** | Neutralization | The autonomous response engine auto-rewriting firewall rules |
| **E** | Evasive | The decoy's shifting, hard-to-fingerprint surface |
| **L** | Labyrinth | The honeynet itself — a maze-like fake environment that traps and disorients |

---

## 2. What SENTINEL Does

SENTINEL is a closed-loop, self-defending network security platform. Instead of the usual student-project pattern of building isolated, disconnected pieces (a cipher demo, a Snort config, a firewall rule list), SENTINEL wires four security functions into a single feedback loop so that a detected attack automatically produces a defensive response, without a human in the loop.

In plain terms: an attacker who touches the network is quietly redirected into a fake but convincing copy of the real application. Every action they take there is logged, analyzed, and scored by an intrusion detection engine. The moment the engine is confident an attack is underway, it pushes a signed instruction to a response engine that immediately updates the live firewall to block, throttle, or redirect that attacker elsewhere. The fake environment itself learns from the encounter and mutates so that the same attacker (or the next one) faces a different set of fake weaknesses next time. Every message between these four components travels over a communication channel that the team builds and secures itself, using cryptography from the INS syllabus.

### 2.1 Why this qualifies as an industry-grade project

1. It is a working instance of the same architectural pattern used in commercial SOAR / XDR platforms (e.g. security orchestration, automation and response systems sold by vendors such as Palo Alto Networks and CrowdStrike), scaled down to a semester timeline.
2. It integrates four normally-separate security disciplines — applied cryptography, deception technology, intrusion detection, and automated network defense — into one running system with a real, demonstrable feedback loop.
3. Every subsystem maps directly onto a graded unit of the INS syllabus, so the project doubles as full syllabus coverage rather than a narrow slice of it.

---

## 3. Real-World Problem Statement

Network intrusions remain slow and expensive to stop. IBM's 2026 Cost of a Data Breach Report (602 breached organizations, 16 countries, March 2025–February 2026) found organizations now take an average of 247 days to identify and contain a breach — a reversal of five straight years of improvement — and that breaches lasting past the 200-day mark cost roughly USD 1.3 million more than those resolved sooner. AI-driven attacks alone rose 56% year over year and now add close to USD 1 million to the average incident. This dwell-time problem persists despite three decades of deployed defensive technology, and current literature points to three specific, unresolved gaps that explain why.

### 3.1 Gap 1 — Deception technology is static and fingerprintable
Traditional honeypots are widely deployed to lure and study attackers, but their fixed configurations mean sophisticated attackers can eventually identify and avoid them as static traps. Even AI-driven attempts to fix this face new problems: LLM-simulated honeypots remain vulnerable to incomplete state-machine behaviour and inconsistencies that don't hold up under sustained interaction. Deception alone — however dynamic — cannot serve as a full defence; it needs to be wired into a detection-and-response system that acts on what it observes.

### 3.2 Gap 2 — Orchestration between detection and response is reactive and weakly integrated
Security Orchestration, Automation and Response (SOAR) platforms — the industry's answer to closing this loop — remain largely reactive and are hampered by incompatible APIs and disparate data formats across the tools they connect. Published work rarely treats the security of the orchestration channel itself as a first-class design requirement: the control traffic that tells a firewall to change its rules is typically trusted implicitly rather than cryptographically authenticated, leaving the automation layer itself as an attack surface.

### 3.3 Gap 3 — The cryptography securing all of this is on a countdown
Nearly all existing PKI relies on RSA and ECC, both of which are broken in polynomial time by Shor's algorithm once a cryptographically relevant quantum computer exists. The urgent part isn't a future quantum computer — it's "harvest now, decrypt later": adversaries can intercept and store encrypted traffic today with no current decryption capability at all, simply waiting for it to catch up. DigiCert's July 2026 Quantum Readiness survey found that while 87% of organizations are now planning, testing, or piloting post-quantum cryptography, only 7% have actually deployed quantum-safe or hybrid encryption across most of their infrastructure — barely a two-point rise in a year — and 84% believe at least some of their encrypted data is already exposed to harvest-now-decrypt-later collection.

### The synthesized real-world problem
These three gaps are almost always studied and solved in isolation — deception researchers work on honeypot realism, SOAR researchers work on orchestration logic, and cryptography researchers work on PQC migration — but no widely published system integrates all three into a single closed loop where a self-mutating decoy, an ML-augmented IDS, and an autonomous firewall communicate over a channel that is itself authenticated with quantum-resilient cryptography. That integration gap, not any one of the three problems alone, is what keeps the average breach lifecycle stuck near 247 days: a defence that detects fast but responds slowly — or responds fast over a channel an attacker could eventually forge — still fails.

---

## 4. Mapping to the INS Syllabus (CB2102-1)

| Syllabus topic | Where it lives in SENTINEL |
| :--- | :--- |
| **Classical & symmetric ciphers, DES/AES** | Bulk encryption of logs and inter-module payloads on the PKI control channel |
| **Public-key cryptography: RSA, Diffie-Hellman, ElGamal, ECC** | Identity and session-key establishment between the four subsystems; optional hybrid post-quantum extension |
| **Key management and distribution** | Certificate issuance/rotation for each subsystem inside the custom PKI |
| **Web application security: XSS, CSRF, SQL Injection, RFI, DoS/DDoS** | The exact vulnerability classes deliberately exposed (in fake, sandboxed form) inside the adaptive honeynet |
| **Network Intrusion Detection: Snort, signature-based and anomaly-based detection** | Core of the IDS engine; extended with a lightweight ML classifier on top of Snort alerts |
| **Firewalls: packet filter, stateful, application-aware; NAT, VPN, honeypots/honeynets** | The response engine (firewall automation) and the honeynet subsystem directly |

---

## 5. System Architecture

The system is a four-stage loop. Attacker traffic first reaches the honeynet; the IDS watches and classifies everything that happens there; the response engine acts on that classification by live-editing firewall rules; and those new rules, plus a mutation instruction, are fed back to the honeynet so the next encounter looks different. A separate PKI component does not sit in the data path — it secures the control messages that flow between the other three.

```
Attacker Traffic (External / unknown source)
          │
          ▼
   Adaptive Honeynet (Labyrinth)
   [Clones app vulnerabilities, self-mutates]
          │
          │ logs / events
          ▼
   ML + Snort IDS Engine (Interception)
   [Signature + anomaly detection, attack scoring]
          │
          │ signed verdict (over PKI control channel)
          ▼
   Autonomous Response Engine (Neutralization)
   [Live firewall/UTM rule generation]
          │
          └───► Live firewall changes (block/throttle/isolate)
          └───► Decoy mutation seed & surface command ───► (back to Honeynet)
```

---

## 6. Team Roles (4 members, one subsystem each)

| Name / Role | Owns | Demonstrates |
| :--- | :--- | :--- |
| **Sujal G S**<br>Cryptography & Secure Comms Lead | Custom PKI control channel: certificate issuance, RSA/ECC key exchange, message signing and encryption; hybrid post-quantum key exchange | Deep, practical command of the cryptography unit — arguably the hardest subsystem to get right |
| **Hitesh Das**<br>Deception Lead | Adaptive honeynet: fake vulnerable app, logging, self-mutation logic | Offensive-security literacy — understanding XSS/CSRF/SQLi/RFI well enough to convincingly fake them |
| **Vagish N Kora**<br>Detection Lead | Snort deployment and custom signatures, anomaly detection, the ML scoring layer on top | Systems + data skills — running a real IDS and layering intelligent scoring on it |
| **Prithvik K S**<br>Response & Infra Lead | Firewall/UTM automation, rule hot-reloading, network segmentation, overall system integration and demo orchestration | Networking and DevOps skill — making four independent subsystems talk and act as one |

---

## 7. Technology Stack & Fallback Strategy

| Layer | Primary Tool | Fallback / Dry-Run |
| :--- | :--- | :--- |
| **Honeynet** | Python / Flask in container | Local Python sandbox |
| **IDS** | Snort 3 + Python scikit-learn scoring | Embedded rule engine + scikit-learn |
| **Response** | Linux nftables / iptables in NET_ADMIN container | High-fidelity dry-run & simulated packet filter driver |
| **PKI** | `cryptography` Python library + hybrid Kyber/ML-KEM (`liboqs`) | Classical ECDSA/ECDH/AES-GCM fallback if liboqs unavailable |
| **Dashboard** | Lightweight modern web UI | Real-time WebSocket / SSE log visualizer |
