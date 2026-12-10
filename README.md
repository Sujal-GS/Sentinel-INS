# SENTINEL

### *Self-Healing, Encrypted Network Threat Interception, Neutralization & Evasive Labyrinth*

> **NEVER STATIC.** An autonomous, post-quantum authenticated, closed-loop network defense platform uniting adaptive web deception, Snort 2.9.20 + GBDT intrusion detection, NIST FIPS 203 ML-KEM-768 PKI control signaling, live Linux `nftables` kernel enforcement, and an operator-authenticated SOC command center.

[![Tests](https://img.shields.io/badge/tests-51%20total%20(49%20core%20%2B%202%20kernel)-brightgreen.svg)](#10-automated-verification--repository-tree)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](#12-license)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](#9-installation-local-execution--vps-deployment)
[![IDS Engine](https://img.shields.io/badge/IDS-Snort%202.9.20%20%2B%20GBDT-orange.svg)](#62-interception--dual-engine-snort--ml-ids-ids)
[![Post-Quantum](https://img.shields.io/badge/PQC-NIST%20FIPS%20203%20ML--KEM--768-purple.svg)](#64-control-plane--custom-pki--hybrid-post-quantum-crypto-pki)
[![Kernel Firewall](https://img.shields.io/badge/Firewall-Linux%20nftables-red.svg)](#63-neutralization--autonomous-kernel-response-engine-response)

<p align="center">
  <img src="docs/images/sentinel-hero.png" alt="SENTINEL Public Showcase Hero Section" width="100%" />
</p>

---

## Table of Contents

1. [Executive Overview](#1-executive-overview)
2. [End-to-End Closed-Loop Architecture](#2-end-to-end-closed-loop-architecture)
3. [SOC Command Center & Operator Controls](#3-soc-command-center--operator-controls)
4. [Team Ownership & Contribution Matrix](#4-team-ownership--contribution-matrix)
5. [Wire Protocol & Telemetry Contracts (`schema/`)](#5-wire-protocol--telemetry-contracts-schema)
6. [Subsystem Architecture Deep Dive (A–Z)](#6-subsystem-architecture-deep-dive-az)
   - [6.1 Labyrinth — Adaptive Deception Honeynet (`honeynet/`)](#61-labyrinth--adaptive-deception-honeynet-honeynet)
   - [6.2 Interception — Dual-Engine Snort + ML IDS (`ids/`)](#62-interception--dual-engine-snort--ml-ids-ids)
   - [6.3 Neutralization — Autonomous Kernel Response Engine (`response/`)](#63-neutralization--autonomous-kernel-response-engine-response)
   - [6.4 Control Plane — Custom PKI & Hybrid Post-Quantum Crypto (`pki/`)](#64-control-plane--custom-pki--hybrid-post-quantum-crypto-pki)
7. [Adversary Simulator Profiles (`attacker/`)](#7-adversary-simulator-profiles-attacker)
8. [Empirical Benchmarks & Visual Analysis](#8-empirical-benchmarks--visual-analysis)
9. [Installation, Local Execution & VPS Deployment](#9-installation-local-execution--vps-deployment)
10. [Automated Verification & Repository Tree](#10-automated-verification--repository-tree)
11. [Safety Boundaries, Honest Disclosures & Future Scope](#11-safety-boundaries-honest-disclosures--future-scope)
12. [License](#12-license)

---

## 1. Executive Overview

Enterprise breach containment remains severely constrained by fragmented defensive layers. According to the **IBM Cost of a Data Breach Report 2026** (analyzing 602 breached organizations between March 2025 and February 2026), average breach identification and containment takes **247 days** and costs **\$4.99 million**. Concurrently, the **DigiCert Quantum Readiness Outlook (July 2026, $n=1,001$)** reports that **84%** of security executives recognize existing exposure to *Harvest-Now, Decrypt-Later* (HNDL) interception and **87%** are planning or testing quantum-safe algorithms, yet only **7%** have broadly deployed quantum-safe or hybrid cryptography.

**SENTINEL** bridges these operational and cryptographic disconnects inside a single closed-loop control system:

| Security Gap | Traditional Fragmented Stack | SENTINEL Closed-Loop Solution |
| :--- | :--- | :--- |
| **Static Deception** | Predictable service banners, URLs, and parameters easily fingerprinted by bots. | **Labyrinth (`honeynet/`):** Deterministic seed-driven Moving Target Defense (MTD) shifting routes, query parameters, fake credentials, virtual files, and HTTP headers upon confirmed exploitation (`+240%` probe effort, `2.86%` intel reuse). |
| **IDS Alert Fatigue** | Signature engines alone fire false alarms on benign text inputs containing SQL/HTML words. | **Dual IDS (`ids/`):** Combines **19 custom Snort signatures (`SID 1000001–1000041`)** executed via Native Snort 2.9.20 GRE (or portable Python emulation) with a **13-feature GBDT ensemble** (`0.00%` filtered curated FPR, `100.0% Precision@10` priority ranking without dropping alerts). |
| **Manual / Fragile Containment** | Scripts either dump unauthenticated webhook alerts or flush global firewall rulesets. | **Response Engine (`response/`):** Strictly scoped `table inet sentinel_filter` + `@blocked_ips` set on Linux kernel `input` hook (`2.94 ms` native insertion), with hardcoded management safelists, TTL auto-expiration, idempotency, and rollback stack. |
| **Quantum-Vulnerable Control** | Unsigned HTTP/JSON SOAR links or classical RSA/ECC susceptible to Shor's algorithm & tampering. | **Hybrid PKI (`pki/`):** Two-tier ECDSA P-256 X.509 CA + CRL + ephemeral SECP256R1 ECDH combined with **NIST FIPS 203 ML-KEM-768** via HKDF-SHA256, AES-256-GCM AEAD, and sliding-window nonce replay protection (`0.349 ms` handshake). |

---

## 2. End-to-End Closed-Loop Architecture

Every live HTTP request hitting the decoy web tier triggers a synchronous, callback-driven closed defense loop (`sentinel_loop.py`) isolated across three logical bridge subnets (`docker-compose.yml`):

* **Attacker Network (`172.28.1.0/24`):** External client/scanner pool (`sentinel-attacker`: `172.28.1.100`).
* **DMZ Network (`172.28.2.0/24`):** Sandboxed *Nexus Core* adaptive honeynet (`172.28.2.50:8080` in Docker, `:5000` locally) and Snort + ML inspection boundary (`172.28.2.20`).
* **Control Network (`172.28.3.0/24`):** Out-of-band management subnet carrying strictly ECDSA-signed, AES-256-GCM encrypted control envelopes (`pki`: `.10`, `ids`: `.20`, `response`: `.30`, `honeynet`: `.50`, `dashboard`: `.5`).

```
   ┌─────────────────────────────────────────────────────────────────────────┐
   │  [1] Attacker Probe / Exploitation Request (attacker_net 172.28.1.x)    │
   └───────────────────────────────────────┬─────────────────────────────────┘
                                           ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │  [2] Gate Check & Adaptive Honeynet ("Labyrinth", dmz_net / :5000)      │
   │      • @app.before_request blocks banned IPs/sessions (HTTP 403)        │
   │      • Returns HTTP 404 (MUTATED_ROUTE_MISS_404) on stale routes        │
   │      • Serves sandboxed OWASP decoys (SQLi, LFI/RFI, XSS, CSRF)         │
   └───────────────────────────────────────┬─────────────────────────────────┘
                                           │ Structured Event Telemetry
                                           ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │  [3] Two-Tier Interception Engine (ids/)                                │
   │      • Tier 1: Snort 2.9.20 GRE (PCAP replay) / Python Rule Emulator    │
   │      • Tier 2: 13-Feature Behavioral GBDT (Stage + Sophistication 1-5)  │
   │      • Per-session actioned_alert_counts prevents unban re-flagging     │
   └───────────────────────────────────────┬─────────────────────────────────┘
                                           │ Verdict (Pydantic v2 Validated)
                                           ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │  [4] Post-Quantum Authenticated Control Channel (control_net 172.28.3.x)│
   │      • Two-Tier X.509 CA (Root -> Intermediate -> ids-01 / response-01) │
   │      • Hybrid Key Agreement: SECP256R1 ECDH + NIST FIPS 203 ML-KEM-768  │
   │      • AES-256-GCM AEAD + ECDSA P-256 Signature + ±30s Nonce Replay Guard│
   └───────────────────────────────────────┬─────────────────────────────────┘
                                           │ Verified & Decrypted Verdict
                                           ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │  [5] Autonomous Policy & Kernel Response Engine (response/)             │
   │      • Safelist Check (rejects 127.0.0.0/8, ::1, 172.28.3.0/24, DNS)    │
   │      • BLOCK / THROTTLE / REDIRECT with TTL reaper & rollback stack     │
   │      • Live Linux kernel drop via table inet sentinel_filter (@blocked_ips)
   └──────────────────┬────────────────────────────────────┬─────────────────┘
                      │ SYN/HTTP Drop (input hook)         │ MutateCmd(seed)
                      ▼                                    ▼
         ┌─────────────────────────┐          ┌──────────────────────────────┐
         │  Host / Attacker Blocked │          │ [6] MTD Surface Mutation     │
         │  (Subsequent probes hit │          │     G_k -> G_{k+1}: routes,  │
         │   kernel timeout / 403) │          │     params, creds & headers  │
         └─────────────────────────┘          └──────────────────────────────┘
```

---

## 3. SOC Command Center & Operator Controls

SENTINEL ships a dark-themed Flask web platform (`dashboard/app.py`) splitting public showcase visibility from operator-restricted security controls:

* **Public Showcase (`/`)**: Explains system architecture, live closed-loop preview widget, and empirical benchmark summaries without exposing controls.
* **Operator Authentication (`/login`, `/logout`)**: Protects `/dashboard` and all `/api/*` endpoints behind `@login_required` against the four team-lead accounts hashed with Werkzeug `PBKDF2-SHA256` (`dashboard/auth.py`).

### SOC Command Center — Overview & Attack Simulator (`/dashboard`)

<p align="center">
  <img src="docs/images/sentinel-dashboard-command.png" alt="SENTINEL SOC Command Center Overview and Attack Simulator" width="100%" />
</p>

From `/dashboard`, authenticated operators can:
* **Trigger 7 Real-Time Pipeline Vectors (`POST /api/simulate_attack`):**
  1. **SQL Injection (`sqli`)** — `UNION SELECT` credential extraction probe on active search route.
  2. **Stored XSS (`xss`)** — `<script>` payload injection on active guestbook route (auto-escaped in DOM).
  3. **Path Traversal (`lfi`)** — `../../../../etc/passwd` traversal probe on active document viewer route.
  4. **CSRF Forge (`csrf`)** — state-changing admin action with untrusted `Referer` header.
  5. **Scanner Burst (`scan`)** — automated `sqlmap` User-Agent reconnaissance followed by auth bypass probe.
  6. **Benign Query (`benign`)** — normal catalog query from internal client confirming **0% false alarm** pass-through.
  7. **PKI Tamper (`tamper`)** — flips ciphertext bytes on a live signed `EncryptedEnvelope` to prove AES-256-GCM AEAD + signature rejection.
* **Execute Human-in-the-Loop Controls:**
  * **Mutate Surface (`POST /api/mutate_now`):** Immediately rotates honeynet generation $G_k \to G_{k+1}$ with a fresh PRNG seed.
  * **Unban / Flush Rules (`POST /api/flush_rule`):** Deletes specific kernel elements or runs `NftablesDriver.teardown()` (`nft delete table inet sentinel_filter`), while clearing `blocked_sessions` and `detector.actioned_alert_counts` so legitimate unbanned traffic is not re-flagged on refresh.
  * **Reset System (`POST /api/reset_system`):** Restores Generation `0` (`Seed 1000`), clears firewall tables, resets stored honeynet comments to factory defaults, and clears telemetry/event ledgers.

### Live Kernel Rules, MTD State, Per-Hop Latency & Event Ledger

<p align="center">
  <img src="docs/images/sentinel-dashboard-telemetry.png" alt="SENTINEL Firewall Rules, Moving Target Defense, Per-Hop Latency and Event Ledger" width="100%" />
</p>

* **Portable Host Discovery (`_get_honeynet_url()`):** Reads `HONEYNET_URL` when deployed behind a VPS reverse proxy or dynamically builds `http(s)://<current-host>:5000` for localhost/LAN access.

---

## 4. Team Ownership & Contribution Matrix

| Team Member | Role & Auth Username | Subsystem Owned | Key Deliverables |
| :--- | :--- | :--- | :--- |
| **Sujal G S** | Cryptography & Secure Comms Lead (`sujal`) | **PKI & Post-Quantum Control Plane** (`pki/`) | Two-tier ECDSA P-256 CA + CRLs, ephemeral ECDH, HKDF-SHA256, AES-256-GCM AEAD transport, NIST FIPS 203 ML-KEM-768 hybrid combiner (`pqcrypto`), RSA-2048/MODP-2048 classical references, negative security suite. |
| **Hitesh Das** | Deception Lead (`hitesh`) | **Adaptive Honeynet — Labyrinth** (`honeynet/`) | Sandboxed OWASP Nexus Core portal (SQLi, LFI/RFI, Jinja2 auto-escaped XSS, CSRF), deterministic `MutationEngine` (routes, params, fake creds, virtual FS, HTTP banners), JSON session logger, `reset()` recovery. |
| **Vagish N Kora** | Detection & ML IDS Lead (`vagish`) | **Snort + Behavioral ML IDS** (`ids/`) | 19 custom Snort signatures (`SID 1000001–1000041`), Native Snort 2.9.20 PCAP replay (`native_snort.py`) + Python rule emulator, 13-feature Shannon-entropy extractor (`ids/features.py`), GBDT stage & sophistication classifiers (`ids/model.py`), zero-leakage 70/15/15 evaluation. |
| **Prithvik K S** | Response & Infrastructure Lead (`prithvik`) | **Autonomous Response & Infra** (`response/`) | `NftablesDriver` (`inet sentinel_filter`), `IptablesDriver`, `DryRunDriver`, CIDR safelist immunity (`SafelistViolationError`), idempotent TTL reaper & rollback stack, Docker Compose topology, `Makefile`, and live staged demo runner. |

*Faculty Mentor:* **Dr. Manjunath Kamath K**, Department of Cyber Security, NMAM Institute of Technology (NMAMIT), Nitte.

*(Operator login passwords for local evaluation are defined in [`dashboard/auth.py`](dashboard/auth.py): `Sentinel@<FirstName>2026`, e.g., `Sentinel@Sujal2026`.)*

---

## 5. Wire Protocol & Telemetry Contracts (`schema/`)

All control-plane payloads conform strictly to Pydantic v2 models ([`schema/models.py`](schema/models.py)) and Draft 2020-12 JSON Schema ([`schema/protocol.json`](schema/protocol.json)):

* **`EncryptedEnvelope`:** `version` (`"1.0"`), `sender_id`, `recipient_id`, `key_id`, `nonce` (128-bit hex), `timestamp` (float epoch), Base64 `ciphertext`, Base64 16-byte AEAD `tag`, and Base64 ECDSA P-256 `signature`.
* **`Verdict`:** `session_id`, validated IPv4 `src_ip`, `stage` (`RECONNAISSANCE`, `PROBING`, `EXPLOITATION`, `EXFILTRATION`), `sophistication` ($\in [1, 5]$), `confidence` ($\in [0.0, 1.0]$), and Snort rule `evidence` strings.
* **`Action`:** `action_type` (`BLOCK`, `THROTTLE`, `ISOLATE`, `REDIRECT`), `target` IP, non-negative `ttl` in seconds (default `3600` for blocks, `1800` for throttles, `7200` for redirects), and `reason`.
* **`MutateCmd`:** PRNG `seed`, list of target `surfaces` (`ROUTES`, `PARAM_NAMES`, `FAKE_CREDS`, `FILE_PATHS`, `BANNERS`), `timestamp`, and `nonce`.
* **`Ack`:** `ref_nonce`, `status` (`SUCCESS`, `FAILURE`, `REJECTED`), and `details`.

---

## 6. Subsystem Architecture Deep Dive (A–Z)

### 6.1 Labyrinth — Adaptive Deception Honeynet (`honeynet/`)

Implemented in [`honeynet/app.py`](honeynet/app.py) and [`honeynet/mutation.py`](honeynet/mutation.py) under strict sandboxing ([`docs/SAFETY.md`](docs/SAFETY.md)):

* **4 Simulated OWASP Attack Surfaces:**
  1. **SQL Injection (`/login`, `/search`):** Evaluates auth-bypass (`' OR 1=1--`) and `UNION SELECT` probes against `MOCK_CATALOG_ASSETS` and in-memory synthetic credential tables — zero SQL database connection.
  2. **LFI / RFI (`/viewer`):** Serves synthetic virtual files (`/etc/passwd`, `/etc/shadow`, `/app/config.py`, `/var/log/app.log`, `/proc/version`, `/etc/hostname`) and safely logs `http(s)://` URL inclusion probes without touching host file descriptors or opening outbound sockets.
  3. **Stored XSS (`/comments`):** Tracks `<script>`, `<img src`, `onerror=`, `onload=` submissions inside `comments_store`, rendering them through Jinja2's HTML auto-escaping rather than unsafe raw sinks so stored payloads never hijack SOC operator browsers.
  4. **CSRF (`/admin`):** Detects untrusted cross-origin `Referer` headers (`attacker`, `evil`, `phish`) on simulated state-changing POST actions with zero OS side effects.
* **Deterministic Moving Target Defense (`MutationEngine`):** Every mutation seed deterministically rotates all 6 route groups (`5` variants each across `home`, `login`, `search`, `comments`, `viewer`, `admin`), all 7 form/query parameter names (`search_query`, `viewer_file`, `login_user`, `login_pass`, `comment_text`, `comment_author`, `admin_action`), fake administrator credentials (`admin`, `sysadmin`, `secops`, `supervisor`, `root_admin`), virtual file hashes/hostnames, and `Server`/`X-Powered-By` HTTP banners (`Apache`, `nginx`, `Microsoft-IIS`, `LiteSpeed`, `gunicorn`). Deprecated URL paths hit `@app.before_request` and immediately return HTTP `404` (`MUTATED_ROUTE_MISS_404`).

### 6.2 Interception — Dual-Engine Snort + ML IDS (`ids/`)

Implemented across [`ids/snort/rules/sentinel.rules`](ids/snort/rules/sentinel.rules), [`ids/snort/native_snort.py`](ids/snort/native_snort.py), [`ids/features.py`](ids/features.py), [`ids/model.py`](ids/model.py), and [`ids/detector.py`](ids/detector.py):

* **Tier 1 — 19 Custom Snort Signatures:**
  * `SID 1000001–1000004`: SQLi (`UNION SELECT`, `' OR 1=1`, `--`, `sleep(`)
  * `SID 1000010–1000013`: XSS (`<script`, `onerror=`, `%3cscript`, `javascript:`)
  * `SID 1000020–1000025`: LFI/RFI (`../`, `etc/passwd`, `http(s)://` inclusion, `%2e%2e%2f`, `..%2f`, `etc/shadow`)
  * `SID 1000030–1000032`: Reconnaissance & brute force (`sqlmap`, `nikto`, `nmap`, `dirbuster`, `gobuster`, `ffuf`, `wfuzz`, `hydra`, `wpscan`, `nuclei`, `burp`, `POST` `/login` burst)
  * `SID 1000040–1000041`: CSRF (sensitive admin POST verbs & untrusted `Referer` domains)
  * Supports **Native Snort 2.9.20 GRE (`x86_64`)** inside WSL Ubuntu via on-the-fly synthesized Ethernet/IP/TCP PCAP frames (`-r` replay), plus a portable Python rule engine ([`ids/snort/snort3_engine.py`](ids/snort/snort3_engine.py)).
* **Tier 2 — 13-Feature Behavioral GBDT Ensemble:**
  Each session accumulates:
  $$\mathbf{x} = \big[ N_{\text{req}}, \Delta t, \lambda, \bar{H}, H_{\max}, r_{\text{err}}, r_{\text{path}}, A_{\text{tot}}, A_{\text{sqli}}, A_{\text{xss}}, A_{\text{rfi}}, A_{\text{rec}}, A_{\text{csrf}} \big]^T$$
  where Shannon entropy over request parameter characters is $H(X) = -\sum_{i=1}^{k} p(c_i)\log_2 p(c_i)$, $\lambda = N_{\text{req}} / \Delta t$, $r_{\text{err}}$ is the ratio of HTTP $\ge 400$ responses, and $r_{\text{path}}$ measures unique-path diversity. Two Scikit-Learn `GradientBoostingClassifier` models (`stage_clf`, `soph_clf`) are evaluated on a strictly session-isolated `70/15/15` split (`N=500`, `N_test=75`, `0` leaked session IDs).
* **Triage Without Blind Alert Drops:** Exploit-signature hits (`1000001–1000049`) elevate early sessions to `EXPLOITATION`, and `actioned_alert_counts` guarantees only **newly triggered** alerts generate follow-up verdicts.

### 6.3 Neutralization — Autonomous Kernel Response Engine (`response/`)

Implemented in [`response/firewall.py`](response/firewall.py), [`response/policy.py`](response/policy.py), and [`response/dispatcher.py`](response/dispatcher.py):

* **Policy Mapping (`ResponsePolicy`):**
  * `EXPLOITATION` / `EXFILTRATION` $\rightarrow$ `ActionType.BLOCK` (`ttl=3600s`) **+** `MutateCmd` across all 5 surfaces.
  * `PROBING` $\rightarrow$ `ActionType.THROTTLE` (`ttl=1800s`, `5/second` limit).
  * `RECONNAISSANCE` $\rightarrow$ `ActionType.REDIRECT` (`ttl=7200s`).
* **Scoped `NftablesDriver`:** Creates and manages exclusively `table inet sentinel_filter` with an IPv4 timeout/counter set `@blocked_ips` attached to `chain input { type filter hook input priority 0; policy accept; }` (`ip saddr @blocked_ips counter drop`). Supports native Linux `nft` inside containers/VPS hosts or automatic Windows→WSL2 `nft` execution, and falls back gracefully to `DryRunDriver` if `nft` is absent. Never executes global `nft flush ruleset`; clean unban/flush executes atomic element deletion or `nft delete table inet sentinel_filter` (`teardown()`).
* **Safelist & Operational Resilience:** `BaseFirewallDriver` enforces CIDR overlap checks protecting `127.0.0.1`, `127.0.0.0/8`, `::1`, `172.28.3.0/24`, `172.28.3.1`, `8.8.8.8`, and `1.1.1.1` (`SafelistViolationError`), deduplicates active rules idempotently, reaps expired TTLs, and maintains a thread-safe rollback stack.
* **Sender Authority Verification (`ResponseDispatcher`):** Rejects any decrypted verdict not sent by `sender_id="ids-01"` AND certified with `CN=ids.sentinel.local` (`PermissionError`), preventing a compromised honeynet container from injecting forged blocks.

### 6.4 Control Plane — Custom PKI & Hybrid Post-Quantum Crypto (`pki/`)

Implemented in [`pki/ca.py`](pki/ca.py), [`pki/channel.py`](pki/channel.py), [`pki/hybrid_pqc.py`](pki/hybrid_pqc.py), and [`pki/classical_pki.py`](pki/classical_pki.py):

* **Two-Tier X.509 CA Hierarchy (`SentinelCA`):** Self-signed ECDSA P-256 Root CA (`BasicConstraints pathlen=1`, 10-year validity) signs an Intermediate CA (`pathlen=0`, 5-year validity), which issues leaf service certificates (`ids.sentinel.local`, `response.sentinel.local`, `honeynet.sentinel.local`) and maintains Certificate Revocation Lists (CRLs, RFC 5280).
* **Hybrid Key Exchange (`HybridPQCKeyExchange`):** Combines ephemeral SECP256R1 ECDH (`65 B` uncompressed P-256 point per side, `130 B` classical total) with **NIST FIPS 203 ML-KEM-768** via C-compiled `pqcrypto.kem.ml_kem_768` (`1,184 B` public key, `1,088 B` ciphertext, `32 B` shared secret; `2,402 B` hybrid wire total) using:
  $$K_{\text{sess}} = \text{HKDF-SHA256}(SS_{\text{ecdh}} \parallel SS_{\text{pqc}}, \text{salt}, \text{info})$$
* **AEAD + Replay & Freshness Guards:** Every `EncryptedEnvelope` is encrypted under 256-bit `AES-GCM` (`96-bit` IV, `128-bit` auth tag), signed over headers + ciphertext using the sender's ECDSA private key, validated within a `±30 s` clock window, and checked against a pruned sliding-window nonce cache (`ReplayProtectionError` / `AuthenticationError`).
* **Course Reference Implementations:** `pki/classical_pki.py` + `scripts/demo_classical_pki.py` also implement standalone **RSA-2048** (OAEP/PSS) and **RFC 3526 MODP 2048-bit Diffie-Hellman (Group 14)**.

---

## 7. Adversary Simulator Profiles (`attacker/`)

| Module | Behavior Model | Purpose |
| :--- | :--- | :--- |
| `fingerprinter.py` | Probes candidate routes (`/search`, `/viewer`, `/comments`, `/profile`, `/admin`, `/login`, `/status`, `/api/v1`) and parameter names sequentially until decoy confidence exceeds threshold `0.75`. | Benchmarks MTD route/param unpredictability (`Exp 3`). |
| `fingerprint_headers.py` | Inspects HTTP `Server` / `X-Powered-By` banners and response header consistency across requests. | Benchmarks banner rotation & combined probe effort (`Exp 3`). |
| `scanner_exploiter.py` | Multi-stage scanner progressing from User-Agent sweeps (`sqlmap`) into active SQLi / LFI exploitation. | End-to-end closed-loop containment validation. |
| `script_kiddie.py` | Fires single-shot noisy OWASP exploits without stealth or header randomization. | Fast regression & signature-hit verification. |
| `slow_low.py` | Spaces low-rate requests (`60–360s` window modeling) to test behavioral rate vs. entropy/error features. | Evaluates tier-2 GBDT detection beyond raw velocity thresholds. |

---

## 8. Empirical Benchmarks & Visual Analysis

All benchmark datasets and charts in [`bench/results/`](bench/results/) and [`bench/figures/`](bench/figures/) are generated reproducibly by `bench/run_experiments.py`, `bench/benchmark_real_snort.py`, `bench/measure_live_staged_demo.py`, and `bench/generate_figures.py`.

### 8.1 Closed-Loop Latency Breakdown (`staged_demo_30runs.json` & `exp1_latency`)

| Hop / Regime | Scope | Mean (ms) | Std (ms) | 95% CI (ms) |
| :--- | :--- | :---: | :---: | :---: |
| **1. Native Snort 2.9 DAQ + GBDT Scoring** | WSL Ubuntu Linux (`N=30`) | `1043.87` | `± 2.79` | `± 1.00` |
| **2. Hybrid ML-KEM-768 Sign / AEAD** | In-process crypto (`N=30`) | `0.35` *(0.346)* | `± 0.03` | `± 0.011` |
| **3. Live Kernel `nftables` Insertion** | Native Linux `nft` (`N=30`) | `2.94` *(2.938)* | `± 0.41` | `± 0.147` |
| **4. Honeynet MTD Surface Mutation** | PRNG seed rotation (`N=30`) | `0.03` | `± 0.003` | `± 0.001` |
| **Total Live Closed-Loop Turnaround** | End-to-end native Linux (`N=30`) | **`1047.18`** | `± 2.86` | `± 1.02` |
| **Linux Loopback TCP RTT** | Measured socket connect/exchange | `0.056` | `± 0.032` | `± 0.006` |
| **Windows → WSL2 Subprocess Bridge** | Cross-VM `wsl.exe` invocation (`N=10`) | `113.97` | `± 4.40` | `± 2.73` |
| **In-Memory Decision Pipeline (Dry-Run)** | Python loop without Snort CLI (`N=35`) | **`2.83`** | `± 1.09` | `± 0.36` |

<p align="center">
  <img src="bench/figures/fig1_latency_waterfall.png" alt="Figure 1: End-to-End Autonomous Defense Latency Breakdown" width="82%" />
</p>

---

### 8.2 Detection Quality: Native Snort 2.9.20 vs. GBDT (`real_snort_eval.json` & `exp2_detection`)

Evaluated across **(i) 3-Seed Synthetic Replay** (`seeds 42, 1337, 2026`, 100 sessions/seed) and **(ii) 120-Session Hand-Curated Corpus** (60 hostile payloads across SQLi, XSS, LFI/RFI, CSRF, scanners + 60 benign queries, unseen by the GBDT model):

| Corpus | Configuration | Precision | Recall | F1-Score | FPR | Alert Reduction |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **3-Seed Synthetic** | (a) Native Snort 2.9.20 Alone | `0.856` | `0.900` | `0.877` | `15.33%` | — |
| **3-Seed Synthetic** | (b) ML Filter on Snort | `0.989` | `0.507` | `0.667` | **`0.67%`** | `51.39%` |
| **3-Seed Synthetic** | (c) Snort OR ML (Dual) | `0.856` | `0.900` | `0.877` | `15.33%` | `0%` |
| **3-Seed Synthetic** | **(d) ML Priority Ranker** | **`1.000`** *(P@10)* | **`1.000`** | N/A | `0.0%*` | `0%` (No drops) |
| **Hand-Curated (120)** | (a) Native Snort 2.9.20 Alone | `0.961` | `0.817` | `0.883` | `3.33%` | — |
| **Hand-Curated (120)** | (b) ML Filter on Snort | **`1.000`** | `0.267` | `0.421` | **`0.00%`** | `68.63%` |
| **Hand-Curated (120)** | (c) Snort OR ML (Dual) | `0.961` | `0.817` | `0.883` | `3.33%` | `0%` |
| **Hand-Curated (120)** | **(d) ML Priority Ranker** | **`1.000`** *(P@10–30)* | **`1.000`** | N/A | `0.0%*` | `0%` (No drops) |

*\* Config (d) suppresses zero alerts (full recall) while ranking true exploits at the top of analyst triage queues (`100.0% P@10` & `98.33% P@20` on 3 seeds; `100.0% P@30` & `96.0% P@50` on the curated corpus). Standalone zero-leakage GBDT validation (`N=500`, `N_test=75`) achieves `1.000` weighted F1 (`1.000` macro F1) vs. `0.3971` weighted F1 for the rule-threshold baseline.*

<p align="center">
  <img src="bench/figures/fig2_detection_comparison.png" alt="Figure 2: Detection Quality & Alert Precision (Python SnortCompatibleEngine 35-run simulation)" width="82%" />
</p>

*(Figure 2 plots the 35-run Python `SnortCompatibleEngine` simulation from `exp2_detection`: `1.00` precision, `0.75` vs. `0.50` recall, `0.86` vs. `0.66` F1, `0.00` FPR; native Snort 2.9.20 GRE benchmarks appear in the table above.)*

---

### 8.3 Deception Resilience & Hybrid Post-Quantum Overhead (`exp3` & `exp4`)

* **Deception Resilience (`N=35` runs):** A static honeypot is unmasked in **`5.00`** combined probes (`8.0` route/param, `2.0` header) with `100.0%` intelligence reuse. Enabling SENTINEL MTD mutation increases combined probe effort by **`+240%` (`17.00` probes combined; `32.0` route/param)** and collapses exploit intelligence reusability to **`2.86%`**.
* **Hybrid PQC Overhead (`N=35` runs):** Pure SECP256R1 ECDH completes in `0.154 ± 0.001 ms` (`130 B` uncompressed keys). Hybrid **ECDH + NIST FIPS 203 ML-KEM-768** negotiates in **`0.349 ± 0.001 ms`** (`+0.195 ms` computation, `2,402 B` wire size) while rejecting **100%** of forged CA, expired/revoked CRL, AES-GCM byte-tamper, nonce replay, compromised-container forgery, and safelist attacks.

<p align="center">
  <img src="bench/figures/fig3_deception_probes.png" alt="Figure 3: Deception Resilience Against Dual Fingerprinters" width="48%" />
  <img src="bench/figures/fig4_pki_vs_pqc.png" alt="Figure 4: Control Channel Handshake Latency & Key Encapsulation Overhead" width="48%" />
</p>

---

### 8.4 Component Ablation & Sequential Burst Throughput (`exp5` & `exp6`)

| Ablation Variant | Probes to Unmask (`Reuse`) | Native Snort FPR (`3-Seed / Curated`) | Adversarial Crypto Rejection |
| :--- | :---: | :---: | :---: |
| **Full SENTINEL Pipeline** | **`17.00`** (`2.86%`) | **`0.67% / 0.00%`** | **`100.0%`** |
| **No MTD Mutation (`Static`)** | `5.00` (`100.0%`) | `0.67% / 0.00%` | `100.0%` |
| **No ML Scoring Layer** | `17.00` (`2.86%`) | `15.33% / 3.33%` | `100.0%` |
| **No PKI Authentication** | `17.00` (`2.86%`) | `0.67% / 0.00%` | `0.0%` (Bypassed) |

In sequential 100-request burst stress testing (`exp6_stress`), SENTINEL's single-threaded Python closed-loop decision pipeline sustains a measured ceiling of **`303.0–328.9 RPS`**, recording **`3.04 ms` mean latency**, **`3.16 ms` $p_{95}$**, and **`3.19 ms` $p_{99}$** tail latency in the `328.9 RPS` batch.

<p align="center">
  <img src="bench/figures/fig5_ablation_impact.png" alt="Figure 5: Measured Component Ablation Impact" width="48%" />
  <img src="bench/figures/fig6_stress_throughput.png" alt="Figure 6: Sequential Dispatch Latency and Measured Throughput" width="48%" />
</p>

---

## 9. Installation, Local Execution & VPS Deployment

### Prerequisites

* **Python 3.12+** (tested on Windows 11 + WSL2 Ubuntu 24.04 & Native Ubuntu Linux)
* Optional (for live kernel packet drops & native Snort 2.9.20): Linux host / WSL2 Ubuntu with `nftables` (`nft`), `iproute2`, and `snort` (`2.9.20 GRE`). Without `nft`, SENTINEL gracefully runs with `DryRunDriver` + Python rule emulation.

### Quickstart (Local Workstation)

```bash
# 1. Clone and install Python dependencies
git clone https://github.com/Sujal-GS/Sentinel-INS.git
cd Sentinel-INS
pip install -r requirements.txt

# 2. Launch SOC Command Center (:8000) + Adaptive Honeynet (:5000)
python dashboard/app.py
# -> Open http://127.0.0.1:8000 (Public showcase)
# -> Log in at http://127.0.0.1:8000/login (Control center)

# 3. Run all 51 unit, integration & negative-security tests
python -m pytest -v

# 4. Run end-to-end 6-stage live kernel demo (requires root / WSL2 Ubuntu)
python scripts/run_staged_demo.py

# 5. Re-run empirical benchmarks & regenerate figures
python bench/run_experiments.py
python bench/generate_figures.py

# 6. Full automated system audit (pytest + staged demo + Snort 2.9.20 benchmark)
python scripts/verify_all.py
```

Or use standardized `Makefile` targets: `make up`, `make demo`, `make test`, `make bench`.

### Multi-Container Docker Topology

```bash
docker compose up -d
```

Spins up `sentinel-pki`, `sentinel-honeynet` (`127.0.0.1:8080:8080`), `sentinel-ids`, `sentinel-response` (`CAP_NET_ADMIN`), `sentinel-dashboard` (`127.0.0.1:8000:8000`), and `sentinel-attacker` across `attacker_net`, `dmz_net`, and `control_net`.

### Linux VPS Hosting & Environment Variables

`dashboard/app.py` supports dynamic host resolution for remote Ubuntu 22.04/24.04 VPS deployments:

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PORT` | `8000` | Bind port for the SOC Command Center server (`0.0.0.0:$PORT`). |
| `HONEYNET_PORT` | `5000` | Bind port for the Nexus Core decoy honeynet thread. |
| `HONEYNET_URL` | *Dynamic host `:5000`* | Public URL override (e.g. `https://decoy.yourdomain.com`) used by the "Open Honeynet" button behind Nginx/Caddy TLS termination. |
| `SENTINEL_SECRET_KEY` | Random 32-byte hex | Persistent Flask session signing secret across restarts. |

---

## 10. Automated Verification & Repository Tree

The test suite comprises **51 automated tests** (`49` host-independent core/security/ML/PQC tests + `2` live Linux kernel `nftables` enforcement tests requiring native Linux or WSL2 `nft`):

| Test Module | Count | Scope Verified |
| :--- | :---: | :--- |
| `tests/test_pki.py` | 10 | Two-tier CA hierarchy, ephemeral ECDH, forged/expired/revoked CRL certs, replay cache, clock skew. |
| `tests/test_honeynet.py` | 9 | Simulated SQLi/LFI/RFI/XSS/CSRF handlers, route gating `404`, deterministic seed mutations, `reset()`. |
| `tests/test_adversarial.py` | 9 | Plaintext wire zero-leakage socket test, compromised honeynet verdict forgery, tampered ciphertext, safelist refusal, 500-verdict flood, zero ML split leakage. |
| `tests/test_response.py` | 8 | Policy mapping, idempotent rules, TTL reaper, rollback stack, safelist enforcement, `NftablesDriver` isolation. |
| `tests/test_hybrid_pqc.py` | 5 | Live NIST FIPS 203 ML-KEM-768 (`pqcrypto`) encapsulation/decapsulation, `1184 B` PK / `1088 B` CT sizes, wire benchmark. |
| `tests/test_ids.py` | 4 | Snort rule matching, 13-feature extraction, GBDT macro/weighted evaluation (`N=500`/`200`), integrated pipeline verdicts. |
| `tests/test_phase0_contracts.py` | 4 | Pydantic v2 models & Draft 2020-12 JSON schema round-trips. |
| `tests/test_closed_loop.py` | 2 | Full 6-hop closed-loop execution + per-hop latency telemetry capture. |

```text
Sentinel-INS/
├── attacker/             # 5 programmatic adversary & fingerprinter agents
├── bench/                # Experiment runners, raw JSON/CSV results/, publication figures/
├── dashboard/            # Flask SOC Command Center (:8000), RBAC auth.py & Geist UI templates/
├── docs/                 # Architecture specs, SAFETY.md, AUDIT.md, schemas, & UI screenshots/images/
├── honeynet/             # Adaptive Nexus Core Flask decoy app (:5000/:8080), MutationEngine & logger
├── ids/                  # 19 Snort rules, Native Snort 2.9.20 runner, 13-feature extractor, GBDT models
├── pki/                  # Two-tier X.509 CA, SecureChannel, ML-KEM-768 hybrid PQC, RSA/DH demos
├── response/             # NftablesDriver (inet sentinel_filter), IptablesDriver, DryRunDriver, Policy
├── schema/               # Pydantic v2 wire contracts & JSON Schema protocol.json
├── scripts/              # run_staged_demo.py, verify_all.py, E2E HTTP/kernel verification scripts
├── tests/                # 51 automated unit, integration, adversarial & PQC tests
├── sentinel_loop.py      # Synchronous closed-loop callback orchestrator
├── docker-compose.yml    # 3-subnet container topology (attacker_net, dmz_net, control_net)
├── Dockerfile            # Container runtime definition
├── LICENSE               # MIT License
├── Makefile              # up / demo / test / bench / paper / clean automation
└── requirements.txt      # Cryptographic, ML, web & testing dependencies
```

---

## 11. Safety Boundaries, Honest Disclosures & Future Scope

### Honest Engineering Disclosures & Safety Boundaries
* **In-Memory Sandboxed Decoys (`docs/SAFETY.md`):** Honeynet endpoints use synthetic in-memory data structures with **zero live SQL engines**, **zero host file descriptor reads**, **zero shell execution**, and **Jinja2 auto-escaped stored XSS comments**.
* **Snort 2.9.20 Synthesized PCAP Replay:** Live Snort verification runs **Snort 2.9.20 GRE** in WSL Ubuntu using on-the-fly synthesized Ethernet/IP/TCP PCAP frames (fixed synthetic source port `40000` -> `172.28.2.10:8080`, sessions keyed by HTTP session ID). Snort 3 is not used. Portable unit tests run the Python rule engine ([`ids/snort/snort3_engine.py`](ids/snort/snort3_engine.py)).
* **Author-Curated Evaluation Corpus:** Both the multi-seed synthetic corpus and the 120-session hand-curated evaluation dataset ([`bench/external_dataset.py`](bench/external_dataset.py)) were authored by the team for controlled academic testing rather than captured from live production traffic.
* **Kernel Table Isolation:** `NftablesDriver` only creates/deletes `table inet sentinel_filter` and `@blocked_ips` elements on `hook input priority 0`, never affecting host SSH/system tables or invoking `nft flush ruleset`.

### Future Scope
Future enhancements will focus on migrating SENTINEL from single-host local execution to a hardened cloud Linux VPS deployment to enable cross-network evaluation over public infrastructure. This deployment strategy incorporates reverse-proxied HTTPS termination with real client-IP attribution, management-plane safelisting to preserve administrative access during live kernel-level `nftables` blocking, and native Snort execution without virtualization bridge overhead. Additionally, the architecture will be extended toward a distributed multi-node topology—separating public-facing decoy instances from the detection and response control plane across distinct networks using the hybrid ML-KEM-768 PKI channel—alongside upcoming operational features such as expanded multi-service deception coverage, persistent telemetry storage, automated alerting/reporting capabilities, persistent `AF_PACKET` DAQ streaming for Snort, `XDP`/`eBPF` edge filtering, and constrained LLM decoy synthesis.

---

## 12. License

This project is licensed under the **MIT License** — see the [`LICENSE`](LICENSE) file for full details.
