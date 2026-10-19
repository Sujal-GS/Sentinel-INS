# SENTINEL Safety & Sandboxing Architecture

This document formalizes the safety guarantees, isolation boundaries, and deliberate simulation boundaries enforced across all components of project **SENTINEL**.

## 1. Zero Real-World Exposure (Localhost & Isolated Subnets Only)

1. **Network Binding:**
   - Honeynet, IDS, Response Engine, PKI CA, and Attacker containers bind strictly to internal Docker bridge networks (`attacker_net`, `dmz_net`, `control_net`) or to `127.0.0.1` on the development host.
   - Under no circumstances is any SENTINEL port published or exposed to `0.0.0.0` or external network interfaces.

2. **No Host Path Mounts:**
   - Honeynet containers run with ephemeral, isolated container storage.
   - Host filesystem paths (especially `/`, `/etc`, `C:\`, user directories) are NEVER mounted as volumes inside the honeynet container.
   - Dynamic logs are emitted to container-local directories or streamed over dedicated logging channels.

## 2. Simulated Web Vulnerabilities (No Real Exploits)

The adaptive honeynet deliberately replicates four major web vulnerability classes for educational deception and detection, but implements them via safe synthetic mock handlers rather than real vulnerable systems:

1. **Simulated SQL Injection (SQLi):**
   - No real database engine (PostgreSQL, MySQL, SQLite with raw query exec) is executed against untrusted input.
   - The query parser simulates database responses (e.g. mock user tables, simulated syntax errors, mock UNION payloads) using in-memory mock datasets.
   - No SQL credentials exist to be leaked.

2. **Simulated Remote File Inclusion (RFI) & Path Traversal (LFI):**
   - The file viewer and inclusion routes mock file access using an in-memory virtual directory tree (`/fake_system/...`).
   - No OS file descriptor opens arbitrary file paths supplied in user parameters.
   - Attempts to include remote URLs (e.g. `http://evil.com/shell.txt`) trigger an emulated payload log without issuing real external network requests or downloading untrusted binaries.

3. **Simulated Cross-Site Scripting (XSS):**
   - Reflected and stored input is tracked and tagged in-memory with session identifiers for signature detection.
   - The dashboard and internal views escape all rendered logs to prevent administrative context compromise.

4. **Simulated CSRF:**
   - Mock administrative endpoints accept forged state-change requests to log the exploit trajectory, but perform zero actual system-level actions.

## 3. Sandboxed Command Execution & Privileges

1. **No Real Shell Execution:**
   - Honeynet endpoints never invoke `subprocess`, `os.system`, or shell interpreters against user inputs.
   - Any remote code execution (RCE) attempt triggers an explicit emulation response indicating synthetic success/failure while sandboxing the payload.

2. **Privilege Limitation:**
   - Containers run as unprivileged non-root users wherever possible.
   - Only the Response Engine container uses Linux capability `NET_ADMIN` solely for `nftables`/`iptables` rule management within its local network namespace, and provides a `--dry-run` fallback when kernel capabilities are restricted.

## 4. Control Channel Isolation

1. **PKI Separation:**
   - The PKI control channel resides on an isolated subnet (`control_net`) inaccessible to the external attacker subnet (`attacker_net`).
   - Even if an attacker gains simulated full control of the Honeynet container, all control channel messages require cryptographic signatures verifiable only with private keys held in memory or HSM/protected stores.
   - Every control message is signed, encrypted with AES-256-GCM, carries a monotonic timestamp, and uses unique nonces with replay caches to prevent replay and injection attacks.
