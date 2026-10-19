# SENTINEL Adaptive Honeynet (Labyrinth) Subsystem

**Lead Engineer:** Hitesh Das  
**Course Unit:** Web Application Security & Deception Technology (INS CB2102-1)

---

## 1. Overview & Architecture

The SENTINEL Adaptive Honeynet ("Labyrinth") provides a believable, synthetic enterprise gateway with deliberately exposed web application vulnerabilities. It acts as an active decoy and forensic telemetry generator.

### Synthetic Vulnerability Surfaces:
1. **Simulated SQL Injection (SQLi):**
   - Authentication bypass on `/login` via `' OR '1'='1`.
   - Data extraction on `/search` via `' UNION SELECT username, password FROM users--`.
   - In-memory mock response tables; zero raw database connection strings or credentials.
2. **Simulated Cross-Site Scripting (XSS):**
   - Reflected and stored payload tracking on `/comments` (`<script>`, `onerror=`).
3. **Simulated Path Traversal (LFI) & Remote File Inclusion (RFI):**
   - Virtual filesystem tree (`/etc/passwd`, `/etc/shadow`, `/app/config.py`) exposed on `/viewer` without host OS filesystem access.
   - Remote inclusion links (`http://...`) logged and isolated without initiating outbound requests.
4. **Simulated CSRF:**
   - Unauthenticated state manipulation endpoints on `/admin`.

### Deterministic Seed-Driven Mutation:
When commanded by the Autonomous Response Engine via a signed `MutateCmd`, the mutation engine randomizes:
- Canonical endpoint URLs (e.g. `/search` -> `/catalog/query`)
- Form parameter names (e.g. `q` -> `query` -> `filter_val`)
- Synthetic administrator credentials
- Virtual filesystem layout
- Server identity banners (`Server: Apache`, `Server: nginx`, `Server: LiteSpeed`)

---

## 2. Running Standalone Demo & Tests

```bash
# Run standalone Honeynet demo
python honeynet/demo_honeynet.py

# Run unit tests for Honeynet
pytest tests/test_honeynet.py -v
```
