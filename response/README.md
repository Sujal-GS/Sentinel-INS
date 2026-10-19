# SENTINEL Autonomous Response Engine (Neutralization) Subsystem

**Lead Engineer:** Prithvik K S  
**Course Unit:** Firewalls, Network Segmentation, and Automated Defense (INS CB2102-1)

---

## 1. Overview & Architecture

The Autonomous Response Engine receives signed intrusion verdicts from the IDS over the PKI channel and immediately applies policy actions to the firewall:
- **BLOCK:** Drop all ingress packets from an aggressive or exploiting attacker.
- **THROTTLE:** Rate-limit suspicious probes to mitigate brute-force and rapid recon.
- **REDIRECT:** Quietly divert scanner traffic into the Labyrinth honeynet.
- **MUTATE:** Dispatch a signed `MutateCmd` back to the honeynet upon detecting exploitation so the honeynet immediately regenerates its attack surface.

### Safety & Reliability Guarantees:
- **Safelist Immunity:** Hardcoded exclusion prevents blocking loopback (`127.0.0.1`), control network (`172.28.3.0/24`), management IPs, or critical DNS resolvers.
- **Idempotency:** Repeated identical alerts refresh existing TTLs without polluting the filter tables.
- **TTL Reaper:** Automatic expiration of containment rules prevents permanent starvation.
- **Rollback:** Transaction history enables one-step rollback of erroneous or tested modifications.
- **Driver Abstraction:** High-performance `DryRunDriver` (in-memory simulation) plus native Linux `IptablesDriver` and `NftablesDriver`.

---

## 2. Running Standalone Demo & Tests

```bash
# Run standalone Response Engine demo
python response/demo_response.py

# Run unit tests for Response Engine
pytest tests/test_response.py -v
```
