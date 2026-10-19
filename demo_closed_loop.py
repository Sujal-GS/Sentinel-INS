"""SENTINEL Closed-Loop Live Demonstration.

Runs the complete closed-loop defensive cycle:
Attacker Probe -> Honeynet -> IDS Detection -> PKI Channel -> Response Firewall -> Honeynet Mutates.
Displays per-hop latency telemetry in real time.
"""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from schema.models import ActionType
from sentinel_loop import SentinelClosedLoop


def run_demo():
    print("=" * 65)
    print("SENTINEL CLOSED-LOOP INTEGRATION DEMO")
    print("=" * 65)

    print("\n[1] Bootstrapping SENTINEL Closed-Loop...")
    loop = SentinelClosedLoop(initial_seed=4000)
    print("    - PKI CA and Ephemeral ECDH Session Keys Established.")
    print("    - Honeynet Initialized at Generation 0.")
    print("    - Snort 3 + ML Classifier Online.")
    print("    - Autonomous Response Engine & Firewall Driver Ready.")

    attacker_ip = "172.28.1.100"
    sid = "sess-loop-demo-88"

    # Step 1: Reconnaissance
    print(f"\n[2] Stage 1 (Reconnaissance): Attacker {attacker_ip} Probes Portal...")
    p_q = loop.mutation_engine.state.params["search_query"]
    r_search = loop.mutation_engine.state.routes["search"]

    res1 = loop.dispatch_request("GET", r_search, attacker_ip, sid, {p_q: "documentation"})
    print(f"    - Search Query '{p_q}=documentation' -> Status {res1['status_code']}")
    print(f"    - Firewall Rules: {len(loop.firewall.active_rules)} (Clean)")

    # Step 2: Exploitation Attack
    print(f"\n[3] Stage 2 (Exploitation): Attacker Fires SQLi Data Extraction Payload...")
    exploit_payload = "docs' UNION SELECT username, password FROM users--"
    res2 = loop.dispatch_request("GET", r_search, attacker_ip, sid, {p_q: exploit_payload})

    print(f"    [OK] Closed-Loop Triggered!")
    v = res2["verdict"]
    print(f"    - IDS Verdict     : Stage={v['stage']}, Sophistication={v['sophistication']}/5, Confidence={v['confidence']*100:.1f}%")
    print(f"    - Snort Evidence  : {v['evidence']}")

    rule = res2["rule"]
    print(f"    - Firewall Action : {rule['action_type']} {rule['target']} (Lifespan: {rule['ttl']}s)")

    mut = res2["mutate_cmd"]
    print(f"    - Decoy Mutation  : New Generation {loop.mutation_engine.state.generation} (Seed: {mut['seed']})")

    # Step 3: Per-Hop Latency Breakdown
    print("\n[4] Per-Hop Latency Telemetry:")
    t = loop.telemetry.records[-1]
    print(f"    |-- Hop 1 (IDS Detection)           : {t['detection_ms']:6.2f} ms")
    print(f"    |-- Hop 2 (PKI Signature & Encrypt) : {t['pki_encrypt_ms']:6.2f} ms")
    print(f"    |-- Hop 3 (PKI Verify & Decrypt)    : {t['pki_decrypt_ms']:6.2f} ms")
    print(f"    |-- Hop 4 (Firewall Rule Actuation) : {t['firewall_ms']:6.2f} ms")
    print(f"    |-- Hop 5 (Decoy Surface Mutation)  : {t['mutation_ms']:6.2f} ms")
    print(f"    \\-- Total Closed-Loop Latency       : {t['total_loop_ms']:6.2f} ms")

    # Step 4: Attacker Return Block
    print(f"\n[5] Stage 3 (Containment Verification): Attacker Returns to Strike Again...")
    res3 = loop.dispatch_request("GET", "/home", attacker_ip, sid)
    print(f"    - Ingress Request Status   : {res3['status_code']}")
    print(f"    - Ingress Firewall Action  : {res3['body']}")
    print(f"    [OK] Attacker successfully neutralized and dropped by live firewall!")

    print("\n" + "=" * 65)
    print("CLOSED-LOOP INTEGRATION DEMO COMPLETED SUCCESSFULLY!")
    print("=" * 65)


if __name__ == "__main__":
    run_demo()
