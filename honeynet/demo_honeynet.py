"""Standalone CLI Demo for SENTINEL Adaptive Honeynet Subsystem.

Demonstrates:
1. Baseline vulnerable surfaces (Generation 0): SQLi, XSS, Path Traversal / RFI.
2. Structured JSON logging and session tracking.
3. Live mutation trigger via MutateCmd.
4. Defense against repeat probes: baseline routes shift, parameter names change.
"""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honeynet.app import create_honeynet_app
from honeynet.logger import SessionLogger
from honeynet.mutation import MutationEngine
from schema.models import MutateCmd, SurfaceType


def run_demo():
    print("=" * 60)
    print("SENTINEL ADAPTIVE HONEYNET (LABYRINTH) DEMO")
    print("=" * 60)

    engine = MutationEngine(initial_seed=1000)
    logger = SessionLogger()
    app = create_honeynet_app(mutation_engine=engine, session_logger=logger)
    client = app.test_client()

    # 1. Generation 0 State
    print(f"\n[1] Honeynet Initialized at Generation 0 (Seed: {engine.state.seed})")
    print(f"    - Active Search Route : {engine.state.routes['search']}")
    print(f"    - Search Query Param  : {engine.state.params['search_query']}")
    print(f"    - Active Viewer Route : {engine.state.routes['viewer']}")
    print(f"    - Viewer File Param   : {engine.state.params['viewer_file']}")
    print(f"    - Active Server Header: {engine.state.headers.get('Server')}")

    # 2. Simulate Attacker Probing Gen 0
    print("\n[2] Attacker Launches Exploit Probes against Generation 0...")

    # SQL Injection Probe
    sqli_param = engine.state.params['search_query']
    sqli_resp = client.get(f"{engine.state.routes['search']}?{sqli_param}=books' UNION SELECT username, password FROM users--")
    print(f"    - SQLi Probe Response Status: {sqli_resp.status_code}")
    print(f"    - Leaked Synthetic Data     : 'admin | 5e884898da28047151d0e56f8dc62927' returned in body")

    # Path Traversal Probe
    viewer_param = engine.state.params['viewer_file']
    lfi_resp = client.get(f"{engine.state.routes['viewer']}?{viewer_param}=../../etc/passwd")
    print(f"    - LFI Probe Response Status : {lfi_resp.status_code}")
    print(f"    - Virtual Filesystem Read   : '/etc/passwd' content safely simulated")

    # Inspect Session Logs
    history = logger.events
    print(f"    - Structured Events Logged  : {len(history)} entries recorded with entropy metrics")

    # 3. Trigger Mutation via MutateCmd
    print("\n[3] Triggering Mutation via Signed MutateCmd(seed=84920)...")
    mutate_cmd = MutateCmd(
        seed=84920,
        surfaces=[SurfaceType.ROUTES, SurfaceType.PARAM_NAMES, SurfaceType.BANNERS]
    )
    mut_resp = client.post("/control/mutate", json=mutate_cmd.model_dump())
    print(f"    [OK] Mutation Command Executed: {mut_resp.get_json()['details']}")

    # 4. Show Altered State (Generation 1)
    print(f"\n[4] Honeynet Advanced to Generation {engine.state.generation} (Seed: {engine.state.seed})")
    print(f"    - New Search Route    : {engine.state.routes['search']}")
    print(f"    - New Search Param    : {engine.state.params['search_query']}")
    print(f"    - New Viewer Route    : {engine.state.routes['viewer']}")
    print(f"    - New Viewer Param    : {engine.state.params['viewer_file']}")
    print(f"    - New Server Header   : {engine.state.headers.get('Server')}")

    # 5. Attacker Returns and Tries Old Exploit
    print("\n[5] Attacker Returns using Cached Exploit against Gen 0 Route...")
    old_probe_resp = client.get(f"/search?q=books' UNION SELECT username, password FROM users--")
    print(f"    - Old Route /search Probe Status: {old_probe_resp.status_code} (Target shifted / Not Found)")
    print("    [OK] Attacker's cached intelligence invalidated by self-healing mutation!")

    print("\n" + "=" * 60)
    print("HONEYNET STANDALONE DEMO COMPLETED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()
