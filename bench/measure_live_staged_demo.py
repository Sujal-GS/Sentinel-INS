#!/usr/bin/env python3
"""
Benchmark 30 consecutive live runs of the SENTINEL closed-loop staged demo.
Measures per-hop latency with live kernel nftables actuation and native Snort 2.9.20 GRE detection.
Outputs mean, std, 95% confidence intervals, and per-hop breakdown.
"""

from __future__ import annotations

import csv
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time
import numpy as np

if sys.platform == "win32":
    cmd = [
        "wsl", "-u", "root", "-d", "Ubuntu", "--",
        "python3", "/mnt/c/CORE/INS MAIN PROJECT/bench/measure_live_staged_demo.py", *sys.argv[1:]
    ]
    res = subprocess.run(cmd)
    sys.exit(res.returncode)

# Linux execution
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
import threading

from honeynet.mutation import MutationEngine
from ids.detector import IntegratedDetector
from ids.snort.native_snort import NativeSnortEngine
from pki.ca import SentinelCA
from pki.channel import SecureChannelEndpoint
from pki.hybrid_pqc import HybridPQCKeyExchange
from response.dispatcher import ResponseDispatcher
from response.firewall import NftablesDriver
from response.policy import ResponsePolicy
from schema.models import ActionType, AttackStage, Verdict

RESULTS_DIR = Path("/mnt/c/CORE/INS MAIN PROJECT/bench/results")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


class DummyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format, *args):
        pass


def calculate_stats(data: list[float]) -> dict[str, float]:
    n = len(data)
    if n == 0:
        return {"mean": 0.0, "std": 0.0, "ci95": 0.0, "min": 0.0, "max": 0.0}
    mean = float(np.mean(data))
    std = float(np.std(data, ddof=1)) if n > 1 else 0.0
    ci95 = 1.96 * (std / math.sqrt(n)) if n > 1 else 0.0
    return {
        "mean": round(mean, 3),
        "std": round(std, 3),
        "ci95": round(ci95, 3),
        "min": round(float(np.min(data)), 3),
        "max": round(float(np.max(data)), 3),
    }


def measure_network_rtt(n_samples: int = 100) -> dict[str, float]:
    """Measure real Linux loopback TCP connect/exchange RTT across n_samples."""
    import socket
    port = 58999
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)

    rtts = []
    def srv_worker():
        for _ in range(n_samples):
            conn, _ = srv.accept()
            conn.recv(16)
            conn.sendall(b"PONG")
            conn.close()

    th = threading.Thread(target=srv_worker, daemon=True)
    th.start()

    time.sleep(0.1)
    for _ in range(n_samples):
        t0 = time.perf_counter()
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli.connect(("127.0.0.1", port))
        cli.sendall(b"PING")
        cli.recv(16)
        cli.close()
        rtts.append((time.perf_counter() - t0) * 1000.0)

    srv.close()
    return calculate_stats(rtts)


def run_live_staged_benchmark(n_runs: int = 30):
    print("=" * 75)
    print(f"BENCHMARK: 30-RUN LIVE CLOSED-LOOP STAGED DEMO LATENCY MEASUREMENT")
    print("=" * 75)

    attacker_ip = "172.28.1.105"
    subprocess.run(["ip", "addr", "add", f"{attacker_ip}/32", "dev", "lo"], stderr=subprocess.DEVNULL)
    subprocess.run(["nft", "delete", "table", "inet", "sentinel_filter"], stderr=subprocess.DEVNULL)

    # Initialize components
    mutation_engine = MutationEngine(initial_seed=1000)
    native_snort = NativeSnortEngine()
    detector = IntegratedDetector()
    firewall_driver = NftablesDriver(dry_run=False)
    policy = ResponsePolicy()
    dispatcher = ResponseDispatcher(firewall_driver=firewall_driver, policy=policy)

    # PKI setup
    ca = SentinelCA()
    ca.initialize_hierarchy()
    ids_priv, ids_cert = ca.issue_service_cert("ids.sentinel.local")
    resp_priv, resp_cert = ca.issue_service_cert("response.sentinel.local")
    ids_ep = SecureChannelEndpoint("ids-01", ids_priv, ids_cert, ca)
    resp_ep = SecureChannelEndpoint("response-01", resp_priv, resp_cert, ca)

    init_cert, init_eph, init_pqc = ids_ep.initiate_hybrid_handshake()
    resp_cert_pem, resp_eph, resp_ct = resp_ep.accept_hybrid_handshake("ids-01", init_cert, init_eph, init_pqc)
    ids_ep.complete_hybrid_handshake("response-01", resp_cert_pem, resp_eph, resp_ct)

    det_times = []
    pki_times = []
    fw_times = []
    mut_times = []
    total_times = []

    csv_rows = []

    print(f"Executing {n_runs} full iterations in live Linux kernel netfilter mode...")
    for i in range(1, n_runs + 1):
        # 1. Detection hop: Real Snort 2.9 inspection + GBDT ML scoring
        t0_det = time.perf_counter()
        live_req = {
            "method": "GET",
            "path": "/search",
            "params": {"q": "books' UNION SELECT username, password FROM users--"},
            "src_ip": attacker_ip,
        }
        raw_alerts = native_snort.inspect_traffic([live_req])
        verdict = detector.process_request(
            session_id=f"sess-bench-{i}",
            client_ip=attacker_ip,
            method="GET",
            path="/search",
            params={"q": "books' UNION SELECT username, password FROM users--"},
            status_code=200,
        )
        t_det = (time.perf_counter() - t0_det) * 1000.0

        # 2. Hybrid PQC hop: ML-KEM-768 envelope signing and AES-256-GCM encryption
        t0_pki = time.perf_counter()
        envelope = ids_ep.encrypt_and_sign("response-01", verdict.model_dump())
        decrypted = resp_ep.verify_and_decrypt(envelope)
        t_pki = (time.perf_counter() - t0_pki) * 1000.0

        # 3. Live Kernel Firewall Actuation: nft element add
        t0_fw = time.perf_counter()
        rule, mutate_cmd = dispatcher.handle_verdict(verdict)
        t_fw = (time.perf_counter() - t0_fw) * 1000.0

        # 4. Honeynet surface mutation hop
        t0_mut = time.perf_counter()
        new_state = mutation_engine.mutate(50000 + i)
        t_mut = (time.perf_counter() - t0_mut) * 1000.0

        t_total = t_det + t_pki + t_fw + t_mut

        det_times.append(t_det)
        pki_times.append(t_pki)
        fw_times.append(t_fw)
        mut_times.append(t_mut)
        total_times.append(t_total)

        csv_rows.append({
            "run": i,
            "detection_ms": round(t_det, 3),
            "pki_ms": round(t_pki, 3),
            "firewall_live_ms": round(t_fw, 3),
            "mutation_ms": round(t_mut, 3),
            "total_ms": round(t_total, 3),
        })

        # Remove rule to keep table clean for next iteration
        firewall_driver.remove_rule(rule.rule_id)

        if i % 5 == 0 or i == n_runs:
            print(f"  Iteration {i:2d}/{n_runs}: Det={t_det:6.2f}ms | PKI={t_pki:5.2f}ms | FW={t_fw:5.2f}ms | Mut={t_mut:5.3f}ms | Total={t_total:6.2f}ms")

    # Measure real Linux loopback TCP RTT
    print("\nMeasuring Linux loopback TCP RTT across 100 connections...")
    net_rtt = measure_network_rtt(100)
    print(f"  Loopback TCP RTT: Mean = {net_rtt['mean']} ms, Std = {net_rtt['std']} ms")

    summary = {
        "n_runs": n_runs,
        "detection_ms": calculate_stats(det_times),
        "hybrid_pqc_ms": calculate_stats(pki_times),
        "firewall_live_ms": calculate_stats(fw_times),
        "mutation_ms": calculate_stats(mut_times),
        "total_turnaround_ms": calculate_stats(total_times),
        "loopback_tcp_rtt_ms": net_rtt,
    }

    # Write CSV
    csv_file = RESULTS_DIR / "staged_demo_30runs.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(csv_rows[0].keys()))
        writer.writeheader()
        writer.writerows(csv_rows)

    # Write JSON
    json_file = RESULTS_DIR / "staged_demo_30runs.json"
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n" + "=" * 75)
    print("30-RUN STATISTICAL SUMMARY (LIVE KERNEL MODE):")
    print("=" * 75)
    print(f"1. Detection & Scoring (Snort 2.9 + GBDT) : {summary['detection_ms']['mean']:.2f} ± {summary['detection_ms']['std']:.2f} ms")
    print(f"2. Hybrid PQC Control Channel (ML-KEM-768): {summary['hybrid_pqc_ms']['mean']:.2f} ± {summary['hybrid_pqc_ms']['std']:.2f} ms")
    print(f"3. Live Kernel Firewall (nftables element): {summary['firewall_live_ms']['mean']:.2f} ± {summary['firewall_live_ms']['std']:.2f} ms")
    print(f"4. Surface Mutation (Seed-driven MTD)     : {summary['mutation_ms']['mean']:.3f} ± {summary['mutation_ms']['std']:.3f} ms")
    print(f"---------------------------------------------------------------------------")
    print(f"TOTAL CLOSED-LOOP TURNAROUND               : {summary['total_turnaround_ms']['mean']:.2f} ± {summary['total_turnaround_ms']['std']:.2f} ms")
    print(f"Measured Linux Loopback TCP RTT            : {net_rtt['mean']:.3f} ± {net_rtt['std']:.3f} ms")
    print("=" * 75)

    # Clean up firewall table
    firewall_driver.flush_all()


if __name__ == "__main__":
    run_live_staged_benchmark(30)
