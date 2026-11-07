#!/usr/bin/env python3
"""
Exercise the live running Dashboard HTTP server on port 8000 with real HTTP POST calls,
real loopback socket traffic, real kernel packet drops, and real nft monitor event logging.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

if sys.platform == "win32":
    cmd = [
        "wsl", "-u", "root", "-d", "Ubuntu", "--",
        "python3", "/mnt/c/CORE/INS MAIN PROJECT/scripts/test_live_dashboard_http_e2e.py", *sys.argv[1:]
    ]
    res = subprocess.run(cmd)
    sys.exit(res.returncode)

# Linux execution
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import urllib.request
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from werkzeug.serving import make_server
from dashboard.app import create_dashboard_app


class DummyHoneynet(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Nexus Core Honeynet Active")

    def log_message(self, format, *args):
        pass


def main():
    print("=" * 75)
    print("LIVE RUNNING DASHBOARD HTTP END-TO-END VERIFICATION (LINUX KERNEL)")
    print("=" * 75)

    # 1. Clean stale processes and tables
    subprocess.run(["nft", "delete", "table", "inet", "sentinel_filter"], stderr=subprocess.DEVNULL)
    subprocess.run(["fuser", "-k", "8000/tcp"], stderr=subprocess.DEVNULL)
    subprocess.run(["fuser", "-k", "8080/tcp"], stderr=subprocess.DEVNULL)
    time.sleep(0.3)

    # 2. Start nft monitor FIRST so it captures table creation, set creation, element add, packet drop, and teardown
    mon_log_path = Path("/mnt/c/CORE/INS MAIN PROJECT/bench/results/dashboard_nft_monitor.log")
    mon_log_path.parent.mkdir(parents=True, exist_ok=True)
    mon_file = open(mon_log_path, "w", encoding="utf-8")
    mon = subprocess.Popen(
        ["nft", "monitor"],
        stdout=mon_file, stderr=subprocess.STDOUT
    )
    time.sleep(0.5)

    # 3. Start honeynet server on port 8080
    h_server = HTTPServer(('0.0.0.0', 8080), DummyHoneynet)
    th_h = threading.Thread(target=h_server.serve_forever, daemon=True)
    th_h.start()

    # 4. Start dashboard app server on 127.0.0.1:8000
    app = create_dashboard_app()
    dash_srv = make_server("127.0.0.1", 8000, app, threaded=True)
    th_dash = threading.Thread(target=dash_srv.serve_forever, daemon=True)
    th_dash.start()
    time.sleep(0.8)

    attacker_ip = None
    try:
        # Step A: Real HTTP POST to live running Dashboard server (port 8000)
        print("\n[1] Sending HTTP POST /api/simulate_attack (SQLi) to http://127.0.0.1:8000...")
        req = urllib.request.Request(
            "http://127.0.0.1:8000/api/simulate_attack",
            data=json.dumps({"vector": "sqli"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        attacker_ip = data["attacker_ip"]
        rule = data["rule"]
        print(f"  * Dashboard Response    : HTTP 200 OK")
        print(f"  * Neutralized Attacker  : {attacker_ip}")
        print(f"  * Kernel Action Applied : {rule['action_type']} (TTL: {rule['ttl']}s)")

        # Step B: Alias attacker IP on Linux loopback
        subprocess.run(["ip", "addr", "add", f"{attacker_ip}/32", "dev", "lo"], stderr=subprocess.DEVNULL)
        time.sleep(0.2)

        # Step C: Send repeat HTTP request from the blocked attacker IP to port 8080
        print(f"\n[2] Attacker ({attacker_ip}) attempts repeat ingress against port 8080...")
        t0 = time.time()
        res_curl = subprocess.run(
            ["curl", "-s", "-i", "--interface", attacker_ip, "--max-time", "2", "http://127.0.0.1:8080/"],
            capture_output=True, text=True
        )
        elapsed = time.time() - t0
        print(f"  * Request Duration      : {elapsed:.2f}s")
        print(f"  * Curl Exit Code        : {res_curl.returncode} (28 = Connection timed out)")
        assert res_curl.returncode == 28, f"Expected kernel timeout (28), got {res_curl.returncode}"
        print("  [SUCCESS] Linux kernel input hook dropped packets silently!")

        dump_cnt = subprocess.run(["nft", "list", "set", "inet", "sentinel_filter", "blocked_ips"], capture_output=True, text=True)
        for line in dump_cnt.stdout.splitlines():
            if attacker_ip in line or "counter" in line:
                print(f"    {line.strip()}")

        # Step D: Unban / Flush rules via real HTTP POST to live Dashboard server
        print("\n[3] Sending HTTP POST /api/flush_rule to http://127.0.0.1:8000...")
        req_flush = urllib.request.Request(
            "http://127.0.0.1:8000/api/flush_rule",
            data=json.dumps({"rule_id": "all"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req_flush, timeout=5) as resp:
            data_flush = json.loads(resp.read().decode("utf-8"))
        print(f"  * Dashboard Flush Msg   : {data_flush['message']}")

        time.sleep(0.8)

    finally:
        dash_srv.shutdown()
        h_server.shutdown()
        if attacker_ip:
            subprocess.run(["ip", "addr", "del", f"{attacker_ip}/32", "dev", "lo"], stderr=subprocess.DEVNULL)
        mon.terminate()
        mon.wait(timeout=2)
        mon_file.close()

    mon_out = mon_log_path.read_text(encoding="utf-8")
    print("\n" + "=" * 75)
    print("CAPTURED NETLINK KERNEL EVENTS FROM NFT MONITOR (FULL LIFECYCLE):")
    print("=" * 75)
    print(mon_out.strip())
    print("=" * 75)

    # Verify ruleset is clean
    ruleset_check = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True)
    assert "sentinel_filter" not in ruleset_check.stdout, "Table still found in ruleset after teardown"
    print("\n[SUCCESS] Kernel ruleset is 100% clean (no sentinel_filter table remaining)!")


if __name__ == "__main__":
    main()
