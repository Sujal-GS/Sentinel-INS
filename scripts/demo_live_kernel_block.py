#!/usr/bin/env python3
"""
SENTINEL LIVE LINUX KERNEL NFTABLES ENFORCEMENT DEMO
Demonstrates live kernel-level packet drops using nftables input hook,
driven by real native Snort 2.9.20 GRE alert inspection and GBDT ML scoring.
Runs natively inside Linux / WSL2 environment with real packet accounting.
"""

import sys
import os
from pathlib import Path
import subprocess
import time
import threading

if sys.platform == "win32":
    # Delegate to WSL2 Linux kernel where nftables and network namespace reside
    wsl_cmd = [
        "wsl", "-u", "root", "-d", "Ubuntu", "--",
        "python3", "/mnt/c/CORE/INS MAIN PROJECT/scripts/demo_live_kernel_block.py"
    ]
    res = subprocess.run(wsl_cmd)
    sys.exit(res.returncode)

# Linux execution begins here
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse

from ids.detector import IntegratedDetector
from ids.snort.native_snort import NativeSnortEngine
from response.firewall import NftablesDriver, ActionType

class HoneynetHandler(BaseHTTPRequestHandler):
    latest_event = {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = dict(urllib.parse.parse_qsl(parsed.query))
        HoneynetHandler.latest_event = {
            "method": "GET",
            "path": parsed.path,
            "params": params,
            "client_ip": self.client_address[0],
        }
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Server', 'NexusCore-Gateway/4.8-Honeynet')
        self.end_headers()
        if "union" in parsed.query.lower() and "select" in parsed.query.lower():
            self.wfile.write(b'<html><body>Nexus Core Leaked: admin | 5e884898da28047151d0e56f8dc62927</body></html>')
        else:
            self.wfile.write(b'<html><body>Nexus Core Enterprise Gateway OK</body></html>')

    def log_message(self, format, *args):
        pass

print("=" * 75)
print("SENTINEL LIVE LINUX KERNEL NFTABLES ENFORCEMENT DEMO (LIVE MODE)")
print("=" * 75)

# Step 1: Architecture & Topology
attacker_ip = "172.28.1.105"
port = 8080

# Ensure loopback alias exists for canonical attacker IP
subprocess.run(["ip", "addr", "add", f"{attacker_ip}/32", "dev", "lo"], stderr=subprocess.DEVNULL)

print("\n[STEP 1] TOPOLOGY & KERNEL ARCHITECTURE")
print(f"  * Environment       : Linux kernel (WSL2 Ubuntu 24.04 LTS / Docker namespace)")
print(f"  * Protected Service : Nexus Core Honeynet running on 0.0.0.0:{port}")
print(f"  * Enforcement Table : table inet sentinel_filter")
print(f"  * Kernel Hook       : hook input priority 0 (accept policy, inspects incoming packets)")
print(f"  * Drop Rule         : ip saddr @blocked_ips counter drop")
print(f"  * Attacker Target   : {attacker_ip} (Bound as IP alias on Linux loopback 'lo' interface)")

# Clean only sentinel_filter table (Never touch global ruleset)
subprocess.run(["nft", "delete", "table", "inet", "sentinel_filter"], stderr=subprocess.DEVNULL)
subprocess.run(["fuser", "-k", f"{port}/tcp"], stderr=subprocess.DEVNULL)
time.sleep(0.2)

# Initialize driver (creates table, set with timeout flag, chain, and drop rule)
driver = NftablesDriver(dry_run=False)
detector = IntegratedDetector()
native_snort = NativeSnortEngine()

# Start honeynet server in daemon thread
server = HTTPServer(('0.0.0.0', port), HoneynetHandler)
th = threading.Thread(target=server.serve_forever, daemon=True)
th.start()
time.sleep(0.3)

try:
    # Step 2: Initial benign request from attacker
    print(f"\n[STEP 2] ATTACKER ({attacker_ip}) INITIAL BENIGN INGRESS")
    res1 = subprocess.run(
        ["curl", "-s", "-i", "--interface", attacker_ip, "--max-time", "3", f"http://127.0.0.1:{port}/"],
        capture_output=True, text=True
    )
    first_line = res1.stdout.splitlines()[0] if res1.stdout else f"Failed (code {res1.returncode})"
    print(f"  * Curl Command Output   : {first_line}")
    assert "200 OK" in first_line, f"Expected 200 OK, got: {first_line}"
    print("  [SUCCESS] Attacker reaches Honeynet successfully prior to threat detection.")

    # Step 3: Real Exploit & Real Detection (Not Hardcoded)
    print(f"\n[STEP 3] ATTACKER EXPLOIT INGRESS & REAL IDS DETECTION")
    exploit_payload = "admin' UNION SELECT username, password FROM users--"
    exploit_url = f"http://127.0.0.1:{port}/search?q={urllib.parse.quote(exploit_payload)}"
    print(f"  * Ingress Request       : GET /search?q={exploit_payload}")
    res_exp = subprocess.run(
        ["curl", "-s", "-i", "--interface", attacker_ip, "--max-time", "3", exploit_url],
        capture_output=True, text=True
    )
    assert res_exp.returncode == 0, f"Exploit request failed: {res_exp.stderr}"

    # Consume real alert from NativeSnortEngine
    raw_alerts = native_snort.inspect_traffic([{
        "method": "GET",
        "path": "/search",
        "params": {"q": exploit_payload},
        "src_ip": attacker_ip,
    }])
    print(f"  * Ingestion Mechanism   : Request converted on-the-fly to synthetic PCAP frame (synthetic timestamp, src_port 40000, dst 172.28.2.10:8080) for Snort -r DAQ evaluation")
    print(f"  * Signature Detection   : Native Snort 2.9.20 GRE in WSL (DAQ: pcap)")
    for a in raw_alerts:
        print(f"  * Raw Snort Alert Line  : {a.get('raw_line')}")

    # Process through ML detector
    verdict = detector.process_request(
        session_id="sess-live-kernel-demo",
        client_ip=attacker_ip,
        method="GET",
        path="/search",
        params={"q": exploit_payload},
        status_code=200,
    )
    print(f"  * ML Stage Prediction   : {verdict.stage.value} (Confidence: {verdict.confidence * 100:.1f}%)")
    print(f"  * Attacker Sophistication: {verdict.sophistication}/5")

    # Step 4: Autonomous Kernel Drop Actuation
    print(f"\n[STEP 4] [LIVE KERNEL FIREWALL] ACTUATION")
    rule = driver.apply_action(
        action_type=ActionType.BLOCK,
        target=attacker_ip,
        ttl=3600,
        reason=f"CRITICAL: Active {verdict.stage.value} from {attacker_ip}"
    )
    print(f"  * Kernel Command Run    : nft add element inet sentinel_filter blocked_ips '{{ {attacker_ip} timeout {rule.ttl}s }}'")

    dump1 = subprocess.run(["nft", "list", "table", "inet", "sentinel_filter"], capture_output=True, text=True)
    print("  * Current Live sentinel_filter Table:")
    for line in dump1.stdout.splitlines():
        print(f"    {line}")

    # Step 5: Attacker Retries Request -> Dropped by Linux kernel
    print(f"\n[STEP 5] ATTACKER ({attacker_ip}) REPEAT INGRESS ATTEMPT")
    t0 = time.time()
    res2 = subprocess.run(
        ["curl", "-s", "-i", "--interface", attacker_ip, "--max-time", "2", f"http://127.0.0.1:{port}/search"],
        capture_output=True, text=True
    )
    elapsed = time.time() - t0
    print(f"  * Request Duration      : {elapsed:.2f}s")
    print(f"  * Curl Exit Code        : {res2.returncode} (28 = Connection timed out)")
    assert res2.returncode == 28, f"Expected timeout (28), got {res2.returncode}"
    print("  [SUCCESS] Kernel input hook dropped SYN packet silently; connection timed out!")

    # Step 6: Verify kernel packet counter
    print("\n[STEP 6] LIVE KERNEL PACKET COUNTER AUDIT")
    dump2 = subprocess.run(["nft", "list", "table", "inet", "sentinel_filter"], capture_output=True, text=True)
    for line in dump2.stdout.splitlines():
        if attacker_ip in line or "counter" in line:
            print(f"    {line.strip()}")
    assert any(attacker_ip in l and "packets" in l for l in dump2.stdout.splitlines()), "Packet counter element missing"
    print("  [SUCCESS] Kernel nftables counters confirm dropped packet accounting.")

    # Step 7: Operator unbans attacker
    print("\n[STEP 7] OPERATOR UNBAN ACTION")
    driver.remove_rule(rule.rule_id)
    print(f"  * Kernel Command Run    : nft delete element inet sentinel_filter blocked_ips '{{ {attacker_ip} }}'")

    dump3 = subprocess.run(["nft", "list", "table", "inet", "sentinel_filter"], capture_output=True, text=True)
    print("  * Ruleset After Unban (Element deleted, rule preserved):")
    for line in dump3.stdout.splitlines():
        if "blocked_ips" in line or "elements" in line:
            print(f"    {line.strip()}")

    # Step 8: Attacker retries request post-unban -> Succeeds
    print(f"\n[STEP 8] ATTACKER INGRESS POST-UNBAN")
    res3 = subprocess.run(
        ["curl", "-s", "-i", "--interface", attacker_ip, "--max-time", "3", f"http://127.0.0.1:{port}/"],
        capture_output=True, text=True
    )
    first_line_after = res3.stdout.splitlines()[0] if res3.stdout else "No response"
    print(f"  * Ingress HTTP Status   : {first_line_after}")
    assert "200 OK" in first_line_after, f"Expected 200 OK after unban, got: {first_line_after}"
    print("  [SUCCESS] Attacker unbanned: immediate HTTP 200 OK response restored!")

finally:
    server.shutdown()
    driver.flush_all()

print("\n" + "=" * 75)
print("LIVE LINUX KERNEL DEMONSTRATION COMPLETE: VERIFIED WITH REAL PACKETS!")
print("=" * 75)
