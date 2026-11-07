"""Native Snort 2.9 Execution Engine & Alert Parser.

Synthesizes network packet captures for incoming HTTP traffic, executes the
real native Snort binary (via local system or WSL2), parses Snort alert logs,
and feeds real alerts into the SENTINEL intrusion detection pipeline.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from typing import Any, Dict, List, Optional
import urllib.parse


class NativeSnortEngine:
    """Wrapper that invokes real native Snort binary and parses alert output."""

    def __init__(self, rules_file: Optional[Path] = None, use_wsl: bool = True):
        self.rules_file = rules_file or Path("ids/snort/rules/sentinel.rules")
        self.use_wsl = use_wsl
        self.snort_bin = self._find_snort_binary()
        self.conf_path = Path("/etc/snort/sentinel_snort.conf")

    def _find_snort_binary(self) -> Optional[str]:
        # Check native host PATH
        bin_path = shutil.which("snort")
        if bin_path:
            return bin_path
        # Check WSL
        if self.use_wsl and shutil.which("wsl"):
            try:
                res = subprocess.run(
                    ["wsl", "-d", "Ubuntu", "-u", "root", "--", "which", "snort"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode == 0 and res.stdout.strip():
                    return "wsl_snort"
            except Exception:
                pass
        return None

    @property
    def is_available(self) -> bool:
        return self.snort_bin is not None

    def _create_pcap_bytes(self, packets: List[Dict[str, Any]]) -> bytes:
        """Create a standard PCAP file in memory with Ethernet/IP/TCP headers."""
        # PCAP Global Header (24 bytes): magic, v2.4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
        pcap_header = struct.pack(
            "=IHHiIII",
            0xA1B2C3D4,  # magic number
            2,           # major version
            4,           # minor version
            0,           # thiszone
            0,           # sigfigs
            65535,       # snaplen
            1,           # linktype: LINKTYPE_ETHERNET
        )

        packet_records = bytearray()
        ts_sec = 1700000000
        ts_usec = 0

        for i, pkt in enumerate(packets):
            src_ip = pkt.get("src_ip", "172.28.1.100")
            dst_ip = pkt.get("dst_ip", "172.28.2.10")
            src_port = pkt.get("src_port", 40000 + (i % 1000))
            dst_port = pkt.get("dst_port", 8080)
            payload = pkt.get("payload", b"")

            # Ethernet header (14 bytes): Dst MAC, Src MAC, EtherType IPv4 (0x0800)
            eth = b"\x00\x11\x22\x33\x44\x55\x00\x66\x77\x88\x99\xAA\x08\x00"

            # IPv4 header (20 bytes)
            src_parts = [int(p) for p in src_ip.split(".")]
            dst_parts = [int(p) for p in dst_ip.split(".")]
            ip_tot_len = 20 + 20 + len(payload)
            ip_hdr = struct.pack(
                "!BBHHHBBH4B4B",
                0x45,         # Version 4, IHL 5
                0,            # DSCP/ECN
                ip_tot_len,   # Total Length
                1000 + i,     # Identification
                0x4000,       # Flags: Don't Fragment
                64,           # TTL
                6,            # Protocol TCP (6)
                0,            # Checksum (Snort ignores with -k none)
                *src_parts,
                *dst_parts,
            )

            # TCP header (20 bytes)
            tcp_hdr = struct.pack(
                "!HHIIBBHHH",
                src_port,
                dst_port,
                100000 + i * 1000,  # Sequence number
                0,                  # Ack number
                (5 << 4),           # Data offset (5 * 4 = 20 bytes)
                0x18,               # Flags: PSH | ACK
                65535,              # Window
                0,                  # Checksum
                0,                  # Urgent pointer
            )

            frame = eth + ip_hdr + tcp_hdr + payload
            caplen = len(frame)
            wirelen = len(frame)

            # PCAP Record Header (16 bytes)
            rec_hdr = struct.pack("=IIII", ts_sec + i, ts_usec, caplen, wirelen)
            packet_records.extend(rec_hdr + frame)

        return pcap_header + bytes(packet_records)

    def inspect_traffic(self, requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Inspect a batch of HTTP requests using real Snort binary."""
        if not self.is_available:
            return []

        # Convert requests to raw HTTP payloads
        packets = []
        for req in requests:
            method = req.get("method", "GET").upper()
            path = req.get("path", "/")
            params = req.get("params", {})
            headers = req.get("headers", {})
            src_ip = req.get("src_ip", "172.28.1.100")

            if method == "POST":
                body_parts = [f"{k}={v}" for k, v in params.items()]
                body_str = "&".join(body_parts)
                header_lines = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                if "User-Agent" not in headers:
                    header_lines += "User-Agent: Mozilla/5.0\r\n"
                header_lines += "Host: 172.28.2.10:8080\r\n"
                header_lines += "Content-Type: application/x-www-form-urlencoded\r\n"
                header_lines += f"Content-Length: {len(body_str.encode('utf-8'))}\r\n"
                http_data = f"{method} {path} HTTP/1.1\r\n{header_lines}\r\n{body_str}".encode("utf-8")
            else:
                query_str = "&".join(f"{k}={v}" for k, v in params.items())
                full_path = f"{path}?{query_str}" if query_str else path
                header_lines = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                if "User-Agent" not in headers:
                    header_lines += "User-Agent: Mozilla/5.0\r\n"
                header_lines += "Host: 172.28.2.10:8080\r\n"
                http_data = f"{method} {full_path} HTTP/1.1\r\n{header_lines}\r\n".encode("utf-8")
            packets.append({
                "src_ip": src_ip,
                "dst_ip": "172.28.2.10",
                "src_port": 40000 + (len(packets) % 10000),
                "dst_port": 8080,
                "payload": http_data,
            })

        pcap_bytes = self._create_pcap_bytes(packets)

        pcap_local_path = Path("ids/storage/traffic_batch.pcap")
        pcap_local_path.parent.mkdir(parents=True, exist_ok=True)
        pcap_local_path.write_bytes(pcap_bytes)

        # Write pcap to disk and run Snort
        if self.snort_bin == "wsl_snort":
            pcap_wsl_path = "/mnt/c/CORE/INS MAIN PROJECT/ids/storage/traffic_batch.pcap"
            cmd_str = f"snort -r '{pcap_wsl_path}' -c /etc/snort/sentinel_snort.conf -A console -q -k none"
            snort_cmd = [
                "wsl", "-d", "Ubuntu", "-u", "root", "--",
                "sh", "-c", cmd_str,
            ]
            res = subprocess.run(snort_cmd, capture_output=True, text=True, timeout=15)
            output = (res.stdout or "") + "\n" + (res.stderr or "")
        else:
            pcap_local_path = Path("ids/storage/traffic_batch.pcap")
            pcap_local_path.write_bytes(pcap_bytes)
            snort_cmd = [
                self.snort_bin, "-r", str(pcap_local_path), "-c", str(self.conf_path),
                "-A", "console", "-q", "-k", "none",
            ]
            res = subprocess.run(snort_cmd, capture_output=True, text=True, timeout=15)
            output = (res.stdout or "") + "\n" + (res.stderr or "")

        # Parse alerts: e.g. [**] [1:1000001:1] SENTINEL_SQLI: Union Select Exploit Attempt [**] [Classification: ...] [Priority: ...] {TCP} 172.28.1.100:44550 -> 172.28.2.10:8080
        alerts = []
        for line in output.splitlines():
            m = re.search(r'\[\*\*\]\s*\[\d+:(\d+):\d+\]\s*([^\[]+)\[\*\*\]', line)
            if m:
                sid = int(m.group(1))
                msg = m.group(2).strip()
                # Parse IP, port, and classification if available
                ip_match = re.search(r'\{TCP\}\s*([\d\.]+):(\d+)\s*->\s*([\d\.]+):(\d+)', line)
                src = ip_match.group(1) if ip_match else "unknown"
                src_port = int(ip_match.group(2)) if ip_match else 0
                alerts.append({
                    "sid": sid,
                    "msg": msg,
                    "src_ip": src,
                    "src_port": src_port,
                    "raw_line": line,
                })

        return alerts

    def inspect_request(self, method: str, path: str, params: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        """Inspect a single request using the native Snort binary."""
        req = {
            "method": method,
            "path": path,
            "params": params,
            "headers": headers or {},
            "src_ip": "172.28.1.100",
        }
        return self.inspect_traffic([req])
