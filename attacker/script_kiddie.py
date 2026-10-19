"""Script-Kiddie Attacker Profile.

Characteristics:
- High burst request rate
- Automated scanner User-Agent
- Obvious payloads: ' OR 1=1, <script>alert(1)</script>, /admin
- Low payload variation and no evasion
"""
from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Tuple


class ScriptKiddieAttacker:
    """Emulates an unsophisticated, automated script-kiddie attacker."""

    PAYLOADS = [
        ("GET", "/login", {"username": "' OR 1=1--", "password": "x"}),
        ("POST", "/login", {"username": "admin'--", "password": "123"}),
        ("GET", "/search", {"q": "test' UNION SELECT 1,2,3--"}),
        ("POST", "/comments", {"comment": "<script>alert('pwned')</script>", "author": "h4x0r"}),
        ("GET", "/viewer", {"file": "../../../../etc/passwd"}),
        ("GET", "/admin", {}),
    ]

    USER_AGENTS = [
        "sqlmap/1.7.2#stable",
        "Nikto/2.1.6",
        "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
        "DirBuster-1.0-RC1",
    ]

    def __init__(self, target_ip: str = "172.28.1.100", session_id: Optional[str] = None):
        self.target_ip = target_ip
        self.session_id = session_id or f"sess-kiddie-{random.randint(1000, 9999)}"

    def generate_attack_sequence(self, count: int = 10) -> List[Dict[str, Any]]:
        sequence = []
        for _ in range(count):
            method, path, params = random.choice(self.PAYLOADS)
            ua = random.choice(self.USER_AGENTS)
            sequence.append({
                "method": method,
                "path": path,
                "params": dict(params),
                "headers": {"User-Agent": ua},
                "client_ip": self.target_ip,
                "session_id": self.session_id,
            })
        return sequence
