"""SENTINEL Deterministic Seed-Driven Mutation Engine for Adaptive Honeynet.

Generates reproducible mutations of:
- URL routes
- Form and query parameter names
- Fake credential sets
- Virtual in-memory filesystem trees
- Server banners and HTTP headers
"""
from __future__ import annotations

import hashlib
import random
from typing import Any, Dict, List, Optional


class HoneynetState:
    """Encapsulates the active vulnerable surface for the honeynet generation."""

    def __init__(
        self,
        generation: int,
        seed: int,
        routes: Dict[str, str],
        params: Dict[str, str],
        fake_creds: Dict[str, str],
        virtual_files: Dict[str, str],
        headers: Dict[str, str],
    ):
        self.generation = generation
        self.seed = seed
        self.routes = routes  # canonical_name -> path (e.g. "search" -> "/search")
        self.inverse_routes = {v: k for k, v in routes.items()}
        self.params = params  # canonical_name -> active_name (e.g. "search_query" -> "q")
        self.fake_creds = fake_creds
        self.virtual_files = virtual_files
        self.headers = headers

    def canonical_action(self, path: str) -> Optional[str]:
        return self.inverse_routes.get(path)

    def active_param(self, canonical_name: str) -> str:
        return self.params.get(canonical_name, canonical_name)


class MutationEngine:
    """Manages deterministic transitions of the honeynet's vulnerable attack surface."""

    ROUTE_VARIANTS = {
        "home": ["/", "/home", "/index.html", "/welcome", "/dashboard"],
        "login": ["/login", "/auth/login", "/portal/signin", "/account/auth", "/system/gate"],
        "search": ["/search", "/catalog/query", "/api/v1/find", "/items/lookup", "/records/search"],
        "comments": ["/comments", "/feedback", "/discussion", "/guestbook", "/reviews"],
        "viewer": ["/viewer", "/docs/read", "/file/fetch", "/resource/view", "/sys/display"],
        "admin": ["/admin", "/portal/admin", "/system/manage", "/console/control", "/mgr/panel"],
    }

    PARAM_VARIANTS = {
        "search_query": ["q", "query", "search_term", "filter_val", "keyword", "str"],
        "viewer_file": ["file", "doc", "page", "filepath", "source_uri", "ref"],
        "login_user": ["username", "user", "account", "login_id", "usr_name"],
        "login_pass": ["password", "pass", "pwd", "auth_token", "secret"],
        "comment_text": ["comment", "message", "body", "feedback_text", "note"],
        "comment_author": ["author", "name", "poster", "alias"],
        "admin_action": ["action", "cmd", "operation", "do_task"],
    }

    BANNER_VARIANTS = [
        {"Server": "Apache/2.4.56 (Ubuntu)", "X-Powered-By": "PHP/8.1.28"},
        {"Server": "nginx/1.24.0", "X-Powered-By": "Express"},
        {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET"},
        {"Server": "LiteSpeed/6.1.1", "X-Powered-By": "OpenLiteSpeed"},
        {"Server": "gunicorn/21.2.0", "X-Powered-By": "Python/3.11.8"},
    ]

    FILE_TEMPLATES = {
        "/etc/passwd": (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "sentinel_svc:x:1001:1001:Sentinel Service:/home/sentinel_svc:/bin/sh\n"
        ),
        "/var/log/app.log": (
            "[INFO] 2026-10-19 04:00:12 Starting Application Gateway...\n"
            "[WARN] 2026-10-19 04:12:05 Database connection pool saturated\n"
            "[INFO] 2026-10-19 04:15:30 User admin authenticated from 10.0.0.15\n"
        ),
        "/app/config.py": (
            "# Internal Configuration (SYNTHETIC)\n"
            "DB_HOST = '10.0.0.50'\n"
            "DB_USER = 'app_readonly'\n"
            "DB_PASS = 'P@ssw0rdFake_2026'\n"
            "SECRET_KEY = 'sentinel_fake_session_key_99182'\n"
        ),
        "/proc/version": "Linux version 6.5.0-35-generic (buildd@sentinel-host) (gcc 12.3.0)\n",
    }

    def __init__(self, initial_seed: int = 1000):
        self.current_generation = 0
        self.current_seed = initial_seed
        self.state = self.generate_surface(self.current_generation, self.current_seed)

    def generate_surface(self, generation: int, seed: int) -> HoneynetState:
        """Produce a deterministic honeynet surface based on generation and seed."""
        rng = random.Random(seed)

        # 1. Deterministic Routes
        routes = {}
        for action, choices in self.ROUTE_VARIANTS.items():
            if generation == 0:
                routes[action] = choices[0]
            else:
                routes[action] = rng.choice(choices)

        # 2. Deterministic Parameter Names
        params = {}
        for canonical, choices in self.PARAM_VARIANTS.items():
            if generation == 0:
                params[canonical] = choices[0]
            else:
                params[canonical] = rng.choice(choices)

        # 3. Deterministic Fake Credentials
        user_list = ["admin", "sysadmin", "secops", "supervisor", "root_admin"]
        chosen_user = rng.choice(user_list)
        creds_entropy = rng.randint(1000, 9999)
        fake_creds = {
            chosen_user: f"Pass_{seed}_{creds_entropy}!",
            "guest": "guest123",
        }

        # 4. Virtual Filesystem
        virtual_files = dict(self.FILE_TEMPLATES)
        virtual_files["/etc/shadow"] = f"root:$6$salt{seed}$fakehashvalue:19000:0:99999:7:::\n"
        virtual_files["/etc/hostname"] = f"sentinel-node-{seed % 100}\n"

        # 5. Headers & Banners
        headers = rng.choice(self.BANNER_VARIANTS)

        return HoneynetState(
            generation=generation,
            seed=seed,
            routes=routes,
            params=params,
            fake_creds=fake_creds,
            virtual_files=virtual_files,
            headers=headers,
        )

    def mutate(self, new_seed: int, surfaces: Optional[List[str]] = None) -> HoneynetState:
        """Advance generation and mutate active surface."""
        self.current_generation += 1
        self.current_seed = new_seed
        self.state = self.generate_surface(self.current_generation, self.current_seed)
        return self.state

    def reset(self, initial_seed: int = 1000) -> HoneynetState:
        """Reset honeynet surface back to Generation 0 with default canonical routes."""
        self.current_generation = 0
        self.current_seed = initial_seed
        self.state = self.generate_surface(self.current_generation, self.current_seed)
        return self.state
