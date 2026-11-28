"""SENTINEL Operator Authentication & Access Control.

Restricts SOC Command Center access exclusively to the 4 authorized team leads.
Uses Werkzeug PBKDF2-SHA256 password hashing.
"""
from __future__ import annotations

from typing import Any, Dict, Optional
from werkzeug.security import check_password_hash, generate_password_hash


AUTHORIZED_OPERATORS: Dict[str, Dict[str, Any]] = {
    "sujal": {
        "username": "sujal",
        "name": "Sujal G S",
        "role": "Cryptography & Secure Comms Lead",
        "subsystem": "pki/",
        "password_hash": generate_password_hash("Sentinel@Sujal2026"),
    },
    "hitesh": {
        "username": "hitesh",
        "name": "Hitesh Das",
        "role": "Deception & Honeynet Lead",
        "subsystem": "honeynet/",
        "password_hash": generate_password_hash("Sentinel@Hitesh2026"),
    },
    "vagish": {
        "username": "vagish",
        "name": "Vagish N Kora",
        "role": "Detection & ML IDS Lead",
        "subsystem": "ids/",
        "password_hash": generate_password_hash("Sentinel@Vagish2026"),
    },
    "prithvik": {
        "username": "prithvik",
        "name": "Prithvik K S",
        "role": "Response & Infra Lead",
        "subsystem": "response/",
        "password_hash": generate_password_hash("Sentinel@Prithvik2026"),
    },
}


def verify_operator(username: str, password: str) -> Optional[Dict[str, str]]:
    """Verify credentials against the 4 authorized SENTINEL team operators."""
    clean_user = (username or "").strip().lower()
    record = AUTHORIZED_OPERATORS.get(clean_user)
    if not record:
        return None
    if not check_password_hash(record["password_hash"], password or ""):
        return None
    return {
        "username": record["username"],
        "name": record["name"],
        "role": record["role"],
        "subsystem": record["subsystem"],
    }
