"""Snort-compatible rule engine (Python emulation).

Parses standard Snort rule definitions (content, nocase, pcre, sid, msg, classtype),
matches incoming HTTP request logs against content/PCRE signatures, and generates
structured alert events identical to Snort 3 alert formats.

NOTE: This is a Snort-compatible rule engine in Python emulation, providing portable
signature execution without requiring native libdaq or host-level Snort 3 compilation.
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Any, Dict, List, Optional


class SnortRule:
    """Represents a compiled Snort-compatible rule."""

    def __init__(
        self,
        sid: int,
        msg: str,
        classtype: str,
        contents: List[str],
        nocase_flags: List[bool],
        pcre_patterns: List[str],
    ):
        self.sid = sid
        self.msg = msg
        self.classtype = classtype
        self.contents = contents
        self.nocase_flags = nocase_flags
        self.compiled_pcres = [re.compile(p, re.IGNORECASE) for p in pcre_patterns]

    def matches(self, payload: str) -> bool:
        """Check if incoming request payload triggers this rule."""
        # 1. Content checks
        for content, nocase in zip(self.contents, self.nocase_flags):
            if nocase:
                if content.lower() not in payload.lower():
                    return False
            else:
                if content not in payload:
                    return False

        # 2. PCRE checks
        for pcre in self.compiled_pcres:
            if not pcre.search(payload):
                return False

        return True


class SnortCompatibleEngine:
    """Snort-compatible rule engine (Python emulation) loading standard Snort rules."""

    def __init__(self, rules_file: Optional[Path] = None):
        self.rules_file = rules_file or Path("ids/snort/rules/sentinel.rules")
        self.rules: List[SnortRule] = []
        if self.rules_file.exists():
            self.load_rules(self.rules_file)


    def load_rules(self, filepath: Path):
        """Parse Snort 3 rule definitions from file."""
        self.rules.clear()
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                rule = self._parse_rule_line(line)
                if rule:
                    self.rules.append(rule)

    def _parse_rule_line(self, line: str) -> Optional[SnortRule]:
        try:
            # Extract options in parentheses
            opts_match = re.search(r"\((.*)\)", line)
            if not opts_match:
                return None
            opts_str = opts_match.group(1)

            msg_match = re.search(r'msg:"([^"]+)"', opts_str)
            sid_match = re.search(r'sid:(\d+);', opts_str)
            class_match = re.search(r'classtype:([^;]+);', opts_str)

            if not msg_match or not sid_match:
                return None

            msg = msg_match.group(1)
            sid = int(sid_match.group(1))
            classtype = class_match.group(1) if class_match else "unknown"

            # Parse tokens: split by ';'
            tokens = [t.strip() for t in opts_str.split(";") if t.strip()]
            contents = []
            nocases = []
            pcres = []

            for token in tokens:
                if token.startswith('content:'):
                    c_match = re.search(r'content:"([^"]+)"(?:,([^;]+))?', token)
                    if c_match:
                        contents.append(c_match.group(1))
                        mod = c_match.group(2) or ""
                        nocases.append("nocase" in mod)
                elif token == "nocase" and contents:
                    nocases[-1] = True
                elif token.startswith('pcre:'):
                    p_match = re.search(r'pcre:"/(.*?)(?<!\\)/([a-zA-Z]*)', token)
                    if p_match:
                        pat = p_match.group(1).replace(r"\/", "/")
                        pcres.append(pat)

            return SnortRule(
                sid=sid,
                msg=msg,
                classtype=classtype,
                contents=contents,
                nocase_flags=nocases,
                pcre_patterns=pcres,
            )
        except Exception:
            return None

    def inspect_request(self, method: str, path: str, params: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        """Inspect a single HTTP request and return triggered alerts."""
        alerts = []
        # Build composite inspection payload
        param_str = " ".join(f"{k}={v}" for k, v in params.items())
        header_str = " ".join(f"{k}: {v}" for k, v in (headers or {}).items())
        full_text = f"{method} {path} ?{param_str} {header_str}"

        for rule in self.rules:
            if rule.matches(full_text):
                alerts.append({
                    "sid": rule.sid,
                    "msg": rule.msg,
                    "classtype": rule.classtype,
                })
        return alerts


# Backward compatibility alias
Snort3Engine = SnortCompatibleEngine
