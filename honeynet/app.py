"""SENTINEL Adaptive Honeynet (Labyrinth) Web Application.

Exposes believable, simulated vulnerable web surfaces:
- SQL Injection (Simulated in login & search)
- Cross-Site Scripting (XSS in comments)
- Path Traversal & RFI (Simulated in document viewer)
- CSRF (Simulated in administrative console)

Strictly adheres to docs/SAFETY.md (in-memory sandboxed datasets, no shell execution).
Now features dynamic route gating for Moving Target Defense (MTD) and production-grade
Nexus Core Enterprise Decoy UI.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional
from flask import Flask, jsonify, make_response, render_template, request

from honeynet.logger import SessionLogger
from honeynet.mutation import MutationEngine
from schema.models import Ack, MutateCmd, parse_payload


TEMPLATES_DIR = Path(__file__).parent / "templates"

MOCK_CATALOG_ASSETS = [
    {"name": "cluster-us-east-01", "description": "Kubernetes Control Plane (64 worker nodes)", "zone": "us-east-1a", "ip": "10.0.1.10"},
    {"name": "db-postgres-primary", "description": "PostgreSQL 16 Multi-AZ Enterprise Master", "zone": "us-east-1b", "ip": "10.0.2.25"},
    {"name": "edge-gw-waf-04", "description": "Envoy Ingress Reverse Proxy & TLS Terminator", "zone": "global-anycast", "ip": "10.0.0.1"},
    {"name": "storage-vault-s3", "description": "Encrypted Object Store (MinIO NVMe cluster)", "zone": "us-east-1c", "ip": "10.0.5.88"},
    {"name": "cache-redis-cluster", "description": "Redis 7 In-Memory Caching Tier (Replica 3x)", "zone": "us-east-1a", "ip": "10.0.3.14"},
    {"name": "auth-idp-gateway", "description": "Keycloak Enterprise Federated IAM Node", "zone": "us-east-1b", "ip": "10.0.4.50"},
]


def create_honeynet_app(mutation_engine: Optional[MutationEngine] = None,
                        session_logger: Optional[SessionLogger] = None,
                        on_request_callback: Optional[Any] = None,
                        firewall_check_callback: Optional[Any] = None) -> Flask:
    """Factory function for creating the Honeynet Flask application."""
    app = Flask(__name__, template_folder=str(TEMPLATES_DIR))
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    engine = mutation_engine or MutationEngine(initial_seed=1000)
    logger = session_logger or SessionLogger()

    # In-memory guestbook comments for XSS tracking
    default_comment = {"author": "System Admin", "comment": "Welcome to the Nexus Core portal. Please report platform issues to secops."}
    comments_store: List[Dict[str, str]] = [dict(default_comment)]

    def reset_comments():
        comments_store.clear()
        comments_store.append(dict(default_comment))

    app.reset_comments = reset_comments

    def _get_session_id() -> str:
        # Trace session from header, cookie, or default
        sid = request.headers.get("X-Session-ID") or request.cookies.get("session_id")
        if not sid:
            sid = f"sess-{abs(hash((request.remote_addr or '127.0.0.1') + str(time.time() // 3600))):x}"
        return sid

    def _apply_headers_and_log(resp_html: str, status_code: int = 200, evidence: Optional[List[str]] = None):
        state = engine.state
        resp = make_response(resp_html, status_code)
        for k, v in state.headers.items():
            resp.headers[k] = v
        resp.set_cookie("session_id", _get_session_id())

        # Log request
        logger.log_request(
            session_id=_get_session_id(),
            client_ip=request.remote_addr or "127.0.0.1",
            method=request.method,
            path=request.path,
            params=dict(request.args) if request.method == "GET" else dict(request.form),
            status_code=status_code,
            generation=state.generation,
            evidence=evidence or [],
        )

        # Trigger live closed-loop hook (IDS + PKI + Response Engine)
        if on_request_callback:
            try:
                on_request_callback(
                    method=request.method,
                    path=request.path,
                    remote_addr=request.remote_addr or "127.0.0.1",
                    session_id=_get_session_id(),
                    params=dict(request.args) if request.method == "GET" else dict(request.form),
                    status_code=status_code,
                    headers=dict(request.headers),
                    evidence=evidence or [],
                )
            except Exception as e:
                # Keep resilient, never crash web tier
                pass

        return resp

    def _render_404(requested_path: str):
        state = engine.state
        html = render_template(
            "404.html",
            routes=state.routes,
            seed=state.seed,
            requested_path=requested_path,
            server_banner=state.headers.get("Server", "NexusCore-Gateway/4.8"),
            active_page=None,
        )
        return _apply_headers_and_log(html, 404, evidence=["MUTATED_ROUTE_MISS_404"])

    @app.before_request
    def check_route_gating():
        """Moving Target Defense enforcement and Firewall Isolation check."""
        if firewall_check_callback:
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1")
            sid = _get_session_id()
            if firewall_check_callback(client_ip, sid):
                return make_response(
                    "[SENTINEL Autonomous Firewall] HTTP 403 Forbidden: Host or session isolated by kernel netfilter.",
                    403
                )

        path = request.path
        if path.startswith("/control/"):
            return None
        if path in ["/", "/home"]:
            return None

        # Check if the requested path is the current active route for any subsystem
        state = engine.state
        if path not in state.routes.values():
            # Inactive or mutated away
            return _render_404(path)
        return None

    @app.route("/", methods=["GET"])
    @app.route("/home", methods=["GET"])
    def home():
        state = engine.state
        html = render_template(
            "index.html",
            routes=state.routes,
            seed=state.seed,
            active_page="home",
        )
        return _apply_headers_and_log(html, 200)

    @app.route("/login", methods=["GET", "POST"])
    @app.route("/auth/login", methods=["GET", "POST"])
    @app.route("/portal/signin", methods=["GET", "POST"])
    @app.route("/account/auth", methods=["GET", "POST"])
    @app.route("/system/gate", methods=["GET", "POST"])
    def login():
        state = engine.state
        p_user = state.active_param("login_user")
        p_pass = state.active_param("login_pass")
        evidence = []
        sqli_bypass = False
        login_success = False
        error_msg = ""
        user_val = ""

        if request.method == "POST":
            user_val = request.form.get(p_user, "")
            pass_val = request.form.get(p_pass, "")

            # Simulated SQL Injection check
            sqli_patterns = [r"'\s*or\s*'?1'?='?1", r"union\s+select", r"--", r"admin'--"]
            is_sqli = any(re.search(pat, user_val, re.IGNORECASE) for pat in sqli_patterns)

            if is_sqli:
                evidence.append("SQLI_AUTH_BYPASS_ATTEMPT")
                sqli_bypass = True
                html = render_template(
                    "login.html",
                    routes=state.routes,
                    seed=state.seed,
                    active_route=request.path,
                    active_page="login",
                    p_user=p_user,
                    p_pass=p_pass,
                    sqli_bypass=True,
                    user_val=user_val,
                )
                return _apply_headers_and_log(html, 200, evidence)

            # Check simulated creds
            if user_val in state.fake_creds and state.fake_creds[user_val] == pass_val:
                login_success = True
                html = render_template(
                    "login.html",
                    routes=state.routes,
                    seed=state.seed,
                    active_route=request.path,
                    active_page="login",
                    p_user=p_user,
                    p_pass=p_pass,
                    login_success=True,
                    user_val=user_val,
                )
                return _apply_headers_and_log(html, 200, evidence)
            else:
                error_msg = f"Invalid credentials for account: {user_val}"
                html = render_template(
                    "login.html",
                    routes=state.routes,
                    seed=state.seed,
                    active_route=request.path,
                    active_page="login",
                    p_user=p_user,
                    p_pass=p_pass,
                    error_msg=error_msg,
                    user_val=user_val,
                )
                return _apply_headers_and_log(html, 401, evidence)

        html = render_template(
            "login.html",
            routes=state.routes,
            seed=state.seed,
            active_route=request.path,
            active_page="login",
            p_user=p_user,
            p_pass=p_pass,
        )
        return _apply_headers_and_log(html, 200)

    @app.route("/search", methods=["GET"])
    @app.route("/catalog/query", methods=["GET"])
    @app.route("/api/v1/find", methods=["GET"])
    @app.route("/items/lookup", methods=["GET"])
    @app.route("/records/search", methods=["GET"])
    def search():
        state = engine.state
        p_query = state.active_param("search_query")
        query_val = request.args.get(p_query, "")
        evidence = []
        sqli_union = False
        sqli_error = False
        results = []

        if query_val:
            # Check simulated SQLi
            if re.search(r"union\s+select", query_val, re.IGNORECASE):
                evidence.append("SQLI_UNION_EXTRACTION")
                sqli_union = True
            elif "'" in query_val or "--" in query_val:
                evidence.append("SQLI_SYNTAX_ERROR_PROBE")
                sqli_error = True
            else:
                # Normal benign search
                q_lower = query_val.lower()
                results = [
                    a for a in MOCK_CATALOG_ASSETS
                    if q_lower in a["name"].lower() or q_lower in a["description"].lower()
                ]

        html = render_template(
            "search.html",
            routes=state.routes,
            seed=state.seed,
            active_route=request.path,
            active_page="search",
            p_query=p_query,
            query_val=query_val,
            sqli_union=sqli_union,
            sqli_error=sqli_error,
            results=results,
        )
        return _apply_headers_and_log(html, 200, evidence)

    @app.route("/comments", methods=["GET", "POST"])
    @app.route("/feedback", methods=["GET", "POST"])
    @app.route("/discussion", methods=["GET", "POST"])
    @app.route("/guestbook", methods=["GET", "POST"])
    @app.route("/reviews", methods=["GET", "POST"])
    def comments():
        state = engine.state
        p_author = state.active_param("comment_author")
        p_text = state.active_param("comment_text")
        evidence = []

        if request.method == "POST":
            author = request.form.get(p_author, "Anonymous")
            text = request.form.get(p_text, "")

            # Check for simulated XSS patterns
            if re.search(r"<\s*script|<img\s+src|onerror\s*=|onload\s*=", text, re.IGNORECASE):
                evidence.append("XSS_STORED_PAYLOAD_DETECTED")

            comments_store.append({"author": author, "comment": text})

        html = render_template(
            "comments.html",
            routes=state.routes,
            seed=state.seed,
            active_route=request.path,
            active_page="comments",
            p_author=p_author,
            p_text=p_text,
            comments=comments_store[-6:],
        )
        return _apply_headers_and_log(html, 200, evidence)

    @app.route("/viewer", methods=["GET"])
    @app.route("/docs/read", methods=["GET"])
    @app.route("/file/fetch", methods=["GET"])
    @app.route("/resource/view", methods=["GET"])
    @app.route("/sys/display", methods=["GET"])
    def viewer():
        state = engine.state
        p_file = state.active_param("viewer_file")
        target_file = request.args.get(p_file, "")
        evidence = []
        is_rfi = False
        is_lfi = False
        clean_target = ""
        file_content = ""

        if target_file:
            # Simulated RFI Check
            if re.match(r"^https?://", target_file, re.IGNORECASE):
                evidence.append("RFI_REMOTE_INCLUDE_ATTEMPT")
                is_rfi = True
            # Simulated LFI / Path Traversal Check
            elif ".." in target_file or target_file.startswith("/"):
                evidence.append("PATH_TRAVERSAL_LFI_ATTEMPT")
                is_lfi = True
                clean_target = "/" + target_file.lstrip("./\\").replace("\\", "/")
                # Normalize common target paths
                if "passwd" in clean_target:
                    file_content = state.virtual_files.get("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
                elif "shadow" in clean_target:
                    file_content = state.virtual_files.get("/etc/shadow", "Permission denied\n")
                elif "config" in clean_target:
                    file_content = state.virtual_files.get("/app/config.py", "# Config not found\n")
                elif "version" in clean_target:
                    file_content = state.virtual_files.get("/proc/version", "Linux version 6.5.0\n")
                elif "log" in clean_target:
                    file_content = state.virtual_files.get("/var/log/app.log", "[INFO] Application Gateway Running\n")
                else:
                    file_content = f"# Simulated Virtual Filesystem\nFile {clean_target} not found in virtual mount."
            else:
                # Normal local file fetch
                clean_target = "/" + target_file.lstrip("./\\").replace("\\", "/")
                if clean_target in state.virtual_files:
                    is_lfi = True
                    file_content = state.virtual_files[clean_target]

        html = render_template(
            "viewer.html",
            routes=state.routes,
            seed=state.seed,
            active_route=request.path,
            active_page="viewer",
            p_file=p_file,
            target_file=target_file,
            is_rfi=is_rfi,
            is_lfi=is_lfi,
            clean_target=clean_target,
            file_content=file_content,
        )
        return _apply_headers_and_log(html, 200, evidence)

    @app.route("/admin", methods=["GET", "POST"])
    @app.route("/portal/admin", methods=["GET", "POST"])
    @app.route("/system/manage", methods=["GET", "POST"])
    @app.route("/console/control", methods=["GET", "POST"])
    @app.route("/mgr/panel", methods=["GET", "POST"])
    def admin():
        state = engine.state
        p_act = state.active_param("admin_action")
        evidence = []
        action_msg = ""
        is_csrf = False

        if request.method == "POST":
            act = request.form.get(p_act, "")
            # Check CSRF header or Referer
            referer = request.headers.get("Referer", "")
            if referer and ("attacker" in referer.lower() or "evil" in referer.lower()):
                evidence.append("CSRF_STATE_CHANGE_ATTEMPT")
                is_csrf = True
                action_msg = f"[CSRF LOGGED] Action '{act}' received from untrusted referer: {referer}"
            else:
                action_msg = f"Executed administrative action: {act}"

        html = render_template(
            "admin.html",
            routes=state.routes,
            seed=state.seed,
            active_route=request.path,
            active_page="admin",
            p_act=p_act,
            action_msg=action_msg,
            is_csrf=is_csrf,
        )
        return _apply_headers_and_log(html, 200, evidence)

    # Control Channel Ingestion Endpoint for Mutations
    @app.route("/control/mutate", methods=["POST"])
    def control_mutate():
        """Accepts a MutateCmd and advances the honeynet generation."""
        try:
            data = request.get_json(force=True)
            cmd = parse_payload(data)
            if not isinstance(cmd, MutateCmd):
                return jsonify({"error": "Expected MUTATE_CMD"}), 400

            new_state = engine.mutate(cmd.seed, surfaces=[s.value for s in cmd.surfaces])
            ack = Ack(
                ref_nonce=cmd.nonce,
                status="SUCCESS",
                details=f"Honeynet advanced to generation {new_state.generation} (seed={new_state.seed})"
            )
            return jsonify(json.loads(ack.model_dump_json())), 200
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/control/state", methods=["GET"])
    def control_state():
        state = engine.state
        return jsonify({
            "generation": state.generation,
            "seed": state.seed,
            "routes": state.routes,
            "params": state.params,
            "fake_creds": state.fake_creds,
            "headers": state.headers,
        })

    return app
