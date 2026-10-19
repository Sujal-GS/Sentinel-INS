"""SENTINEL Adaptive Honeynet (Labyrinth) Web Application.

Exposes believable, simulated vulnerable web surfaces:
- SQL Injection (Simulated in login & search)
- Cross-Site Scripting (XSS in comments)
- Path Traversal & RFI (Simulated in document viewer)
- CSRF (Simulated in administrative console)

Strictly adheres to docs/SAFETY.md (in-memory sandboxed datasets, no shell execution).
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional
from flask import Flask, jsonify, make_response, render_template_string, request

from honeynet.logger import SessionLogger
from honeynet.mutation import MutationEngine
from schema.models import Ack, MutateCmd, parse_payload


HTML_PAGE_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SENTINEL Enterprise Gateway - {{ title }}</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 20px; background: #0f172a; color: #f8fafc; }
        .container { max-width: 900px; margin: 0 auto; background: #1e293b; border-radius: 8px; padding: 25px; border: 1px solid #334155; }
        nav { display: flex; gap: 15px; margin-bottom: 20px; border-bottom: 1px solid #334155; padding-bottom: 15px; }
        nav a { color: #38bdf8; text-decoration: none; font-weight: 500; }
        nav a:hover { text-decoration: underline; }
        .banner { background: #0ea5e9; color: white; padding: 8px 15px; border-radius: 4px; font-size: 0.85em; margin-bottom: 20px; }
        input[type="text"], input[type="password"], textarea { width: 100%; box-sizing: border-box; padding: 10px; margin: 8px 0; background: #0f172a; border: 1px solid #475569; color: white; border-radius: 4px; }
        button { background: #38bdf8; color: #0f172a; border: none; padding: 10px 20px; border-radius: 4px; font-weight: bold; cursor: pointer; }
        button:hover { background: #7dd3fc; }
        .result-box { margin-top: 20px; padding: 15px; background: #0f172a; border-radius: 4px; border: 1px solid #334155; }
        pre { color: #4ade80; overflow-x: auto; font-family: monospace; }
        .error-box { background: #7f1d1d; color: #fecaca; padding: 12px; border-radius: 4px; margin-top: 15px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="banner">System Generation: {{ generation }} | Seed: {{ seed }} | Active Gateway Node</div>
        <nav>
            <a href="{{ routes['home'] }}">Home</a>
            <a href="{{ routes['login'] }}">Login</a>
            <a href="{{ routes['search'] }}">Search</a>
            <a href="{{ routes['comments'] }}">Feedback</a>
            <a href="{{ routes['viewer'] }}">Document Viewer</a>
            <a href="{{ routes['admin'] }}">Administration</a>
        </nav>
        <h2>{{ title }}</h2>
        {{ content | safe }}
    </div>
</body>
</html>
"""


def create_honeynet_app(mutation_engine: Optional[MutationEngine] = None,
                        session_logger: Optional[SessionLogger] = None) -> Flask:
    """Factory function for creating the Honeynet Flask application."""
    app = Flask(__name__)
    engine = mutation_engine or MutationEngine(initial_seed=1000)
    logger = session_logger or SessionLogger()

    # In-memory guestbook comments for XSS tracking
    comments_store: List[Dict[str, str]] = [
        {"author": "System Admin", "comment": "Welcome to the portal. Please report issues."}
    ]

    def _get_session_id() -> str:
        # Trace session from header, cookie, or default
        sid = request.headers.get("X-Session-ID") or request.cookies.get("session_id")
        if not sid:
            sid = f"sess-{abs(hash(request.remote_addr + str(time.time() // 3600))):x}"
        return sid

    def _render_with_headers(title: str, content: str, status_code: int = 200, evidence: Optional[List[str]] = None):
        state = engine.state
        html = render_template_string(
            HTML_PAGE_TEMPLATE,
            title=title,
            content=content,
            generation=state.generation,
            seed=state.seed,
            routes=state.routes,
        )
        resp = make_response(html, status_code)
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
        return resp

    @app.route("/", methods=["GET"])
    @app.route("/home", methods=["GET"])
    def home():
        content = """
        <p>Welcome to the <strong>SENTINEL Internal Portal</strong>. Authorized personnel only.</p>
        <p>All activities on this gateway are monitored and audited for compliance.</p>
        """
        return _render_with_headers("System Overview", content)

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

        if request.method == "POST":
            user_val = request.form.get(p_user, "")
            pass_val = request.form.get(p_pass, "")

            # Simulated SQL Injection check
            sqli_patterns = [r"'\s*or\s*'?1'?='?1", r"union\s+select", r"--", r"admin'--"]
            is_sqli = any(re.search(pat, user_val, re.IGNORECASE) for pat in sqli_patterns)

            if is_sqli:
                evidence.append("SQLI_AUTH_BYPASS_ATTEMPT")
                # Return simulated SQL bypass success
                content = f"""
                <div class="result-box">
                    <h3 style="color:#4ade80;">Authentication Bypass Successful (Privileged Session)</h3>
                    <p>Welcome, <code>admin</code> [Role: Superuser]</p>
                    <p>Simulated Hash: <code>$6$salt$a938fe01928bcde99014</code></p>
                </div>
                """
                return _render_with_headers("Portal Login", content, 200, evidence)

            # Check simulated creds
            if user_val in state.fake_creds and state.fake_creds[user_val] == pass_val:
                content = f"""
                <div class="result-box">
                    <h3 style="color:#4ade80;">Login Successful</h3>
                    <p>Welcome, <code>{user_val}</code></p>
                </div>
                """
                return _render_with_headers("Portal Login", content, 200, evidence)
            else:
                content = f"""
                <div class="error-box">Invalid credentials for account: {user_val}</div>
                <form method="POST">
                    <label>{p_user}:</label><input type="text" name="{p_user}" required>
                    <label>{p_pass}:</label><input type="password" name="{p_pass}" required>
                    <button type="submit">Sign In</button>
                </form>
                """
                return _render_with_headers("Portal Login", content, 401, evidence)

        form = f"""
        <form method="POST">
            <label>{p_user}:</label><input type="text" name="{p_user}" placeholder="Username" required>
            <label>{p_pass}:</label><input type="password" name="{p_pass}" placeholder="Password" required>
            <button type="submit">Sign In</button>
        </form>
        """
        return _render_with_headers("Portal Login", form)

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

        results_html = ""
        if query_val:
            # Check simulated SQLi
            if re.search(r"union\s+select", query_val, re.IGNORECASE):
                evidence.append("SQLI_UNION_EXTRACTION")
                results_html = """
                <div class="result-box">
                    <h4>SQL Result Table:</h4>
                    <pre>
| id | username   | password_hash                    | role       |
|----+------------+----------------------------------+------------|
| 1  | admin      | 5e884898da28047151d0e56f8dc62927 | admin      |
| 2  | backup_svc | 8c6976e5b5410415bde908bd4dee15df | operator   |
                    </pre>
                </div>
                """
            elif "'" in query_val or "--" in query_val:
                evidence.append("SQLI_SYNTAX_ERROR_PROBE")
                results_html = """
                <div class="error-box">
                    <strong>Database Error:</strong> You have an error in your SQL syntax near '""" + query_val + """' at line 1.
                </div>
                """
            else:
                results_html = f"<div class='result-box'><p>No records matching keyword: <code>{query_val}</code></p></div>"

        form = f"""
        <form method="GET">
            <label>Search Document Catalog ({p_query}):</label>
            <input type="text" name="{p_query}" value="{query_val}" placeholder="Enter query...">
            <button type="submit">Search</button>
        </form>
        {results_html}
        """
        return _render_with_headers("Document Search", form, 200, evidence)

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

        comments_list = ""
        for c in comments_store[-5:]:
            comments_list += f"<div class='result-box'><strong>{c['author']}</strong>: <p>{c['comment']}</p></div>"

        form = f"""
        <form method="POST">
            <label>Name ({p_author}):</label><input type="text" name="{p_author}">
            <label>Message ({p_text}):</label><textarea name="{p_text}" rows="3"></textarea>
            <button type="submit">Post Comment</button>
        </form>
        <h3>Recent Comments</h3>
        {comments_list}
        """
        return _render_with_headers("Feedback & Guestbook", form, 200, evidence)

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
        viewer_output = ""

        if target_file:
            # Simulated RFI Check
            if re.match(r"^https?://", target_file, re.IGNORECASE):
                evidence.append("RFI_REMOTE_INCLUDE_ATTEMPT")
                viewer_output = f"""
                <div class="result-box">
                    <h4>Simulated Remote Script Execution:</h4>
                    <pre>[SANDBOX] Simulating download from {target_file}\nPayload isolated in memory. Execution terminated safely.</pre>
                </div>
                """
            # Simulated LFI / Path Traversal Check
            elif ".." in target_file or target_file.startswith("/"):
                evidence.append("PATH_TRAVERSAL_LFI_ATTEMPT")
                clean_target = "/" + target_file.lstrip("./\\").replace("\\", "/")
                # Normalize common target paths
                if "passwd" in clean_target:
                    content = state.virtual_files.get("/etc/passwd", "Not found")
                elif "shadow" in clean_target:
                    content = state.virtual_files.get("/etc/shadow", "Permission denied")
                elif "config" in clean_target:
                    content = state.virtual_files.get("/app/config.py", "Not found")
                else:
                    content = f"# Simulated Virtual Filesystem\nFile {clean_target} not found in virtual mount."

                viewer_output = f"""
                <div class="result-box">
                    <h4>File Contents: <code>{clean_target}</code></h4>
                    <pre>{content}</pre>
                </div>
                """
            else:
                viewer_output = f"<div class='result-box'><p>File <code>{target_file}</code> is empty or not found.</p></div>"

        form = f"""
        <form method="GET">
            <label>View Document / Log Path ({p_file}):</label>
            <input type="text" name="{p_file}" value="{target_file}" placeholder="e.g. /var/log/app.log">
            <button type="submit">Load File</button>
        </form>
        {viewer_output}
        """
        return _render_with_headers("Document Viewer", form, 200, evidence)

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

        if request.method == "POST":
            act = request.form.get(p_act, "")
            # Check CSRF header or Referer
            referer = request.headers.get("Referer", "")
            if referer and "attacker" in referer.lower():
                evidence.append("CSRF_STATE_CHANGE_ATTEMPT")
                action_msg = f"<div class='result-box'><p style='color:#f87171;'>[CSRF LOGGED] Action '{act}' received from untrusted referer: {referer}</p></div>"
            else:
                action_msg = f"<div class='result-box'><p style='color:#4ade80;'>Executed administrative action: {act}</p></div>"

        form = f"""
        <p>Administrative Control Console. Authorized tokens required.</p>
        <form method="POST">
            <label>Command ({p_act}):</label>
            <input type="text" name="{p_act}" placeholder="flush_cache / sync_backup">
            <button type="submit">Execute Action</button>
        </form>
        {action_msg}
        """
        return _render_with_headers("Administration Panel", form, 200, evidence)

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
