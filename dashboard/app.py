"""SENTINEL Live SOC Dashboard Web Server.

Provides a unified real-time visualizer on port 8000 displaying:
- Active sessions, attack stages, sophistication scores
- Applied firewall rules & TTL expiration
- Decoy mutations & surface shifts
- PKI certificates & key exchange status
- Per-hop latency telemetry waterfall
"""
from __future__ import annotations

from pathlib import Path
import sys
from flask import Flask, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinel_loop import SentinelClosedLoop


def create_dashboard_app(loop: Optional[SentinelClosedLoop] = None) -> Flask:
    app = Flask(__name__, template_folder="templates")
    loop_instance = loop or SentinelClosedLoop(initial_seed=1000)

    @app.route("/", methods=["GET"])
    def index():
        return render_template("index.html")

    @app.route("/api/status", methods=["GET"])
    def get_status():
        state = loop_instance.mutation_engine.state
        active_rules = {
            rid: r.to_dict() for rid, r in loop_instance.firewall.active_rules.items()
        }
        latest_telemetry = (
            loop_instance.telemetry.records[-1] if loop_instance.telemetry.records else None
        )

        return jsonify({
            "generation": state.generation,
            "seed": state.seed,
            "routes": state.routes,
            "params": state.params,
            "headers": state.headers,
            "firewall_rules": active_rules,
            "events": loop_instance.loop_events,
            "latest_telemetry": latest_telemetry,
            "pki": {
                "root_ca": loop_instance.ca.root_cert.subject.rfc4514_string() if loop_instance.ca.root_cert else None,
                "intermediate_ca": loop_instance.ca.intermediate_cert.subject.rfc4514_string() if loop_instance.ca.intermediate_cert else None,
                "active_sessions": list(loop_instance.ids_ep.active_sessions.keys()),
            }
        })

    @app.route("/api/trigger_scenario", methods=["POST"])
    def trigger_scenario():
        attacker_ip = f"172.28.1.{100 + len(loop_instance.loop_events)}"
        sid = f"sess-staged-{len(loop_instance.loop_events) + 1}"

        # 1. Recon probe
        p_q = loop_instance.mutation_engine.state.params["search_query"]
        r_search = loop_instance.mutation_engine.state.routes["search"]
        loop_instance.dispatch_request("GET", r_search, attacker_ip, sid, {p_q: "documentation"})

        # 2. Exploit probe
        res_exploit = loop_instance.dispatch_request(
            "GET",
            r_search,
            attacker_ip,
            sid,
            {p_q: "docs' UNION SELECT username, password FROM users--"}
        )

        return jsonify({
            "status": "SCENARIO_EXECUTED",
            "attacker_ip": attacker_ip,
            "verdict": res_exploit.get("verdict"),
            "rule": res_exploit.get("rule"),
            "generation": loop_instance.mutation_engine.state.generation,
        })

    return app


if __name__ == "__main__":
    app = create_dashboard_app()
    print("SENTINEL SOC Dashboard online at http://127.0.0.1:8000")
    app.run(host="127.0.0.1", port=8000, debug=False)
