#!/usr/bin/env python3
"""
=============================================================================
  Sentinel-Node IPS — Live Web Dashboard
  Capstone Project 1 | NIT3003 | Team 4
=============================================================================
  Runs a small, self-contained Flask server in its own thread. The frontend
  polls /api/state once a second and renders everything client-side with
  vanilla JS/canvas — no CDN, no external JS/CSS/fonts, so it works fully
  offline on the isolated VirtualBox Host-Only lab network.
=============================================================================
"""

import logging
import time

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# Populated by run_web_dashboard() before the server starts
_state = None
_state_lock = None
_unblock_fn = None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/state")
def api_state():
    with _state_lock:
        now = time.time()
        blocked_detail = []
        for ip, d in _state["blocked_ips_detail"].items():
            blocked_detail.append({
                "ip":         ip,
                "category":   d["category"],
                "severity":   d["severity"],
                "blocked_at": d["blocked_at"],
                "expires_at": d["expires_at"],
                "seconds_left": max(0, int(d["expires_at"] - now)),
            })
        blocked_detail.sort(key=lambda x: x["seconds_left"])

        payload = {
            "packets_analysed": _state["packets_analysed"],
            "total_alerts":     _state["total_alerts"],
            "total_blocked":    _state["total_blocked"],
            "uptime_seconds":   int(now - _state["start_time"]),
            "status_message":   _state["status_message"],
            "recent_alerts":    list(_state["recent_alerts"]),
            "blocked_ips":      blocked_detail,
            "category_counts":  dict(_state["category_counts"]),
            "history":          list(_state["history"]),
            "server_time":      now,
        }
    return jsonify(payload)


@app.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    if _unblock_fn is None:
        return jsonify({"ok": False, "error": "unblock not available"}), 500
    released = _unblock_fn(ip)
    return jsonify({"ok": True, "released": released, "ip": ip})


def run_web_dashboard(state, state_lock, unblock_fn, port=8080):
    """Entry point called from sentinel_ips.py in a daemon thread."""
    global _state, _state_lock, _unblock_fn
    _state, _state_lock, _unblock_fn = state, state_lock, unblock_fn

    # Keep Werkzeug's request-per-line logging out of the terminal —
    # the CLI's own quiet[0] output suppression expects a clean console.
    log = logging.getLogger("werkzeug")
    log.setLevel(logging.ERROR)

    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False,
             threaded=True)
