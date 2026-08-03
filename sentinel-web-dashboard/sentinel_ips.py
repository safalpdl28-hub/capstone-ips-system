#!/usr/bin/env python3
"""
=============================================================================
  Sentinel-Node IPS — Automated Intrusion Prevention System
  Capstone Project 1 | NIT3003 | Team 4
=============================================================================
  FR-01: Real-time packet sniffing via Scapy
  FR-02: Signature-based detection with TCP stream buffering
  FR-03: Automated iptables firewall orchestration
  FR-04: Structured CSV incident logging
  FR-05: Administrator IP whitelist
  FR-06: Threat severity scoring system
  FR-07: Malformed packet validation
  FR-08: CLI status and alert reporting
=============================================================================
"""

import os
import json
import sys
import argparse
import threading
import time
import csv
import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

from collections import deque
from scapy.all import sniff, IP, TCP, UDP

# ─────────────────────────────────────────────────────────────────────────────
#  SEVERITY CONFIG
# ─────────────────────────────────────────────────────────────────────────────
SEVERITY_SCORES = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
BLOCK_THRESHOLD = 2   # MEDIUM and above triggers blocking

# ─────────────────────────────────────────────────────────────────────────────
#  SHARED STATE  (sniffer thread writes, dashboard/web thread reads)
# ─────────────────────────────────────────────────────────────────────────────
state = {
    "start_time":         time.time(),
    "packets_analysed":   0,
    "total_blocked":      0,
    "total_alerts":       0,
    "blocked_ips":        set(),
    "blocked_ips_detail": {},   # ip -> {blocked_at, expires_at, category, severity}
    "recent_alerts":      [],
    "status_message":     "Initialising...",
    "category_counts":    {},   # attack category -> running total
    "history":            deque(maxlen=120),  # rolling {t, pkts, alerts} samples
}
state_lock = threading.Lock()

# Controls whether print() output is suppressed (True when dashboard is active)
quiet = [False]   # mutable list so inner functions can read the current value

port_scan_tracker = defaultdict(list)
port_scan_lock    = threading.Lock()


# ─────────────────────────────────────────────────────────────────────────────
#  ARGUMENT PARSING
# ─────────────────────────────────────────────────────────────────────────────
def parse_arguments():
    p = argparse.ArgumentParser(
        description="Sentinel-Node IPS",
        formatter_class=argparse.RawTextHelpFormatter
    )
    p.add_argument("-i", "--interface",   default="eth0",
                   help="Network interface to monitor (default: eth0)")
    p.add_argument("-s", "--signatures",  default="signatures.json")
    p.add_argument("-w", "--whitelist",   default="whitelist.txt")
    p.add_argument("-l", "--logfile",     default="incident_log.csv")
    p.add_argument("-t", "--block-timer", type=int, default=60,
                   help="Seconds before auto-unblock (default: 60)")
    p.add_argument("--no-block",    action="store_true",
                   help="Detect only — do not execute iptables blocks")
    p.add_argument("--debug",       action="store_true",
                   help="Print decoded payloads (plain mode only)")
    p.add_argument("--dashboard",   action="store_true",
                   help="Enable live curses (terminal) dashboard")
    p.add_argument("--web",         action="store_true",
                   help="Enable live web dashboard (Flask)")
    p.add_argument("--web-port",    type=int, default=8080,
                   help="Port for the web dashboard (default: 8080)")
    return p.parse_args()


# ─────────────────────────────────────────────────────────────────────────────
#  LOAD SIGNATURES / WHITELIST
# ─────────────────────────────────────────────────────────────────────────────
def load_signatures(path):
    try:
        with open(path) as f:
            rules = json.load(f)
        print(f"[+] Loaded {len(rules)} attack categories from {path}")
        return rules
    except FileNotFoundError:
        print(f"[!] ERROR: {path} not found"); sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[!] ERROR: bad JSON in {path}: {e}"); sys.exit(1)


def load_whitelist(path):
    wl = set()
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', line):
                        wl.add(line)
                    else:
                        print(f"[!] WARNING: invalid IP in whitelist: {line}")
        print(f"[+] Whitelist: {len(wl)} trusted IP(s)")
        return wl
    except FileNotFoundError:
        print("[!] WARNING: whitelist.txt not found — running with empty whitelist.")
        return set()


# ─────────────────────────────────────────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────────────────────────────────────────
def init_log(path):
    if not os.path.exists(path):
        with open(path, 'w', newline='') as f:
            csv.writer(f).writerow([
                "Timestamp", "Source_IP", "Attack_Category",
                "Severity", "Severity_Score", "Matched_Pattern",
                "Action_Taken", "Interface"
            ])


def log_incident(path, src_ip, category, severity, score, pattern, action, iface):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(path, 'a', newline='') as f:
        csv.writer(f).writerow([ts, src_ip, category.upper(),
                                 severity, score, pattern, action, iface])


# ─────────────────────────────────────────────────────────────────────────────
#  FIREWALL CONTROL
# ─────────────────────────────────────────────────────────────────────────────
def _do_unblock(ip, reason):
    # FORWARD: stops the attacker's traffic from being routed on to
    # Metasploitable — this is what actually "prevents" the attack now
    # that Kali sits inline as the gateway between CyberLab and Metasploitable.
    os.system(f"sudo iptables -D FORWARD -s {ip} -j DROP 2>/dev/null")
    os.system(f"sudo iptables -D FORWARD -d {ip} -j DROP 2>/dev/null")
    # INPUT/OUTPUT: still useful defence-in-depth in case the attacker also
    # targets Kali itself directly.
    os.system(f"sudo iptables -D INPUT  -s {ip} -j DROP 2>/dev/null")
    os.system(f"sudo iptables -D OUTPUT -d {ip} -j DROP 2>/dev/null")
    with state_lock:
        state["blocked_ips"].discard(ip)
        state["blocked_ips_detail"].pop(ip, None)
        state["status_message"] = f"Block lifted: {ip} ({reason})"
    if not quiet[0]:
        print(f"\n[-] Block lifted for {ip} ({reason})")


def _unblock(ip, timer):
    time.sleep(timer)
    with state_lock:
        # Skip if it was already manually released early
        still_blocked = ip in state["blocked_ips"]
    if still_blocked:
        _do_unblock(ip, f"auto-release after {timer}s")


def unblock_ip_now(ip):
    """Manual/immediate unblock — used by the web dashboard's Release button."""
    with state_lock:
        was_blocked = ip in state["blocked_ips"]
    if was_blocked:
        _do_unblock(ip, "manually released by administrator")
    return was_blocked


def block_ip(ip, timer, no_block, category="UNKNOWN", severity="MEDIUM"):
    if no_block:
        return "LOGGED_ONLY (no-block mode)"
    os.system(f"sudo iptables -A FORWARD -s {ip} -j DROP")
    os.system(f"sudo iptables -A FORWARD -d {ip} -j DROP")
    os.system(f"sudo iptables -A INPUT  -s {ip} -j DROP")
    os.system(f"sudo iptables -A OUTPUT -d {ip} -j DROP")
    now = time.time()
    with state_lock:
        state["blocked_ips"].add(ip)
        state["blocked_ips_detail"][ip] = {
            "blocked_at": now,
            "expires_at": now + timer,
            "category":   category,
            "severity":   severity,
        }
        state["total_blocked"] += 1
    threading.Thread(target=_unblock, args=(ip, timer), daemon=True).start()
    return f"BLOCKED (auto-release in {timer}s)"


# ─────────────────────────────────────────────────────────────────────────────
#  PORT SCAN DETECTION
# ─────────────────────────────────────────────────────────────────────────────
def check_port_scan(src_ip, rules):
    cfg       = rules.get("port_scan", {})
    threshold = cfg.get("threshold", 15)
    window    = cfg.get("window_seconds", 5)
    now       = time.time()
    with port_scan_lock:
        port_scan_tracker[src_ip] = [
            t for t in port_scan_tracker[src_ip] if now - t < window
        ]
        port_scan_tracker[src_ip].append(now)
        count = len(port_scan_tracker[src_ip])
    return count >= threshold, count


# ─────────────────────────────────────────────────────────────────────────────
#  PACKET VALIDATION
# ─────────────────────────────────────────────────────────────────────────────
def is_valid(pkt):
    if not pkt.haslayer(IP):            return False
    if pkt[IP].ihl is None or pkt[IP].ihl < 5: return False
    if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)): return False
    return True


# ─────────────────────────────────────────────────────────────────────────────
#  ALERT RECORDER
# ─────────────────────────────────────────────────────────────────────────────
def record_alert(src_ip, category, severity, score, pattern, action):
    alert = {
        "time":     datetime.now().strftime("%H:%M:%S"),
        "src_ip":   src_ip,
        "category": category,
        "severity": severity,
        "score":    score,
        "pattern":  pattern,
        "action":   action,
    }
    with state_lock:
        state["recent_alerts"].insert(0, alert)
        state["recent_alerts"] = state["recent_alerts"][:25]
        state["status_message"] = (
            f"[{alert['time']}] {severity} {category} from {src_ip} — {action}"
        )
        cc = state["category_counts"]
        cc[category] = cc.get(category, 0) + 1


# ─────────────────────────────────────────────────────────────────────────────
#  PACKET HANDLER FACTORY
# ─────────────────────────────────────────────────────────────────────────────
def make_handler(rules, whitelist, logfile, iface, timer, no_block, debug):
    already_blocked = set()
    stream_buffer   = defaultdict(str)

    def handle(pkt):
        if not is_valid(pkt):
            return

        with state_lock:
            state["packets_analysed"] += 1

        src_ip = pkt[IP].src
        if src_ip in whitelist:
            return

        # ── Port scan check ───────────────────────────────────────────────────
        is_scan, count = check_port_scan(src_ip, rules)
        if is_scan and src_ip not in already_blocked:
            sev    = rules["port_scan"].get("severity", "MEDIUM")
            score  = SEVERITY_SCORES.get(sev.upper(), 1)
            action = "LOGGED_ONLY"
            if score >= BLOCK_THRESHOLD:
                action = block_ip(src_ip, timer, no_block, "PORT_SCAN", sev)
                already_blocked.add(src_ip)
            thr = rules["port_scan"].get("threshold", 15)
            win = rules["port_scan"].get("window_seconds", 5)
            log_incident(logfile, src_ip, "port_scan", sev, score,
                         f">{thr} pkts in {win}s", action, iface)
            record_alert(src_ip, "PORT_SCAN", sev, score, f"{count} pkts", action)
            if not quiet[0]:
                print(f"\n[!] PORT SCAN from {src_ip} — {action}")
            return

        # ── Payload inspection ────────────────────────────────────────────────
        if not pkt.haslayer(TCP):
            return
        raw = bytes(pkt[TCP].payload)
        if not raw:
            return

        try:
            raw_str  = raw.decode('utf-8', errors='ignore')
            decoded  = unquote_plus(raw_str)

            # Buffer payloads per IP to catch POST body split across 2 packets
            stream_buffer[src_ip] += " " + decoded
            stream_buffer[src_ip]  = stream_buffer[src_ip][-2000:]

            combined = (raw_str + " " + decoded + " " +
                        stream_buffer[src_ip]).upper()

            if debug and not quiet[0] and decoded.strip():
                print(f"\n[DEBUG] From       : {src_ip}")
                print(f"[DEBUG] Decoded    : {decoded[:150]!r}")
                print(f"[DEBUG] Buffer tail: {stream_buffer[src_ip][-100:]!r}")

        except Exception:
            return

        # ── Signature matching ────────────────────────────────────────────────
        for category, cfg in rules.items():
            if category == "port_scan":
                continue
            sev      = cfg.get("severity", "MEDIUM")
            score    = SEVERITY_SCORES.get(sev.upper(), 1)
            patterns = cfg.get("patterns", [])

            for pattern in patterns:
                if pattern.upper() in combined:
                    action = "LOGGED_ONLY"
                    if score >= BLOCK_THRESHOLD and src_ip not in already_blocked:
                        action = block_ip(src_ip, timer, no_block,
                                           category.upper(), sev)
                        already_blocked.add(src_ip)

                    log_incident(logfile, src_ip, category, sev,
                                 score, pattern, action, iface)
                    record_alert(src_ip, category.upper(), sev,
                                 score, pattern, action)

                    with state_lock:
                        state["total_alerts"] += 1

                    # Only print if dashboard is NOT running
                    if not quiet[0]:
                        print(f"\n{'='*50}")
                        print(f"[!] ALERT  : {category.upper()}")
                        print(f"[!] FROM   : {src_ip}")
                        print(f"[!] PATTERN: {pattern}")
                        print(f"[!] ACTION : {action}")
                        print(f"{'='*50}")

                    return

    return handle


# ─────────────────────────────────────────────────────────────────────────────
#  HISTORY SAMPLER  (feeds the web dashboard's live chart, runs regardless
#  of which dashboard mode — curses, web, or none — is active)
# ─────────────────────────────────────────────────────────────────────────────
def history_loop(interval=2):
    while True:
        time.sleep(interval)
        with state_lock:
            state["history"].append({
                "t":      time.time(),
                "pkts":   state["packets_analysed"],
                "alerts": state["total_alerts"],
            })


# ─────────────────────────────────────────────────────────────────────────────
#  PLAIN STATS LOOP  (used when dashboard is off)
# ─────────────────────────────────────────────────────────────────────────────
def stats_loop():
    while True:
        time.sleep(5)
        with state_lock:
            elapsed = int(time.time() - state["start_time"])
            print(f"[{datetime.now().strftime('%H:%M:%S')}] "
                  f"Packets: {state['packets_analysed']} | "
                  f"Alerts: {state['total_alerts']} | "
                  f"Blocked: {state['total_blocked']} | "
                  f"Uptime: {elapsed}s")


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    args = parse_arguments()

    print("=" * 60)
    print("  Sentinel-Node IPS — Starting Up")
    print("=" * 60)

    rules     = load_signatures(args.signatures)
    whitelist = load_whitelist(args.whitelist)
    init_log(args.logfile)

    print(f"[+] Interface  : {args.interface}")
    print(f"[+] Log file   : {args.logfile}")
    print(f"[+] Block timer: {args.block_timer}s")
    print(f"[+] Mode       : {'DETECTION ONLY' if args.no_block else 'ACTIVE BLOCKING'}")
    print(f"[+] Debug      : {'ON' if args.debug else 'OFF'}")
    mode = "WEB" if args.web else ("CURSES" if args.dashboard else "PLAIN")
    print(f"[+] Dashboard  : {mode}"
          + (f"  (http://0.0.0.0:{args.web_port})" if args.web else ""))

    try:
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            if f.read().strip() != "1":
                print("[!] WARNING: IP forwarding is OFF (net.ipv4.ip_forward=0).")
                print("    If Kali is meant to route between two other VMs, "
                      "enable it with:")
                print("    sudo sysctl -w net.ipv4.ip_forward=1")
    except FileNotFoundError:
        pass  # not on Linux — skip the check

    print("=" * 60)

    with state_lock:
        state["status_message"] = "Monitoring active..."
        state["start_time"]     = time.time()

    handler = make_handler(
        rules, whitelist, args.logfile,
        args.interface, args.block_timer,
        args.no_block, args.debug
    )

    # History sampler feeds the live chart on the web dashboard; harmless
    # and cheap to run even in curses/plain mode.
    threading.Thread(target=history_loop, daemon=True).start()

    if args.web:
        quiet[0] = True
        try:
            from web_dashboard import run_web_dashboard
            web_thread = threading.Thread(
                target=run_web_dashboard,
                args=(state, state_lock, unblock_ip_now, args.web_port),
                daemon=True
            )
            web_thread.start()
        except ImportError:
            print("[!] web_dashboard.py not found (is Flask installed?) "
                  "— falling back to plain output.")
            quiet[0] = False
            threading.Thread(target=stats_loop, daemon=True).start()
    elif args.dashboard:
        # Suppress all print() so curses screen is never corrupted
        quiet[0] = True
        try:
            from dashboard import run_dashboard
            dash_thread = threading.Thread(
                target=run_dashboard, args=(state, state_lock), daemon=True
            )
            dash_thread.start()
        except ImportError:
            print("[!] dashboard.py not found — falling back to plain output.")
            quiet[0] = False
            threading.Thread(target=stats_loop, daemon=True).start()
    else:
        threading.Thread(target=stats_loop, daemon=True).start()
        print("[*] Monitoring started. Press Ctrl+C to stop.\n")

    try:
        sniff(iface=args.interface, filter="ip", prn=handler, store=0)
    except KeyboardInterrupt:
        print("\n\n[*] Sentinel-Node IPS stopped.")
        with state_lock:
            print(f"    Packets analysed : {state['packets_analysed']}")
            print(f"    Total alerts     : {state['total_alerts']}")
            print(f"    IPs blocked      : {state['total_blocked']}")
        sys.exit(0)
    except PermissionError:
        print("\n[!] Run with: sudo python3 sentinel_ips.py")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] ERROR: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
