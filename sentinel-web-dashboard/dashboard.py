#!/usr/bin/env python3
"""
=============================================================================
  Sentinel-Node IPS — Live Terminal Dashboard
  Capstone Project 1 | NIT3003 | Team 4
=============================================================================
"""

import curses
import time
from datetime import datetime

C_TITLEBAR  = 1
C_LABEL     = 2
C_VALUE     = 3
C_ALERT_HI  = 4
C_ALERT_MED = 5
C_ALERT_LOW = 6
C_BLOCKED   = 7
C_STATUS    = 8
C_HEADER    = 9
C_BORDER    = 10


def _colour(severity):
    s = severity.upper()
    if s in ("CRITICAL", "HIGH"): return C_ALERT_HI
    if s == "MEDIUM":             return C_ALERT_MED
    return C_ALERT_LOW


def _safe(win, y, x, text, attr=0):
    try:
        h, w = win.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w:
            return
        available = w - x - 1
        if available <= 0:
            return
        win.addstr(y, x, str(text)[:available], attr)
    except curses.error:
        pass


def _hline(win, y, x, width, attr=0):
    try:
        for i in range(width):
            win.addch(y, x + i, curses.ACS_HLINE, attr)
    except curses.error:
        pass


def _box(win, y, x, h, w, title=""):
    b = curses.color_pair(C_BORDER)
    t = curses.color_pair(C_HEADER) | curses.A_BOLD
    try:
        win.addch(y,     x,     curses.ACS_ULCORNER, b)
        win.addch(y,     x+w-1, curses.ACS_URCORNER, b)
        win.addch(y+h-1, x,     curses.ACS_LLCORNER, b)
        win.addch(y+h-1, x+w-1, curses.ACS_LRCORNER, b)
        for i in range(1, w-1):
            win.addch(y,     x+i, curses.ACS_HLINE, b)
            win.addch(y+h-1, x+i, curses.ACS_HLINE, b)
        for i in range(1, h-1):
            win.addch(y+i, x,     curses.ACS_VLINE, b)
            win.addch(y+i, x+w-1, curses.ACS_VLINE, b)
        if title:
            _safe(win, y, x+2, f" {title} ", t)
    except curses.error:
        pass


def run_dashboard(state, state_lock):
    try:
        curses.wrapper(_loop, state, state_lock)
    except Exception:
        pass


def _loop(stdscr, state, state_lock):
    curses.curs_set(0)
    stdscr.nodelay(True)
    stdscr.timeout(400)

    curses.start_color()
    curses.use_default_colors()
    curses.init_pair(C_TITLEBAR,  curses.COLOR_WHITE,  curses.COLOR_BLUE)
    curses.init_pair(C_LABEL,     curses.COLOR_CYAN,   -1)
    curses.init_pair(C_VALUE,     curses.COLOR_WHITE,  -1)
    curses.init_pair(C_ALERT_HI,  curses.COLOR_RED,    -1)
    curses.init_pair(C_ALERT_MED, curses.COLOR_YELLOW, -1)
    curses.init_pair(C_ALERT_LOW, curses.COLOR_GREEN,  -1)
    curses.init_pair(C_BLOCKED,   curses.COLOR_WHITE,  curses.COLOR_RED)
    curses.init_pair(C_STATUS,    curses.COLOR_BLACK,  curses.COLOR_CYAN)
    curses.init_pair(C_HEADER,    curses.COLOR_YELLOW, -1)
    curses.init_pair(C_BORDER,    curses.COLOR_BLUE,   -1)

    while True:
        key = stdscr.getch()
        if key in (ord('q'), ord('Q')):
            break

        stdscr.erase()
        rows, cols = stdscr.getmaxyx()

        if rows < 20 or cols < 70:
            _safe(stdscr, 0, 0,
                  f"Resize terminal to at least 70x20  (current: {cols}x{rows})",
                  curses.color_pair(C_ALERT_HI) | curses.A_BOLD)
            stdscr.refresh()
            continue

        with state_lock:
            pkts        = state["packets_analysed"]
            tot_alerts  = state["total_alerts"]
            tot_blocked = state["total_blocked"]
            blocked_ips = sorted(state["blocked_ips"])
            recent      = list(state["recent_alerts"])
            uptime_sec  = int(time.time() - state["start_time"])
            status_msg  = state["status_message"]

        up = f"{uptime_sec//3600:02d}:{(uptime_sec%3600)//60:02d}:{uptime_sec%60:02d}"
        now_str = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")

        # ── Title bar ─────────────────────────────────────────────────────────
        tb = curses.color_pair(C_TITLEBAR) | curses.A_BOLD
        _safe(stdscr, 0, 0, " " * cols, tb)
        title = "  SENTINEL-NODE IPS  —  LIVE DASHBOARD  "
        _safe(stdscr, 0, max(0, (cols - len(title)) // 2), title, tb)
        _safe(stdscr, 0, cols - len(now_str) - 2, now_str, tb)

        # ── Stats boxes ───────────────────────────────────────────────────────
        box_w = cols // 4
        stats = [
            ("PACKETS ANALYSED", str(pkts),       C_LABEL),
            ("TOTAL ALERTS",     str(tot_alerts),
             C_ALERT_HI if tot_alerts > 0 else C_ALERT_LOW),
            ("IPs BLOCKED",      str(tot_blocked),
             C_BLOCKED  if tot_blocked > 0 else C_ALERT_LOW),
            ("UPTIME",           up,               C_LABEL),
        ]
        for idx, (label, value, vcol) in enumerate(stats):
            bx = idx * box_w
            bw = box_w if idx < 3 else cols - bx
            _box(stdscr, 1, bx, 4, bw)
            _safe(stdscr, 2, bx + 2, label, curses.color_pair(C_LABEL))
            _safe(stdscr, 3, bx + 2, value,
                  curses.color_pair(vcol) | curses.A_BOLD)

        # ── Alerts table ──────────────────────────────────────────────────────
        tbl_top    = 5
        tbl_height = max(rows - tbl_top - 5, 4)
        _box(stdscr, tbl_top, 0, tbl_height, cols,
             title="RECENT ALERTS  (newest first)")

        W_TIME = 10
        W_IP   = 17
        W_CAT  = 19
        W_SEV  = 10
        W_SCR  = 6
        W_PAT  = 22
        W_ACT  = max(cols - W_TIME - W_IP - W_CAT - W_SEV - W_SCR - W_PAT - 4, 10)

        hdr = (f"{'TIME':<{W_TIME}}"
               f"{'SOURCE IP':<{W_IP}}"
               f"{'CATEGORY':<{W_CAT}}"
               f"{'SEV':<{W_SEV}}"
               f"{'SCR':<{W_SCR}}"
               f"{'PATTERN':<{W_PAT}}"
               f"{'ACTION':<{W_ACT}}")
        _safe(stdscr, tbl_top + 1, 2, hdr,
              curses.color_pair(C_HEADER) | curses.A_BOLD)
        _hline(stdscr, tbl_top + 2, 1, cols - 2,
               curses.color_pair(C_BORDER))

        max_rows = tbl_height - 4
        if recent:
            for i, a in enumerate(recent[:max_rows]):
                ry  = tbl_top + 3 + i
                col = _colour(a["severity"])
                row = (f"{a['time']:<{W_TIME}}"
                       f"{a['src_ip']:<{W_IP}}"
                       f"{a['category']:<{W_CAT}}"
                       f"{a['severity']:<{W_SEV}}"
                       f"{str(a['score']):<{W_SCR}}"
                       f"{str(a['pattern'])[:W_PAT-1]:<{W_PAT}}"
                       f"{a['action']:<{W_ACT}}")
                _safe(stdscr, ry, 2, row, curses.color_pair(col))
        else:
            _safe(stdscr, tbl_top + 3, 4,
                  "No alerts yet — system monitoring in progress...",
                  curses.color_pair(C_ALERT_LOW))

        # ── Blocked IPs box ───────────────────────────────────────────────────
        blk_y = rows - 5
        _box(stdscr, blk_y, 0, 3, cols, title="CURRENTLY BLOCKED IPs")
        if blocked_ips:
            _safe(stdscr, blk_y + 1, 3,
                  "  ".join(blocked_ips),
                  curses.color_pair(C_BLOCKED) | curses.A_BOLD)
        else:
            _safe(stdscr, blk_y + 1, 3,
                  "None — no active blocks",
                  curses.color_pair(C_ALERT_LOW))

        # ── Status bar ────────────────────────────────────────────────────────
        sb = curses.color_pair(C_STATUS) | curses.A_BOLD
        _safe(stdscr, rows - 2, 0, " " * (cols - 1), sb)
        _safe(stdscr, rows - 2, 1, f"STATUS: {status_msg}", sb)
        quit_hint = " [Q] Quit Dashboard "
        _safe(stdscr, rows - 2, cols - len(quit_hint) - 1, quit_hint, sb)

        stdscr.refresh()
