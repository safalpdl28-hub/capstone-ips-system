# Sentinel-Node — Web Dashboard Add-on

This adds a live web-based dashboard as an alternative to the curses terminal
dashboard. The detection engine (`sentinel_ips.py`) is unchanged in behaviour
— sniffing, signature matching, scoring, and iptables blocking all work
exactly as before. What's new:

- `web_dashboard.py` — a small Flask server, started in its own thread
- `templates/index.html`, `static/style.css`, `static/dashboard.js` — the
  frontend. No CDN links, no external JS/CSS/font libraries — everything is
  hand-rolled (including the charts, drawn on `<canvas>`), because your VMs
  sit on an isolated VirtualBox Host-Only network with no internet access.
  This will render identically offline as it does anywhere else.
- `sentinel_ips.py` — extended with a `--web` flag, a rolling history buffer
  for the traffic chart, per-category alert totals, and a manual "Release"
  action for blocked IPs. The original `--dashboard` (curses) flag still
  works unchanged if you ever want it as a fallback.

## Install

On the Kali VM, once:

```bash
pip install flask --break-system-packages
```

## Run

Same as before, just swap `--dashboard` for `--web`:

```bash
sudo python3 sentinel_ips.py -i eth0 --web
```

By default it serves on port 8080. Change it with `--web-port`:

```bash
sudo python3 sentinel_ips.py -i eth0 --web --web-port 9000
```

## Viewing it during your demo

Since Kali is the machine doing the sniffing, the simplest option is to open
a browser **on the Kali VM itself** and go to:

```
http://127.0.0.1:8080
```

If you'd rather project from the host machine's browser (bigger window, no
VM chrome), the VirtualBox Host-Only adapter is reachable from the host, so
you can instead browse to Kali's host-only IP, e.g.:

```
http://192.168.56.X:8080
```

(replace `.X` with Kali's actual host-only address — check with `ip a` on
the Kali VM). No internet or NAT forwarding is required either way.

## What's on the dashboard

- **KPI row** — packets analysed, total alerts, IPs blocked, uptime
- **Traffic & alert volume chart** — packets and cumulative alerts over the
  last few minutes
- **Live alert feed** — same fields as the CSV log (time, source IP,
  category, severity, matched pattern, action), newest first
- **Threat radar** — each attacking source IP is plotted around a central
  "Sentinel-Node" hub. Distance from the hub reflects the severity of that
  IP's most recent alert (Critical = closest, Low = furthest), so the most
  dangerous sources visually cluster near the centre. A sweep line rotates
  continuously; blocked IPs are marked with a ring around their dot.
- **Attack categories** — a running breakdown of which signature categories
  have fired
- **Currently blocked** — live countdown to auto-release for each blocked
  IP, plus a manual **Release** button that calls `unblock_ip_now()` and
  removes the iptables rule immediately (useful if you want to demonstrate
  administrator override during the presentation)

## Notes

- `whitelist.txt` and `incident_log.csv` behave exactly as before — nothing
  about logging or blocking logic changed, only how it's displayed.
- If Flask isn't installed, `--web` falls back to plain console output
  automatically (same pattern the original code already used for
  `--dashboard`), so a missing dependency can't crash the run.
