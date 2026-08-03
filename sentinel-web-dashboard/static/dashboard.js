/* ==========================================================================
   Sentinel-Node — dashboard client
   Polls /api/state once a second and redraws the UI. All charts are drawn
   by hand on <canvas> — there is no CDN dependency, since the IPS runs on
   an isolated VirtualBox Host-Only lab network with no internet access.
   ========================================================================== */

const POLL_MS = 1000;

const SEV_COLOR = {
  CRITICAL: "#FF5470",
  HIGH:     "#FF8A5B",
  MEDIUM:   "#FFB454",
  LOW:      "#6FCF97",
};
const SEV_RADIUS_FRAC = { CRITICAL: 0.28, HIGH: 0.48, MEDIUM: 0.68, LOW: 0.86 };

const CATEGORY_PALETTE = ["#29D9C2", "#FF5470", "#FFB454", "#8A7BFF", "#6FCF97", "#FF8A5B", "#4CC9F0"];

let lastAlertKey = null; // used to detect "new" alert for radar pulse

// ---------------------------------------------------------------------------
// Polling
// ---------------------------------------------------------------------------
async function poll() {
  try {
    const res = await fetch("/api/state", { cache: "no-store" });
    if (!res.ok) throw new Error("bad response");
    const data = await res.json();
    render(data);
    setStatus(true);
  } catch (err) {
    setStatus(false);
  }
}

function setStatus(connected) {
  const dot = document.getElementById("pulseDot");
  dot.style.background = connected ? "var(--accent)" : "var(--critical)";
}

setInterval(poll, POLL_MS);
poll();

// live clock, independent of poll cadence
setInterval(() => {
  document.getElementById("clock").textContent =
    new Date().toLocaleTimeString();
}, 1000);

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
function render(data) {
  document.getElementById("kpiPackets").textContent = data.packets_analysed.toLocaleString();
  document.getElementById("kpiAlerts").textContent = data.total_alerts.toLocaleString();
  document.getElementById("kpiBlocked").textContent = data.total_blocked.toLocaleString();
  document.getElementById("kpiUptime").textContent = fmtUptime(data.uptime_seconds);
  document.getElementById("statusLine").textContent = data.status_message || "Monitoring active…";

  renderAlertTable(data.recent_alerts);
  renderBlockedList(data.blocked_ips);
  drawTrafficChart(data.history);
  drawDonut(data.category_counts);
  drawRadar(data.recent_alerts, data.blocked_ips);
}

function fmtUptime(sec) {
  const h = String(Math.floor(sec / 3600)).padStart(2, "0");
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function esc(str) {
  const d = document.createElement("div");
  d.textContent = String(str);
  return d.innerHTML;
}

// ---------------------------------------------------------------------------
// Alert feed table
// ---------------------------------------------------------------------------
function renderAlertTable(alerts) {
  const body = document.getElementById("alertRows");
  if (!alerts || alerts.length === 0) {
    body.innerHTML = `<tr class="empty-row"><td colspan="6">No alerts yet — monitoring in progress.</td></tr>`;
    return;
  }
  body.innerHTML = alerts.map(a => `
    <tr>
      <td>${esc(a.time)}</td>
      <td>${esc(a.src_ip)}</td>
      <td>${esc(a.category)}</td>
      <td class="sev-${esc(a.severity)}">${esc(a.severity)}</td>
      <td>${esc(a.pattern)}</td>
      <td>${esc(a.action)}</td>
    </tr>
  `).join("");
}

// ---------------------------------------------------------------------------
// Blocked IPs
// ---------------------------------------------------------------------------
function renderBlockedList(blocked) {
  const list = document.getElementById("blockedList");
  document.getElementById("blockedCount").textContent = `${blocked.length} active`;

  if (!blocked || blocked.length === 0) {
    list.innerHTML = `<li class="empty-row">No active blocks.</li>`;
    return;
  }

  list.innerHTML = blocked.map(b => `
    <li class="blocked-row" data-ip="${esc(b.ip)}">
      <div class="ip-block">
        <span class="ip">${esc(b.ip)}</span>
        <span class="meta">${esc(b.category)} · <span class="sev-${esc(b.severity)}">${esc(b.severity)}</span></span>
      </div>
      <span class="timer">${b.seconds_left}s left</span>
      <button class="release-btn" onclick="releaseIp('${esc(b.ip)}', this)">Release</button>
    </li>
  `).join("");
}

async function releaseIp(ip, btn) {
  btn.disabled = true;
  btn.textContent = "Releasing…";
  try {
    await fetch(`/api/unblock/${encodeURIComponent(ip)}`, { method: "POST" });
  } catch (err) {
    // next poll will reconcile either way
  }
}
window.releaseIp = releaseIp;

// ---------------------------------------------------------------------------
// Canvas helpers
// ---------------------------------------------------------------------------
function fitCanvas(canvas) {
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const w = Math.max(1, Math.round(rect.width));
  const h = Math.max(1, Math.round(rect.height));
  if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
    canvas.width = w * dpr;
    canvas.height = h * dpr;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w, h };
}

// ---------------------------------------------------------------------------
// Traffic / alert volume chart
// ---------------------------------------------------------------------------
function drawTrafficChart(history) {
  const canvas = document.getElementById("trafficChart");
  const { ctx, w, h } = fitCanvas(canvas);
  ctx.clearRect(0, 0, w, h);

  const pad = { l: 4, r: 4, t: 10, b: 18 };
  const plotW = w - pad.l - pad.r;
  const plotH = h - pad.t - pad.b;

  if (!history || history.length < 2) {
    ctx.fillStyle = "#7C8AA5";
    ctx.font = "12px " + getComputedStyle(document.body).fontFamily;
    ctx.fillText("Gathering samples…", pad.l, h / 2);
    return;
  }

  const pkts = history.map(pt => pt.pkts);
  const alerts = history.map(pt => pt.alerts);
  const maxPkts = Math.max(1, ...pkts);
  const maxAlerts = Math.max(1, ...alerts);

  // gridlines
  ctx.strokeStyle = "rgba(31,42,64,0.8)";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const y = pad.t + (plotH / 3) * i;
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(pad.l + plotW, y);
    ctx.stroke();
  }

  const xFor = i => pad.l + (i / (history.length - 1)) * plotW;

  function drawSeries(values, max, color, fill) {
    ctx.beginPath();
    values.forEach((v, i) => {
      const x = xFor(i);
      const y = pad.t + plotH - (v / max) * plotH;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.stroke();

    if (fill) {
      ctx.lineTo(xFor(values.length - 1), pad.t + plotH);
      ctx.lineTo(xFor(0), pad.t + plotH);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + plotH);
      grad.addColorStop(0, color + "33");
      grad.addColorStop(1, color + "00");
      ctx.fillStyle = grad;
      ctx.fill();
    }
  }

  drawSeries(pkts, maxPkts, "#29D9C2", true);
  drawSeries(alerts, maxAlerts, "#FF5470", false);

  // legend
  ctx.font = "11px " + getComputedStyle(document.body).fontFamily;
  ctx.fillStyle = "#29D9C2";
  ctx.fillText("● packets", pad.l, h - 4);
  ctx.fillStyle = "#FF5470";
  ctx.fillText("● alerts", pad.l + 70, h - 4);
}

// ---------------------------------------------------------------------------
// Category donut
// ---------------------------------------------------------------------------
function drawDonut(counts) {
  const canvas = document.getElementById("donutCanvas");
  const { ctx, w, h } = fitCanvas(canvas);
  ctx.clearRect(0, 0, w, h);

  const entries = Object.entries(counts || {}).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, [, v]) => s + v, 0);
  const legend = document.getElementById("donutLegend");

  const cx = w / 2, cy = h / 2, rOuter = Math.min(w, h) / 2 - 4, rInner = rOuter * 0.6;

  if (total === 0) {
    ctx.strokeStyle = "#1F2A40";
    ctx.lineWidth = rOuter - rInner;
    ctx.beginPath();
    ctx.arc(cx, cy, (rOuter + rInner) / 2, 0, Math.PI * 2);
    ctx.stroke();
    legend.innerHTML = `<li style="justify-content:center;">No alerts yet</li>`;
    return;
  }

  let start = -Math.PI / 2;
  legend.innerHTML = "";
  entries.forEach(([name, value], i) => {
    const color = CATEGORY_PALETTE[i % CATEGORY_PALETTE.length];
    const angle = (value / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.arc(cx, cy, (rOuter + rInner) / 2, start, start + angle);
    ctx.lineWidth = rOuter - rInner;
    ctx.strokeStyle = color;
    ctx.stroke();
    start += angle;

    const pct = Math.round((value / total) * 100);
    const li = document.createElement("li");
    li.innerHTML = `
      <span class="name"><span class="swatch" style="background:${color}"></span>${esc(name)}</span>
      <span>${value} (${pct}%)</span>`;
    legend.appendChild(li);
  });
}

// ---------------------------------------------------------------------------
// Threat radar — signature visualisation.
// Each recently-seen source IP is placed at an angle derived from its own
// address (stable across frames) and a distance from centre driven by the
// severity of its most recent alert — the more dangerous, the closer to
// Sentinel-Node at the hub. A sweep line rotates continuously; blocked IPs
// are marked with a ring.
// ---------------------------------------------------------------------------
function hashAngle(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) {
    h = (h * 31 + str.charCodeAt(i)) >>> 0;
  }
  return (h % 360) * (Math.PI / 180);
}

function drawRadar(recentAlerts, blockedIps) {
  const canvas = document.getElementById("radarCanvas");
  const { ctx, w, h } = fitCanvas(canvas);
  ctx.clearRect(0, 0, w, h);

  const cx = w / 2, cy = h / 2;
  const R = Math.min(w, h) / 2 - 14;

  // range rings (distance = danger proximity: critical is innermost)
  ctx.strokeStyle = "rgba(41,217,194,0.15)";
  ctx.lineWidth = 1;
  [0.28, 0.48, 0.68, 0.86].forEach(f => {
    ctx.beginPath();
    ctx.arc(cx, cy, R * f, 0, Math.PI * 2);
    ctx.stroke();
  });

  // sweep line
  const sweepAngle = (performance.now() / 1800) % (Math.PI * 2);
  const grad = ctx.createConicGradient
    ? ctx.createConicGradient(sweepAngle - 0.6, cx, cy)
    : null;
  ctx.save();
  ctx.beginPath();
  ctx.moveTo(cx, cy);
  ctx.arc(cx, cy, R, sweepAngle - 0.35, sweepAngle);
  ctx.closePath();
  ctx.fillStyle = "rgba(41,217,194,0.10)";
  ctx.fill();
  ctx.restore();

  ctx.beginPath();
  ctx.moveTo(cx, cy);
  ctx.lineTo(cx + R * Math.cos(sweepAngle), cy + R * Math.sin(sweepAngle));
  ctx.strokeStyle = "rgba(41,217,194,0.5)";
  ctx.lineWidth = 1.5;
  ctx.stroke();

  // hub
  ctx.beginPath();
  ctx.arc(cx, cy, 4, 0, Math.PI * 2);
  ctx.fillStyle = "#29D9C2";
  ctx.fill();

  const blockedSet = new Set((blockedIps || []).map(b => b.ip));

  // latest alert per IP, most recent first, cap for readability
  const seen = new Map();
  (recentAlerts || []).forEach(a => {
    if (!seen.has(a.src_ip)) seen.set(a.src_ip, a);
  });
  const points = Array.from(seen.values()).slice(0, 14);

  points.forEach((a, idx) => {
    const angle = hashAngle(a.src_ip);
    const frac = SEV_RADIUS_FRAC[a.severity] ?? 0.86;
    const dist = R * frac;
    const x = cx + dist * Math.cos(angle);
    const y = cy + dist * Math.sin(angle);
    const color = SEV_COLOR[a.severity] || "#7C8AA5";

    // newest alert gets a brief pulse ring
    if (idx === 0) {
      ctx.beginPath();
      ctx.arc(x, y, 9, 0, Math.PI * 2);
      ctx.strokeStyle = color + "88";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    ctx.beginPath();
    ctx.arc(x, y, 4.5, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();

    if (blockedSet.has(a.src_ip)) {
      ctx.beginPath();
      ctx.arc(x, y, 7.5, 0, Math.PI * 2);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    ctx.font = "9.5px " + getComputedStyle(document.body).fontFamily;
    ctx.fillStyle = "#7C8AA5";
    ctx.fillText(a.src_ip, x + 7, y + 3);
  });
}

// keep the radar sweeping smoothly between polls
function animateRadar() {
  const last = window.__lastRadarData || { alerts: [], blocked: [] };
  drawRadar(last.alerts, last.blocked);
  requestAnimationFrame(animateRadar);
}
const _origDrawRadar = drawRadar;
drawRadar = function (alerts, blocked) {
  window.__lastRadarData = { alerts, blocked };
  _origDrawRadar(alerts, blocked);
};
requestAnimationFrame(animateRadar);

window.addEventListener("resize", () => {
  const last = window.__lastRadarData || { alerts: [], blocked: [] };
  drawRadar(last.alerts, last.blocked);
});
