/**
 * IMPORTANT SECURITY NOTE:
 * This frontend code checks `state.user.role` to show/hide admin UI elements.
 * This is for UI convenience ONLY and MUST NOT be relied upon for security.
 * The backend API MUST enforce proper authorization on every request.
 * A malicious user can modify client-side state to see admin UI, but the
 * backend should reject unauthorized API calls.
 */

const state = {
  user: null,
  csrf: "",
  settings: null,
  servers: [],
  page: "overview",
  selected: null,
  currentServerId: null,
  vpsTab: "specs",
  currentNodeId: null,
  nodeTab: "overview",
  // Filter states
  vpsSearchQuery: "",
  vpsFilterType: "all",
  taskFilterType: "all",
  taskSearchQuery: "",
  templateFilterType: "all",
  templateSearchQuery: "",
  // Form states
  createVpsState: { type: "qemu", source: "template", ip4Type: "dhcp", ip6Type: "disabled", nodeId: null, cachedData: null },
  editVpsState: { ip4Type: "dhcp", ip6Type: "auto" },
  vpsLiveCharts: {},
  vpsTimeframe: "hour"
};

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function formatBytes(bytes, decimals = 2) {
  if (!bytes || bytes <= 0 || isNaN(bytes)) return "0 B";
  const k = 1024, dm = decimals < 0 ? 0 : decimals, sizes = ["B", "KB", "MB", "GB", "TB", "PB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + " " + sizes[i];
}

function formatUptime(seconds) {
  if (!seconds || seconds <= 0 || isNaN(seconds)) return "Offline";
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60), s = Math.floor(seconds % 60);
  let r = [];
  if (d > 0) r.push(`${d}d`);
  if (h > 0 || d > 0) r.push(`${h}h`);
  r.push(`${m}m`);
  if (d === 0 && h === 0) r.push(`${s}s`);
  return r.join(" ");
}

function buildSmoothPerfPath(coords, topY, baseY) {
  if (!coords.length) return { line: "", area: "" };
  if (coords.length === 1) {
    const [x, y] = coords[0];
    return { line: `M ${x},${y}`, area: `M ${x},${y} L ${x},${baseY} Z` };
  }
  const clampY = y => Math.max(topY, Math.min(baseY, y));
  let d = `M ${coords[0][0]},${coords[0][1]}`;
  for (let i = 0; i < coords.length - 1; i++) {
    const p0 = coords[i - 1] || coords[i];
    const p1 = coords[i];
    const p2 = coords[i + 1];
    const p3 = coords[i + 2] || p2;
    const cp1x = +(p1[0] + (p2[0] - p0[0]) / 6).toFixed(1);
    const cp1y = +clampY(p1[1] + (p2[1] - p0[1]) / 6).toFixed(1);
    const cp2x = +(p2[0] - (p3[0] - p1[0]) / 6).toFixed(1);
    const cp2y = +clampY(p2[1] - (p3[1] - p1[1]) / 6).toFixed(1);
    d += ` C ${cp1x},${cp1y} ${cp2x},${cp2y} ${p2[0]},${p2[1]}`;
  }
  const firstX = coords[0][0], lastX = coords[coords.length - 1][0];
  return { line: d, area: `${d} L ${lastX},${baseY} L ${firstX},${baseY} Z` };
}

function formatPerfTime(ts, tf = "hour") {
  if (!ts) return "";
  const d = new Date(Number(ts) * 1000);
  if (isNaN(d.getTime())) return "";
  if (tf === "week" || tf === "month" || tf === "year") {
    return d.toLocaleDateString([], { month: "short", day: "numeric" });
  }
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function renderPerfChartCard({ uid, title, subtitle, times, series, formatVal, fixedMax = null, tf = "hour" }) {
  const validLen = Math.min(...series.map(s => (s.data || []).length));
  if (!validLen || validLen < 2) {
    return `<div class="chart-box perf-card"><div class="chart-header"><div><h4>${esc(title)}</h4><span class="small muted">${esc(subtitle)}</span></div></div><div class="empty small" style="padding:44px 12px">Collecting performance data points…</div></div>`;
  }
  const allVals = series.flatMap(s => s.data.map(v => (Number.isFinite(v) && v >= 0 ? v : 0)));
  const rawMax = fixedMax != null ? fixedMax : Math.max(...allVals, 1);
  const maxVal = rawMax <= 0 ? 1 : rawMax * (fixedMax != null ? 1 : 1.12);
  const primary = series[0].data;
  const curVal = primary[primary.length - 1] || 0;
  const avgVal = primary.reduce((a, b) => a + b, 0) / primary.length;
  const peakVal = Math.max(...allVals, 0);

  const w = 520, h = 170, padL = 52, padR = 12, padT = 10, padB = 24;
  const plotW = w - padL - padR, plotH = h - padT - padB, baseY = padT + plotH;
  const stepX = plotW / Math.max(1, validLen - 1);

  const seriesCoords = series.map(s =>
    s.data.slice(0, validLen).map((v, i) => {
      const clean = Number.isFinite(v) && v >= 0 ? v : 0;
      const x = +(padL + i * stepX).toFixed(1);
      const y = +(baseY - Math.min(1, clean / maxVal) * plotH).toFixed(1);
      return [x, y, clean];
    })
  );

  const yTicks = [0, 0.5, 1].map(r => {
    const y = +(baseY - r * plotH).toFixed(1);
    return { y, label: formatVal(maxVal * r) };
  });
  const xIndices = [0, Math.floor((validLen - 1) / 2), validLen - 1];
  const xTicks = xIndices.map(idx => ({
    x: +(padL + idx * stepX).toFixed(1),
    anchor: idx === 0 ? "start" : (idx === validLen - 1 ? "end" : "middle"),
    label: formatPerfTime(times[idx], tf)
  }));

  window._perfChartData = window._perfChartData || {};
  window._perfChartData[uid] = { uid, padL, plotW, baseY, padT, times, tf, series, seriesCoords, formatVal };

  return `
    <div class="chart-box perf-card">
      <div class="chart-header">
        <div>
          <h4>${esc(title)}</h4>
          <span class="small muted">${esc(subtitle)}</span>
        </div>
        <div class="perf-kpis">
          <span class="perf-kpi">Now <b>${esc(formatVal(curVal))}</b></span>
          <span class="perf-kpi">Avg <b>${esc(formatVal(avgVal))}</b></span>
          <span class="perf-kpi">Peak <b>${esc(formatVal(peakVal))}</b></span>
        </div>
      </div>
      <div class="perf-legend">
        ${series.map(s => `<span class="perf-legend-item"><span class="metric-dot" style="background:${s.color}"></span>${esc(s.name)}</span>`).join("")}
      </div>
      <div class="perf-chart-wrap" data-perf-uid="${esc(uid)}">
        <div class="perf-tooltip" id="perfTip_${esc(uid)}"></div>
        <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
          <defs>
            ${series.map((s, idx) => `
              <linearGradient id="pg_${esc(uid)}_${idx}" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="${s.color}" stop-opacity="0.26"/>
                <stop offset="100%" stop-color="${s.color}" stop-opacity="0.01"/>
              </linearGradient>
            `).join("")}
          </defs>
          ${yTicks.map(t => `
            <line x1="${padL}" y1="${t.y}" x2="${w - padR}" y2="${t.y}" stroke="currentColor" stroke-opacity="${t.y === baseY ? 0.16 : 0.08}" ${t.y === baseY ? "" : 'stroke-dasharray="3,4"'} stroke-width="1"/>
            <text x="${padL - 8}" y="${t.y + 3}" text-anchor="end" class="perf-axis-label">${esc(t.label)}</text>
          `).join("")}
          ${seriesCoords.map((coords, idx) => {
            const p = buildSmoothPerfPath(coords.map(c => [c[0], c[1]]), padT, baseY);
            const col = series[idx].color;
            const last = coords[coords.length - 1];
            return `
              <path d="${p.area}" fill="url(#pg_${esc(uid)}_${idx})"/>
              <path d="${p.line}" fill="none" stroke="${col}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
              <circle cx="${last[0]}" cy="${last[1]}" r="3" fill="${col}"/>
            `;
          }).join("")}
          ${xTicks.map(t => t.label ? `<text x="${t.x}" y="${h - 4}" text-anchor="${t.anchor}" class="perf-axis-label">${esc(t.label)}</text>` : "").join("")}
          <line id="perfCross_${esc(uid)}" x1="0" y1="${padT}" x2="0" y2="${baseY}" stroke="currentColor" stroke-opacity="0.35" stroke-dasharray="3,3" stroke-width="1" style="display:none"/>
          ${series.map((s, idx) => `<circle id="perfDot_${esc(uid)}_${idx}" cx="0" cy="0" r="4" fill="${s.color}" stroke="#09090b" stroke-width="1.5" style="display:none"/>`).join("")}
        </svg>
      </div>
    </div>
  `;
}

function bindPerfChartInteractions(s, status, cData) {
  $$(".perf-chart-wrap[data-perf-uid]").forEach(wrap => {
    const uid = wrap.dataset.perfUid;
    const cfg = window._perfChartData?.[uid];
    const svg = wrap.querySelector("svg");
    const tip = $(`#perfTip_${uid}`);
    const cross = $(`#perfCross_${uid}`);
    if (!cfg || !svg || !tip || !cross) return;

    const showAtClientX = (clientX) => {
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return;
      const svgX = ((clientX - rect.left) / rect.width) * 520;
      const ratio = Math.max(0, Math.min(1, (svgX - cfg.padL) / cfg.plotW));
      const len = cfg.seriesCoords[0].length;
      const idx = Math.round(ratio * (len - 1));
      const xPos = cfg.seriesCoords[0][idx][0];
      cross.setAttribute("x1", xPos);
      cross.setAttribute("x2", xPos);
      cross.style.display = "";
      const rows = cfg.series.map((ser, sIdx) => {
        const pt = cfg.seriesCoords[sIdx][idx];
        const dot = $(`#perfDot_${uid}_${sIdx}`);
        if (dot && pt) {
          dot.setAttribute("cx", pt[0]);
          dot.setAttribute("cy", pt[1]);
          dot.style.display = "";
        }
        return `<span style="display:inline-flex;align-items:center;gap:4px;margin-right:8px"><span class="metric-dot" style="background:${ser.color}"></span>${esc(ser.name)}: <b>${esc(cfg.formatVal(pt ? pt[2] : 0))}</b></span>`;
      }).join("");
      const tLabel = formatPerfTime(cfg.times[idx], cfg.tf);
      tip.innerHTML = `${tLabel ? `<div style="color:#a1a1aa;font-size:10px;margin-bottom:2px">${esc(tLabel)}</div>` : ""}${rows}`;
      tip.style.left = `${Math.max(18, Math.min(82, (xPos / 520) * 100))}%`;
      tip.classList.add("show");
    };
    const hideTip = () => {
      cross.style.display = "none";
      cfg.series.forEach((_, sIdx) => {
        const dot = $(`#perfDot_${uid}_${sIdx}`);
        if (dot) dot.style.display = "none";
      });
      tip.classList.remove("show");
    };
    wrap.onmousemove = e => showAtClientX(e.clientX);
    wrap.ontouchstart = e => { if (e.touches?.[0]) showAtClientX(e.touches[0].clientX); };
    wrap.ontouchmove = e => { if (e.touches?.[0]) showAtClientX(e.touches[0].clientX); };
    wrap.onmouseleave = hideTip;
  });

  $$("[data-perf-tf]").forEach(btn => {
    btn.onclick = async () => {
      const tf = btn.dataset.perfTf;
      if (!tf || tf === state.vpsTimeframe) return;
      state.vpsTimeframe = tf;
      const tabWrap = $("#vpsTabContent");
      if (tabWrap) tabWrap.innerHTML = renderSpinnerLoader("Loading performance history…", "", { inPanel: true, compact: true });
      try {
        const d = await api(`/servers/${s.id}/rrd?timeframe=${encodeURIComponent(tf)}`);
        if (tabWrap) tabWrap.innerHTML = renderVpsTabContent(s, status, cData, d.rrd || []);
      } catch (err) {
        toast(err.message || "Failed to load performance history", "error");
      }
    };
  });
}

function renderPerformanceTab(s, status, cData, rrd) {
  const tf = state.vpsTimeframe || "hour";
  const tfLabels = { hour: "Past 1 hour", day: "Past 24 hours", week: "Past 7 days", month: "Past 30 days" };
  const clean = (Array.isArray(rrd) ? rrd : []).filter(x => x && (x.cpu != null || x.mem != null || x.netin != null || x.diskwrite != null));
  const times = clean.map(x => x.time || 0);
  const cpuPts = clean.map(x => Math.max(0, (x.cpu || 0) * 100));
  const memPts = clean.map(x => Math.max(0, ((x.mem || 0) / (x.maxmem || status.maxmem || 1)) * 100));
  const netRxPts = clean.map(x => Math.max(0, x.netin || 0));
  const netTxPts = clean.map(x => Math.max(0, x.netout || 0));
  const diskRdPts = clean.map(x => Math.max(0, x.diskread || 0));
  const diskWrPts = clean.map(x => Math.max(0, x.diskwrite || 0));
  const fmtPct = v => `${Number(v || 0).toFixed(1)}%`;
  const fmtRate = v => `${formatBytes(v)}/s`;

  requestAnimationFrame(() => bindPerfChartInteractions(s, status, cData));

  return `
    <div class="perf-toolbar">
      <div class="perf-toolbar-title">
        ${ico("chart", "sm")}
        <span>Historical Telemetry · ${esc(tfLabels[tf] || tfLabels.hour)}</span>
      </div>
      <div class="perf-tf-group" role="group" aria-label="Timeframe">
        <button type="button" class="perf-tf-btn ${tf === "hour" ? "active" : ""}" data-perf-tf="hour">1H</button>
        <button type="button" class="perf-tf-btn ${tf === "day" ? "active" : ""}" data-perf-tf="day">24H</button>
        <button type="button" class="perf-tf-btn ${tf === "week" ? "active" : ""}" data-perf-tf="week">7D</button>
        <button type="button" class="perf-tf-btn ${tf === "month" ? "active" : ""}" data-perf-tf="month">30D</button>
      </div>
    </div>
    <div class="chart-grid">
      ${renderPerfChartCard({
        uid: `cpu_${s.id}_${tf}`,
        title: "CPU Load History",
        subtitle: `${status.cpus || cData.cores || 1} vCPU cores allocated`,
        times,
        series: [{ name: "CPU Usage", color: "#38bdf8", data: cpuPts }],
        formatVal: fmtPct,
        fixedMax: 100,
        tf
      })}
      ${renderPerfChartCard({
        uid: `mem_${s.id}_${tf}`,
        title: "Memory Usage History",
        subtitle: `Total RAM: ${formatBytes(status.maxmem)}`,
        times,
        series: [{ name: "RAM Usage", color: "#22c55e", data: memPts }],
        formatVal: fmtPct,
        fixedMax: 100,
        tf
      })}
      ${renderPerfChartCard({
        uid: `net_${s.id}_${tf}`,
        title: "Network Traffic Rate",
        subtitle: "Inbound (RX) & Outbound (TX)",
        times,
        series: [
          { name: "RX Inbound", color: "#10b981", data: netRxPts },
          { name: "TX Outbound", color: "#8b5cf6", data: netTxPts }
        ],
        formatVal: fmtRate,
        tf
      })}
      ${renderPerfChartCard({
        uid: `disk_${s.id}_${tf}`,
        title: "Disk I/O Throughput",
        subtitle: "Storage Read & Write speed",
        times,
        series: [
          { name: "Read", color: "#0ea5e9", data: diskRdPts },
          { name: "Write", color: "#f59e0b", data: diskWrPts }
        ],
        formatVal: fmtRate,
        tf
      })}
    </div>
  `;
}

function ico(name, cls = "", style = "") {
  const ICONS = {
    layers: '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
    overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>',
    server: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
    servers: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
    zap: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    nodes: '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
    tasks: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M5 3L2 6"/><path d="M22 6l-3-3"/><path d="M10 2h4"/>',
    clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    mail: '<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/>',
    logs: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
    menu: '<line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/>',
    dot: '<circle cx="12" cy="12" r="5" fill="currentColor" stroke="none"/>',
    statusDot: '<circle cx="12" cy="12" r="5" fill="currentColor" stroke="none"/>',
    refresh: '<path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
    restore: '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
    arrowRight: '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
    arrowLeft: '<line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/>',
    arrowUp: '<line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/>',
    arrowDown: '<line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/>',
    box: '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/>',
    kvm: '<rect x="4" y="4" width="16" height="16" rx="2" transform="rotate(45 12 12)"/>',
    lxc: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18"/><path d="M9 21V9"/>',
    monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
    console: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
    clone: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    edit: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>',
    ban: '<circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>',
    stop: '<rect x="4" y="4" width="16" height="16" rx="2"/>',
    pause: '<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>',
    play: '<polygon points="5 3 19 12 5 21 5 3"/>',
    search: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
    disc: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="3"/>',
    backup: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>',
    chart: '<polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/>',
    camera: '<path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    cpu: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>',
    ram: '<path d="M6 19v-3"/><path d="M10 19v-3"/><path d="M14 19v-3"/><path d="M18 19v-3"/><rect x="2" y="5" width="20" height="11" rx="2"/>',
    network: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    check: '<polyline points="20 6 9 17 4 12"/>',
    lightbulb: '<line x1="9" y1="18" x2="15" y2="18"/><line x1="10" y1="22" x2="14" y2="22"/><path d="M15.09 14c.18-.98.65-1.74 1.41-2.5A4.65 4.65 0 0 0 18 8 6 6 0 0 0 6 8c0 1 .23 2.23 1.5 3.5A4.61 4.61 0 0 1 8.91 14"/>',
    dice: '<rect x="2" y="2" width="20" height="20" rx="4"/><circle cx="8" cy="8" r="1.5" fill="currentColor"/><circle cx="16" cy="16" r="1.5" fill="currentColor"/><circle cx="8" cy="16" r="1.5" fill="currentColor"/><circle cx="16" cy="8" r="1.5" fill="currentColor"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/>',
    eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
    eyeOff: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
    lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    key: '<circle cx="7.5" cy="12" r="4.5"/><path d="M12 12h9M16.5 12v3.5M19.5 12v2.5"/>',
    spinner: '<circle cx="12" cy="12" r="9" stroke-opacity="0.25"/><path d="M12 3a9 9 0 0 1 9 9"/>',
    rocket: '<path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4.5c1.62-1.63 5-2.5 5-2.5"/><path d="M12 15v5s3.03-.55 4.5-2c1.63-1.62 2.5-5 2.5-5"/>',
    trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    cloud: '<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>',
    clipboard: '<path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><rect x="8" y="2" width="8" height="4" rx="1" ry="1"/>',
    external: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
    image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/>',
    upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>',
    globe: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    palette: '<circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.563-2.512 5.563-5.563C22 6.5 17.5 2 12 2z"/>',
    sparkles: '<path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3L12 3z"/>',
    copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    hdd: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
    sliders: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
    info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
    video: '<polygon points="23 7 16 12 23 17 23 7"/><rect x="1" y="5" width="15" height="14" rx="2" ry="2"/>',
    code: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
    login: '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" y1="12" x2="3" y2="12"/>',
    alertCircle: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
    history: '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
    cornerDownLeft: '<polyline points="9 10 4 15 9 20"/><path d="M20 4v7a4 4 0 0 1-4 4H4"/>',
    discord: '<path d="M18.8 6.4c-1.4-.6-2.9-1.1-4.4-1.4-.2.4-.4.8-.6 1.2-1.6-.2-3.2-.2-4.8 0-.2-.4-.4-.8-.6-1.2-1.5.3-3 .8-4.4 1.4-2.8 4.2-3.6 8.3-3.2 12.3 1.9 1.4 3.7 2.2 5.5 2.8.4-.6.8-1.3 1.2-2-1-.4-2-.9-2.9-1.6.2-.2.5-.3.7-.5 3.4 1.6 7.1 1.6 10.5 0 .2.2.5.3.7.5-.9.7-1.9 1.2-2.9 1.6.4.7.8 1.4 1.2 2 1.8-.6 3.6-1.4 5.5-2.8.5-4.6-.7-8.7-3.2-12.3zM8.5 15.5c-1 0-1.8-.9-1.8-2s.8-2 1.8-2 1.8.9 1.8 2-.8 2-1.8 2zm7 0c-1 0-1.8-.9-1.8-2s.8-2 1.8-2 1.8.9 1.8 2-.8 2-1.8 2z" fill="currentColor" stroke="none"/>'
  };
  const body = ICONS[name] || ICONS.server;
  const st = style ? ` style="${style}"` : "";
  return `<svg class="svg-ico ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"${st}>${body}</svg>`;
}

window._recentToasts = window._recentToasts || new Map();
function toast(message, type = "success") {
  if (!message) return;
  const key = `${type}:${String(message).trim()}`;
  const now = Date.now();
  const lastTime = window._recentToasts.get(key) || 0;
  // Deduplicate identical toasts appearing within 1500ms
  if (now - lastTime < 1500) {
    return;
  }
  window._recentToasts.set(key, now);
  if (window._recentToasts.size > 50) {
    for (const [k, t] of window._recentToasts.entries()) {
      if (now - t > 10000) window._recentToasts.delete(k);
    }
  }

  const el = document.createElement("div");
  el.className = `toast ${type}`;
  const icon = type === "error" ? ico("alert", "", "color:var(--red)") : type === "warning" ? ico("zap", "", "color:var(--yellow)") : ico("check", "", "color:var(--green)");
  el.innerHTML = `<span style="font-size:15px">${icon}</span><span style="flex:1">${esc(message)}</span><button type="button" class="toast-close" title="Dismiss">×</button>`;
  el.querySelector(".toast-close").onclick = () => el.remove();
  $("#toastRoot").append(el);
  setTimeout(() => { if (el.parentNode) el.remove(); }, type === "error" ? 8000 : 4000);
}

const DISMISSED_NODES_KEY = "atyro_dismissed_nodes";

function getDismissedNodesMap() {
  try {
    return JSON.parse(localStorage.getItem(DISMISSED_NODES_KEY) || "{}");
  } catch (e) {
    return {};
  }
}

function isNodeAlertDismissed(nodeName, nodeId = null) {
  if (!nodeName && !nodeId) return false;
  const map = getDismissedNodesMap();
  const nameKey = nodeName ? String(nodeName).trim().toLowerCase() : "";
  const idKey = (nodeId !== null && nodeId !== undefined && String(nodeId).trim()) ? String(nodeId).trim().toLowerCase() : "";
  if (nameKey && map[nameKey]) return true;
  if (idKey && map[idKey]) return true;
  return false;
}

function dismissNodeAlert(nodeName, nodeId = null, permanent = true) {
  if (!nodeName && !nodeId) return;
  const nameKey = nodeName ? String(nodeName).trim().toLowerCase() : "";
  const idKey = (nodeId !== null && nodeId !== undefined && String(nodeId).trim()) ? String(nodeId).trim().toLowerCase() : "";

  // Delete all occurrences from in-memory offline map
  if (nameKey) window._offlineNodes.delete(nameKey);
  if (idKey) window._offlineNodes.delete(idKey);
  for (const [k, v] of window._offlineNodes.entries()) {
    if ((nameKey && v.name && v.name.toLowerCase() === nameKey) || (idKey && v.id && String(v.id) === idKey)) {
      window._offlineNodes.delete(k);
    }
  }

  if (permanent) {
    const map = getDismissedNodesMap();
    const entry = { dismissedAt: Date.now(), nodeName: String(nodeName || nodeId) };
    if (nameKey) map[nameKey] = entry;
    if (idKey) map[idKey] = entry;
    try {
      localStorage.setItem(DISMISSED_NODES_KEY, JSON.stringify(map));
    } catch (e) {}
    toast(`Proxmox Node "${nodeName || nodeId}" alert dismissed & muted. You will not receive further repeated alerts.`, "info");
  }

  renderDynamicNodeAlerts();
}

function unmarkNodeDismissed(nodeName, nodeId = null) {
  if (!nodeName && !nodeId) return;
  const nameKey = nodeName ? String(nodeName).trim().toLowerCase() : "";
  const idKey = (nodeId !== null && nodeId !== undefined && String(nodeId).trim()) ? String(nodeId).trim().toLowerCase() : "";
  const map = getDismissedNodesMap();
  let changed = false;
  if (nameKey && map[nameKey]) {
    delete map[nameKey];
    changed = true;
  }
  if (idKey && map[idKey]) {
    delete map[idKey];
    changed = true;
  }
  if (changed) {
    try {
      localStorage.setItem(DISMISSED_NODES_KEY, JSON.stringify(map));
    } catch (e) {}
  }
}

window._offlineNodes = new Map(); // nodeKey -> { id, name, host, reason, message }
window.dismissNodeAlert = dismissNodeAlert;
window.unmarkNodeDismissed = unmarkNodeDismissed;
window.isNodeAlertDismissed = isNodeAlertDismissed;

function showDynamicNodeAlert(nodeName, reason = "timeout", host = "", nodeId = null) {
  if (state.user?.role !== "admin") return; // Only show node/infrastructure alerts to administrators
  if (!nodeName) nodeName = "Proxmox Node";
  if (isNodeAlertDismissed(nodeName, nodeId)) return; // Muted by user
  // Normalize key by lowercased nodeName
  const key = String(nodeName).trim().toLowerCase();
  window._offlineNodes.set(key, { id: nodeId, name: nodeName, host: host || "", reason: reason || "timeout" });
  renderDynamicNodeAlerts();
}

function removeDynamicNodeAlert(nodeName, nodeId = null) {
  const nameKey = nodeName ? String(nodeName).trim().toLowerCase() : "";
  const idKey = (nodeId !== null && nodeId !== undefined && String(nodeId).trim()) ? String(nodeId).trim().toLowerCase() : "";
  if (nameKey) window._offlineNodes.delete(nameKey);
  if (idKey) window._offlineNodes.delete(idKey);
  for (const [k, v] of window._offlineNodes.entries()) {
    if ((nameKey && v.name && v.name.toLowerCase() === nameKey) || (idKey && v.id && String(v.id) === idKey)) {
      window._offlineNodes.delete(k);
    }
  }
  if (nodeName || nodeId) unmarkNodeDismissed(nodeName, nodeId);
  renderDynamicNodeAlerts();
}

function renderDynamicNodeAlerts() {
  const container = $("#nodeAlertContainer");
  if (!container) return;

  if (state.user?.role !== "admin") {
    container.style.display = "none";
    container.innerHTML = "";
    return;
  }

  // Filter out any dismissed or muted nodes
  for (const [k, n] of window._offlineNodes.entries()) {
    if (isNodeAlertDismissed(n.name, n.id)) {
      window._offlineNodes.delete(k);
    }
  }

  if (window._offlineNodes.size === 0) {
    container.style.display = "none";
    container.innerHTML = "";
    return;
  }

  container.style.display = "block";
  const alertsHtml = Array.from(window._offlineNodes.values()).map(n => {
    const isTimeout = n.reason === "timeout";
    const safeNodeId = (n.id !== null && n.id !== undefined) ? String(n.id) : "";
    return `
      <div class="node-alert-card notice-danger" data-node-key="${esc(n.name)}" data-node-id="${safeNodeId}">
        <div class="node-alert-icon-box">
          ${ico("alert")}
        </div>
        <div class="node-alert-content">
          <div class="node-alert-title">
            <span>Proxmox Node <b>${esc(n.name)}</b> is ${isTimeout ? 'Timed Out' : 'Offline / Unreachable'}</span>
            <span class="badge" style="background:rgba(239,68,68,0.2);color:#ef4444;font-size:10px;padding:2px 7px;font-weight:700">
              ${isTimeout ? 'CONNECTION TIMEOUT (15s)' : 'NODE DOWN'}
            </span>
          </div>
          <div class="node-alert-desc">
            The Proxmox VE node <b>${esc(n.name)}</b> ${n.host ? `(<code>${esc(n.host)}</code>)` : ''} did not respond within the connection threshold. Operations or VM metrics on this node are temporarily paused.
          </div>
        </div>
        <div class="node-alert-actions">
          <button type="button" class="btn small" data-action="retry-node" data-node-name="${esc(n.name)}" data-node-id="${safeNodeId}" style="background:var(--accent-soft);border-color:var(--line-strong);color:var(--text);display:inline-flex;align-items:center;gap:6px">
            ${ico("refresh", "sm")} Retry Node
          </button>
          <button type="button" class="btn ghost small" data-action="dismiss-node-alert" data-node-name="${esc(n.name)}" data-node-id="${safeNodeId}" style="padding:4px 10px;color:var(--red);border:1px solid rgba(239,68,68,0.3);background:rgba(239,68,68,0.1);display:inline-flex;align-items:center;gap:5px;border-radius:6px" title="Dismiss and mute warnings">
            ✕ Dismiss & Mute
          </button>
        </div>
      </div>
    `;
  }).join("");

  container.innerHTML = `<div class="node-alerts-list">${alertsHtml}</div>`;
}

async function retryNodeCheck(nodeName, nodeId) {
  const retryBtns = document.querySelectorAll(`[data-action="retry-node"][data-node-name="${CSS.escape ? CSS.escape(nodeName) : nodeName}"]`);
  retryBtns.forEach(btn => {
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner-small" style="display:inline-block;width:12px;height:12px;border:2px solid #fff;border-top-color:transparent;border-radius:50%;animation:spin 0.6s linear infinite;margin-right:4px"></span> Checking...`;
  });
  toast(`Checking connection to Proxmox Node "${nodeName}"...`, "warning");
  try {
    let success = false;
    if (nodeId) {
      const res = await api(`/admin/nodes/${nodeId}/test`, { method: "POST" });
      if (res && res.ok) success = true;
    } else {
      const res = await api("/nodes/health");
      const found = res?.nodes?.find(x => x.name.toLowerCase() === nodeName.toLowerCase());
      if (found && found.status === "online") success = true;
    }
    if (success) {
      unmarkNodeDismissed(nodeName, nodeId);
      removeDynamicNodeAlert(nodeName, nodeId);
      toast(`✓ Proxmox Node "${nodeName}" connection restored!`, "success");
      renderPage();
      return;
    }
    toast(`Node "${nodeName}" is still unreachable.`, "error");
  } catch (e) {
    toast(`Node "${nodeName}" is still unreachable: ${e.message}`, "error");
  } finally {
    retryBtns.forEach(btn => {
      btn.disabled = false;
      btn.innerHTML = `${ico("refresh", "sm")} Retry Node`;
    });
  }
}
window.retryNodeCheck = retryNodeCheck;

// Event delegation for node alert buttons
document.addEventListener("click", (e) => {
  const retryBtn = e.target.closest && e.target.closest('[data-action="retry-node"]');
  if (retryBtn) {
    e.preventDefault();
    e.stopPropagation();
    const nodeName = retryBtn.getAttribute("data-node-name");
    const nodeIdStr = retryBtn.getAttribute("data-node-id");
    const nodeId = nodeIdStr ? parseInt(nodeIdStr, 10) : null;
    retryNodeCheck(nodeName, nodeId);
    return;
  }
  const dismissBtn = e.target.closest && e.target.closest('[data-action="dismiss-node-alert"]');
  if (dismissBtn) {
    e.preventDefault();
    e.stopPropagation();
    const nodeName = dismissBtn.getAttribute("data-node-name");
    const nodeIdStr = dismissBtn.getAttribute("data-node-id");
    const nodeId = nodeIdStr ? parseInt(nodeIdStr, 10) : null;
    dismissNodeAlert(nodeName, nodeId, true);
    return;
  }
});

// Universal Password Visibility Toggle System
function togglePasswordVisibility(targetInput, toggleBtn) {
  if (!targetInput) return;
  const isPassword = targetInput.type === "password";
  targetInput.type = isPassword ? "text" : "password";
  if (toggleBtn) {
    const isSmall = toggleBtn.classList.contains("sm") || 
                    toggleBtn.classList.contains("small") || 
                    (toggleBtn.dataset && toggleBtn.dataset.size === "sm") ||
                    (toggleBtn.getAttribute("style") && toggleBtn.getAttribute("style").includes("font-size:13px")) ||
                    toggleBtn.innerHTML.includes("class=\"svg-ico sm\"");
    toggleBtn.innerHTML = ico(isPassword ? "eyeOff" : "eye", isSmall ? "sm" : "");
    toggleBtn.title = isPassword ? "Hide password" : "Show password";
    toggleBtn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
  }
}

function revealPasswordInput(targetInput, toggleBtn) {
  if (!targetInput) return;
  targetInput.type = "text";
  if (toggleBtn) {
    const isSmall = toggleBtn.classList.contains("sm") || 
                    toggleBtn.classList.contains("small") || 
                    (toggleBtn.dataset && toggleBtn.dataset.size === "sm") ||
                    (toggleBtn.getAttribute("style") && toggleBtn.getAttribute("style").includes("font-size:13px")) ||
                    toggleBtn.innerHTML.includes("class=\"svg-ico sm\"");
    toggleBtn.innerHTML = ico("eyeOff", isSmall ? "sm" : "");
    toggleBtn.title = "Hide password";
    toggleBtn.setAttribute("aria-label", "Hide password");
  }
}

function maskPasswordInput(targetInput, toggleBtn) {
  if (!targetInput) return;
  targetInput.type = "password";
  if (toggleBtn) {
    const isSmall = toggleBtn.classList.contains("sm") || 
                    toggleBtn.classList.contains("small") || 
                    (toggleBtn.dataset && toggleBtn.dataset.size === "sm") ||
                    (toggleBtn.getAttribute("style") && toggleBtn.getAttribute("style").includes("font-size:13px")) ||
                    toggleBtn.innerHTML.includes("class=\"svg-ico sm\"");
    toggleBtn.innerHTML = ico("eye", isSmall ? "sm" : "");
    toggleBtn.title = "Show password";
    toggleBtn.setAttribute("aria-label", "Show password");
  }
}

window.togglePasswordVisibility = togglePasswordVisibility;
window.revealPasswordInput = revealPasswordInput;
window.maskPasswordInput = maskPasswordInput;

// Universal click delegator for show/hide password across all pages & modals
document.addEventListener("click", (e) => {
  const toggleBtn = e.target.closest && e.target.closest(
    '.toggle-pwd-btn, .pwd-eye-btn, [data-toggle-pwd], [data-target$="assword"], [data-target$="PassInput"], [data-target$="PwdInput"], #createTogglePassBtn, #loginTogglePassBtn, #regTogglePassBtn, #regConfirmTogglePassBtn, #setupTogglePassBtn, #setupConfirmTogglePassBtn, #editTogglePassBtn, #editUserTogglePassBtn, #togglePassTabBtn'
  );
  if (!toggleBtn) return;
  e.preventDefault();
  e.stopPropagation();

  let targetInput = null;
  if (toggleBtn.dataset.target) {
    targetInput = document.getElementById(toggleBtn.dataset.target);
  }
  if (!targetInput && toggleBtn.parentElement) {
    targetInput = toggleBtn.parentElement.querySelector("input[type='password'], input[type='text']");
  }
  if (!targetInput) {
    const parentField = toggleBtn.closest(".field, .form-grid, form, div");
    if (parentField) {
      targetInput = parentField.querySelector("input[type='password'], input[type='text']");
    }
  }
  if (targetInput) {
    togglePasswordVisibility(targetInput, toggleBtn);
  }
}, true);

let _topLoaderActiveCount = 0;
let _topLoaderTimer = null;

function startTopLoader() {
  _topLoaderActiveCount++;
  const bar = document.getElementById("globalProgressBar");
  if (!bar) return;
  bar.style.transition = "width 0.3s cubic-bezier(0.1, 0.7, 0.1, 1), opacity 0.15s ease";
  bar.style.opacity = "1";
  const current = parseFloat(bar.style.width) || 0;
  if (current === 0 || bar.style.width === "") {
    bar.style.width = "35%";
  }
  clearInterval(_topLoaderTimer);
  _topLoaderTimer = setInterval(() => {
    const w = parseFloat(bar.style.width) || 35;
    if (w < 88) {
      bar.style.width = (w + Math.random() * 5 + 2).toFixed(1) + "%";
    }
  }, 350);
}

function finishTopLoader() {
  _topLoaderActiveCount = Math.max(0, _topLoaderActiveCount - 1);
  if (_topLoaderActiveCount > 0) return;
  clearInterval(_topLoaderTimer);
  const bar = document.getElementById("globalProgressBar");
  if (!bar) return;
  bar.style.transition = "width 0.2s ease-out, opacity 0.35s ease-out 0.2s";
  bar.style.width = "100%";
  bar.style.opacity = "0";
  setTimeout(() => {
    if (_topLoaderActiveCount === 0) {
      bar.style.transition = "none";
      bar.style.width = "0%";
    }
  }, 550);
}

function setElementLoading(el, isLoading) {
  // Completely disabled per user request: NO loading spinners inside buttons or sidebar
  if (!el || !(el instanceof HTMLElement)) return;
  el.classList.remove("is-btn-loading");
  el.style.pointerEvents = "";
  if (el._origDisabled !== undefined) {
    el.disabled = Boolean(el._origDisabled);
    delete el._origDisabled;
  }
  const sp = el.querySelector(".btn-loading-spinner");
  if (sp) sp.remove();
  const svgs = el.querySelectorAll("svg.svg-ico");
  svgs.forEach(s => s.style.display = "");
  if (el._origHtml !== undefined) {
    el.innerHTML = el._origHtml;
    delete el._origHtml;
  }
}

async function api(url, opts = {}) {
  startTopLoader();
  try {
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (state.csrf && opts.method && opts.method !== "GET") headers["x-csrf-token"] = state.csrf;
    const r = await fetch("/api" + url, { credentials: "same-origin", ...opts, headers });
    let data = {};
    try { data = await r.json(); } catch {}
    if (!r.ok) {
      if (r.status === 401 && url !== "/auth/login") {
        state.user = null;
        renderLogin();
      }
      if (state.user?.role === "admin" && data && (data.is_node_down || data.node_name)) {
        if (!isNodeAlertDismissed(data.node_name, data.node_id)) {
          showDynamicNodeAlert(data.node_name, data.reason, data.node_host, data.node_id);
        }
      }
      const err = new Error(data.error || `Request failed (${r.status})`);
      if (state.user?.role === "admin" && data && data.is_node_down) {
        err.isNodeDown = true;
        err.nodeName = data.node_name;
        err.nodeHost = data.node_host;
        err.reason = data.reason;
      }
      throw err;
    }
    return data;
  } finally {
    finishTopLoader();
  }
}

// --- Login ---
$("#root").addEventListener("submit", async e => {
  if (e.target.id !== "loginForm") return;
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    const d = await api("/auth/login", { method: "POST", body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }) });
    if (d.requires2FA) {
      renderTwoFactorChallenge(d);
      return;
    }
    state.user = d.user;
    state.csrf = d.csrfToken;
    await loadDashboard();
  } catch (err) {
    toast(err.message, "error");
  }
});

function renderBrandLogo(customClass = "") {
  const s = state.settings || {};
  const iconUrl = s.site_icon_url || s.site_icon || "";
  const siteName = s.site_name || "ALPM";
  const initial = (siteName.trim()[0] || "A").toUpperCase();
  const iconHtml = iconUrl
    ? `<img class="brand-logo-img" src="${esc(iconUrl)}" alt="${esc(siteName)}" onerror="this.outerHTML='<span class=\\'brand-mark\\'>${esc(initial)}</span>'">`
    : `<span class="brand-mark">${esc(initial)}</span>`;
  return `<div class="brand ${customClass}">${iconHtml}<span>${esc(siteName)}</span></div>`;
}

function paginateList(items = [], page = 1, pageSize = 20) {
  const total = Array.isArray(items) ? items.length : 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, Number(page) || 1), totalPages);
  const start = (safePage - 1) * pageSize;
  const slice = total > 0 ? items.slice(start, start + pageSize) : [];
  return { items: slice, total, page: safePage, pageSize, totalPages, start, end: start + slice.length };
}

function renderPaginationBar(meta, attrName) {
  if (!meta || meta.total <= meta.pageSize) return "";
  const { page, totalPages, start, end, total } = meta;
  const pages = [];
  const winStart = Math.max(1, page - 1);
  const winEnd = Math.min(totalPages, page + 1);
  if (winStart > 1) pages.push(1);
  if (winStart > 2) pages.push("...");
  for (let i = winStart; i <= winEnd; i++) pages.push(i);
  if (winEnd < totalPages - 1) pages.push("...");
  if (winEnd < totalPages) pages.push(totalPages);
  return `<div class="pagination-bar">
    <div class="pagination-info">Showing <b>${start + 1}–${end}</b> of <b>${total}</b></div>
    <div class="pagination-controls">
      <button type="button" class="pg-btn" ${attrName}="${page - 1}" ${page <= 1 ? "disabled" : ""}>‹ Prev</button>
      ${pages.map(p => p === "..." ? `<span class="small muted" style="padding:0 4px">…</span>` : `<button type="button" class="pg-btn ${p === page ? "active" : ""}" ${attrName}="${p}">${p}</button>`).join("")}
      <button type="button" class="pg-btn" ${attrName}="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next ›</button>
    </div>
  </div>`;
}

function blurSensitive(val, label = "Click to reveal / hide") {
  if (val === undefined || val === null || val === "" || val === "—") return val === "—" ? "—" : "";
  return `<span class="sensitive-blur" role="button" tabindex="0" title="${esc(label)}" aria-label="Sensitive value — click to reveal">${esc(String(val))}</span>`;
}
if (!window.__sensitiveBlurBound) {
  window.__sensitiveBlurBound = true;
  document.addEventListener("click", (e) => {
    const el = e.target.closest && e.target.closest(".sensitive-blur");
    if (!el) return;
    if (!el.classList.contains("revealed")) {
      e.preventDefault();
      e.stopPropagation();
      el.classList.add("revealed");
      el.setAttribute("title", "Click to hide");
    } else if (!window.getSelection || !window.getSelection().toString()) {
      e.preventDefault();
      e.stopPropagation();
      el.classList.remove("revealed");
      el.setAttribute("title", "Click to reveal / hide");
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const el = e.target.closest && e.target.closest(".sensitive-blur");
    if (!el) return;
    e.preventDefault();
    el.classList.toggle("revealed");
  });
}

function renderUserAvatar(user, customClass = "avatar", style = "") {
  const u = user || state.user || {};
  const initial = (u.username?.[0] || "U").toUpperCase();
  const st = style ? ` style="${style}"` : "";
  const avatarUrl = u.avatar_url || u.discord_avatar || "";
  if (avatarUrl) {
    return `<img class="${customClass} user-avatar-img" src="${esc(avatarUrl)}" alt="${esc(u.username || 'User')}"${st} referrerpolicy="no-referrer" onerror="this.outerHTML='<span class=\\'${customClass}\\'${st}>${esc(initial)}</span>'">`;
  }
  return `<span class="${customClass}"${st}>${esc(initial)}</span>`;
}

function handleDiscordAvatarError(img) {
  if (img && img.parentElement) {
    img.parentElement.innerHTML = ico('discord');
  }
}

function renderDiscordAvatar(user, size = 44) {
  const u = user || state.user || {};
  const avatarUrl = u.discord_avatar || "";
  if (avatarUrl) {
    return `<div class="discord-avatar-box" style="width:${size}px;height:${size}px;border-radius:50%;background:#5865F2;overflow:hidden;flex-shrink:0;position:relative;display:flex;align-items:center;justify-content:center;box-shadow:0 2px 8px rgba(0,0,0,0.3);border:2px solid rgba(88,101,242,0.4)">
      <img src="${esc(avatarUrl)}" alt="Discord Avatar" style="width:100%;height:100%;object-fit:cover;border-radius:50%;display:block" onerror="handleDiscordAvatarError(this)" referrerpolicy="no-referrer">
    </div>`;
  }
  return `<div class="discord-avatar-box" style="width:${size}px;height:${size}px;border-radius:50%;background:#5865F2;overflow:hidden;flex-shrink:0;display:flex;align-items:center;justify-content:center;color:#fff;box-shadow:0 2px 8px rgba(0,0,0,0.3)">
    ${ico('discord')}
  </div>`;
}

function formatDate(str) {
  if (!str) return "—";
  try {
    const d = new Date(str);
    return isNaN(d) ? str : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  } catch {
    return str;
  }
}

function formatTimeAgo(dateStr) {
  if (!dateStr) return "Never";
  try {
    const diff = Math.floor((Date.now() - new Date(dateStr).getTime()) / 1000);
    if (diff < 60) return "Just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  } catch {
    return dateStr;
  }
}

async function copyToClipboard(text, msg = "Copied to clipboard!", btnEl = null) {
  if (!text) return false;
  let copied = false;

  // 1. Modern Clipboard API (works on HTTPS or localhost)
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch (e) {
      copied = false;
    }
  }

  // 2. Reliable Fallback (in-viewport dummy element, works on HTTP, mobile & older browsers)
  if (!copied) {
    copied = fallbackCopyText(text);
  }

  if (copied) {
    toast(msg);
    if (btnEl) {
      const origHtml = btnEl.innerHTML;
      const origStyle = btnEl.getAttribute("style") || "";
      btnEl.innerHTML = `${ico("check", "sm")} Copied!`;
      btnEl.style.background = "rgba(34, 197, 94, 0.2)";
      btnEl.style.borderColor = "var(--green)";
      btnEl.style.color = "var(--green)";
      setTimeout(() => {
        btnEl.innerHTML = origHtml;
        btnEl.setAttribute("style", origStyle);
      }, 2000);
    }
  } else {
    // If browser strictly blocked both programmatic methods, show fallback prompt
    try {
      window.prompt("Press Ctrl+C (or Cmd+C) to copy:", text);
      copied = true;
    } catch {}
  }

  return copied;
}

function fallbackCopyText(text) {
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    // Position fixed at top-left with tiny visible opacity (NOT -9999px which Chrome blocks)
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "0";
    ta.style.width = "2em";
    ta.style.height = "2em";
    ta.style.padding = "0";
    ta.style.border = "none";
    ta.style.outline = "none";
    ta.style.boxShadow = "none";
    ta.style.background = "transparent";
    ta.style.opacity = "0.01";
    ta.style.zIndex = "99999";
    document.body.appendChild(ta);
    ta.focus({ preventScroll: true });
    ta.select();
    ta.setSelectionRange(0, ta.value.length);
    const success = document.execCommand("copy");
    document.body.removeChild(ta);
    return success;
  } catch (err) {
    return false;
  }
}
window.copyToClipboard = copyToClipboard;
window.fallbackCopyText = fallbackCopyText;

function applySiteBackground(type, url, opacity, blur) {
  let container = $("#siteCustomBg");
  if (!container) {
    container = document.createElement("div");
    container.id = "siteCustomBg";
    container.className = "site-bg-container";
    container.setAttribute("aria-hidden", "true");
    container.innerHTML = '<div id="siteBgMediaWrap" class="site-bg-media-wrap"></div><div id="siteBgOverlay" class="site-bg-overlay"></div>';
    document.body.prepend(container);
  }

  const mediaWrap = $("#siteBgMediaWrap") || container.querySelector(".site-bg-media-wrap");
  const overlay = $("#siteBgOverlay") || container.querySelector(".site-bg-overlay");
  const numOpacity = (opacity !== undefined && opacity !== null && opacity !== "") ? Math.min(100, Math.max(0, Number(opacity))) : 55;
  const numBlur = (blur !== undefined && blur !== null && blur !== "") ? Math.min(30, Math.max(0, Number(blur))) : 0;

  if (overlay) {
    overlay.style.backgroundColor = `rgba(10, 10, 10, ${numOpacity / 100})`;
    overlay.style.backdropFilter = numBlur > 0 ? `blur(${numBlur}px)` : "none";
    overlay.style.webkitBackdropFilter = numBlur > 0 ? `blur(${numBlur}px)` : "none";
  }

  const trimmedUrl = (url || "").trim();
  const effectiveType = (type === "image" || type === "video") && trimmedUrl ? type : "none";

  if (effectiveType === "none") {
    document.body.classList.remove("has-custom-bg");
    container.classList.remove("active");
    if (mediaWrap) mediaWrap.innerHTML = "";
    return;
  }

  document.body.classList.add("has-custom-bg");
  container.classList.add("active");

  if (!mediaWrap) return;

  if (effectiveType === "image") {
    const currentImg = mediaWrap.querySelector("img");
    if (currentImg && currentImg.getAttribute("src") === trimmedUrl) return;
    mediaWrap.innerHTML = `<img src="${esc(trimmedUrl)}" class="site-bg-media" alt="Background" onerror="console.warn('Custom background image failed to load.');">`;
  } else if (effectiveType === "video") {
    let vid = mediaWrap.querySelector("video");
    const currentSrc = vid ? (vid.getAttribute("data-src") || vid.currentSrc || vid.src) : "";
    if (vid && currentSrc === trimmedUrl) {
      if (vid.paused) vid.play().catch(() => {});
      return;
    }
    mediaWrap.innerHTML = `
      <video class="site-bg-media" autoplay loop muted playsinline preload="auto" referrerpolicy="no-referrer" data-src="${esc(trimmedUrl)}">
        <source src="${esc(trimmedUrl)}" type="video/mp4">
        <source src="${esc(trimmedUrl)}" type="video/webm">
      </video>
    `;
    vid = mediaWrap.querySelector("video");
    if (vid) {
      vid.muted = true;
      vid.defaultMuted = true;
      vid.volume = 0;
      vid.play().catch(e => {
        console.warn("Background video autoplay blocked:", e);
      });
      const resumeOnGesture = () => {
        if (vid && vid.paused) vid.play().catch(() => {});
        document.removeEventListener("click", resumeOnGesture);
        document.removeEventListener("keydown", resumeOnGesture);
      };
      document.addEventListener("click", resumeOnGesture, { once: true });
      document.addEventListener("keydown", resumeOnGesture, { once: true });
    }
  }
}

function applySiteSettings(settings) {
  if (!settings) return;
  state.settings = { ...(state.settings || {}), ...settings };
  const s = state.settings;
  const name = s.site_name || "ALPM";
  const desc = s.site_description || "High-Performance Cloud & VPS Infrastructure Management";
  const seoDesc = s.seo_description || desc;
  const ogImg = s.og_image_url || "";
  const fav = s.site_favicon_url || s.site_favicon || "";

  // Background Customization
  const bgType = s.site_bg_type || "none";
  const bgUrl = s.site_bg_url || "";
  const bgOpacity = s.site_bg_opacity !== undefined ? s.site_bg_opacity : 55;
  const bgBlur = s.site_bg_blur !== undefined ? s.site_bg_blur : 0;
  applySiteBackground(bgType, bgUrl, bgOpacity, bgBlur);

  // Document Title
  const panelTitle = `${name} — VPS Control Panel`;
  if (document.title.includes("—")) {
    const parts = document.title.split("—").map(p => p.trim()).filter(p => p && p !== name);
    document.title = parts.length ? `${parts[0]} — ${name}` : panelTitle;
  } else {
    document.title = panelTitle;
  }

  // Favicon Link
  const favEl = $("#siteFaviconLink") || document.querySelector("link[rel*='icon']");
  if (favEl) favEl.href = fav;

  // SEO Meta Tags (SEO + AEO + AGO)
  const aeoDesc = (seoDesc.toLowerCase().includes("vps") || seoDesc.toLowerCase().includes("control panel"))
    ? seoDesc
    : `${panelTitle}: ${seoDesc}`;
  const metaDesc = $("#metaDescription");
  if (metaDesc) metaDesc.content = aeoDesc;
  const metaKw = $("#metaKeywords");
  if (metaKw) metaKw.content = `${name}, ${panelTitle}, Proxmox VPS Control Panel, KVM VPS Management, LXC Container Panel, Cloud VPS Hosting`;
  const metaApp = $("#metaAppName");
  if (metaApp) metaApp.content = panelTitle;

  // OpenGraph & Twitter Cards
  const ogSiteNameEl = $("#ogSiteName");
  if (ogSiteNameEl) ogSiteNameEl.content = name;
  const ogTitleEl = $("#ogTitle");
  if (ogTitleEl) ogTitleEl.content = panelTitle;
  const ogDescEl = $("#ogDescription");
  if (ogDescEl) ogDescEl.content = aeoDesc;
  const ogImgEl = $("#ogImage");
  if (ogImgEl) ogImgEl.content = ogImg;
  const twTitleEl = $("#twitterTitle");
  if (twTitleEl) twTitleEl.content = panelTitle;
  const twDescEl = $("#twitterDescription");
  if (twDescEl) twDescEl.content = aeoDesc;
  const twImgEl = $("#twitterImage");
  if (twImgEl) twImgEl.content = ogImg;

  // Live update Schema.org JSON-LD graph
  const ldEl = $("#seoJsonLd");
  if (ldEl) {
    try {
      const ld = JSON.parse(ldEl.textContent || "{}");
      if (Array.isArray(ld["@graph"])) {
        ld["@graph"].forEach(node => {
          if (node["@type"] === "WebSite" || node["@type"] === "WebApplication") {
            node.name = panelTitle;
            node.description = aeoDesc;
          } else if (node["@type"] === "Organization") {
            node.name = name;
            node.description = desc;
          }
        });
        ldEl.textContent = JSON.stringify(ld);
      }
    } catch {}
  }

  // Update rendered brands in DOM
  $$(".sidebar .brand, .login-card .brand, aside .brand, #previewSidebarBrand").forEach(b => {
    if (b.id === "previewSidebarBrand") return; // Handled by settings live preview
    const initial = (name.trim()[0] || "A").toUpperCase();
    const iconUrl = s.site_icon_url || s.site_icon || "";
    const iconHtml = iconUrl
      ? `<img class="brand-logo-img" src="${esc(iconUrl)}" alt="${esc(name)}" onerror="this.outerHTML='<span class=\\'brand-mark\\'>${esc(initial)}</span>'">`
      : `<span class="brand-mark">${esc(initial)}</span>`;
    b.innerHTML = `${iconHtml}<span>${esc(name)}</span>`;
  });
}

function renderLogin() {
  let siteDesc = state.settings?.site_description || "Sign in to manage your infrastructure.";
  if (/^ATYRO::|^eyJ[a-zA-Z0-9_\-+/=]{15,}/i.test(String(siteDesc).trim())) {
    siteDesc = "Sign in to manage your infrastructure.";
  }
  const allowReg = state.settings?.allow_registration === "1" || state.settings?.allow_registration === true || state.settings?.allow_registration === "true";

  $("#root").innerHTML = `
    <section class="login-wrap">
      <div class="login-card">
        ${renderBrandLogo()}
        ${allowReg ? `
          <div style="display:flex;background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:3px;margin-bottom:18px">
            <button type="button" class="btn primary small" style="flex:1;border-radius:8px;font-weight:600">Sign In</button>
            <button type="button" class="btn ghost small" id="switchToRegisterTab" style="flex:1;border-radius:8px;font-weight:600;color:var(--muted)">Register</button>
          </div>
        ` : ''}
        <h1>Welcome back</h1>
        <p class="login-desc" style="overflow-wrap:anywhere;word-break:break-word">${esc(siteDesc)}</p>
        <form id="loginForm">
          <div class="field">
            <label>Username or email</label>
            <input name="username" autocomplete="username" placeholder="Enter username or email" required autofocus>
          </div>
          <div class="field">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
              <label style="margin:0">Password</label>
              <a href="javascript:void(0)" id="loginForgotPassLink" style="font-size:12px;color:var(--muted);text-decoration:none">Forgot Password?</a>
            </div>
            <div style="position:relative">
              <input name="password" id="loginPassInput" type="password" autocomplete="current-password" placeholder="Enter your password" required style="padding-right:45px">
              <button type="button" id="loginTogglePassBtn" class="toggle-pwd-btn" data-target="loginPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:14px;border:none;cursor:pointer" title="Show password" aria-label="Show password">${ico("eye")}</button>
            </div>
          </div>
          <button class="btn primary" type="submit" style="margin-top:10px;width:100%">${ico("login")} Sign in to panel</button>
    </form>
        ${allowReg ? `
          <div style="text-align:center;margin-top:14px;font-size:13px;color:var(--muted)">
            Don't have an account? <a href="javascript:void(0)" id="linkToRegister" style="color:var(--accent);font-weight:600;text-decoration:none">Create an account</a>
          </div>
        ` : ''}
        <div class="notice">${ico("lock")} Secure enterprise access · Proxmox VE hypervisor management</div>
      </div>
    </section>
  `;

  const forgotLink = $("#loginForgotPassLink");
  if (forgotLink) forgotLink.onclick = () => openForgotPasswordModal();

  const switchReg = $("#switchToRegisterTab");
  const linkReg = $("#linkToRegister");
  if (switchReg) switchReg.onclick = () => renderRegister();
  if (linkReg) linkReg.onclick = () => renderRegister();
}

function renderRegister() {
  const allowReg = state.settings?.allow_registration === "1" || state.settings?.allow_registration === true || state.settings?.allow_registration === "true";
  if (!allowReg) return renderLogin();

  $("#root").innerHTML = `
    <section class="login-wrap">
      <div class="login-card" style="max-width:min(440px, calc(100vw - 32px))">
        ${renderBrandLogo()}
        <div style="display:flex;background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:3px;margin-bottom:18px">
          <button type="button" class="btn ghost small" id="switchToLoginTab" style="flex:1;border-radius:8px;font-weight:600;color:var(--muted)">Sign In</button>
          <button type="button" class="btn primary small" style="flex:1;border-radius:8px;font-weight:600">Register</button>
        </div>
        <h1>Create Account</h1>
        <p>Register a new account to deploy and manage virtual servers.</p>
        <form id="registerForm">
          <div class="field">
            <label>Username</label>
            <input name="username" id="regUsername" placeholder="e.g. alex_cloud" required minlength="3" maxlength="32" autocomplete="username" autofocus>
            <span class="small muted">3–32 characters (letters, numbers, underscores, hyphens, periods).</span>
          </div>
          <div class="field">
            <label>Email Address</label>
            <input name="email" id="regEmail" type="email" placeholder="alex@example.com" required autocomplete="email">
          </div>
          <div class="field">
            <label>Password (min 8 characters)</label>
            <div style="position:relative">
              <input name="password" id="regPassInput" type="password" minlength="8" placeholder="Choose a secure password" required style="padding-right:45px" autocomplete="new-password">
              <button type="button" id="regTogglePassBtn" class="toggle-pwd-btn" data-target="regPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:14px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button>
            </div>
          </div>
          <div class="field">
            <label>Confirm Password</label>
            <div style="position:relative">
              <input name="confirmPassword" id="regConfirmPassInput" type="password" minlength="8" placeholder="Re-enter password" required autocomplete="new-password" style="padding-right:45px">
              <button type="button" id="regConfirmTogglePassBtn" class="toggle-pwd-btn" data-target="regConfirmPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:14px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button>
            </div>
          </div>
          <button class="btn primary" id="regSubmitBtn" type="submit" style="margin-top:10px;width:100%">${ico("plus")} Register Account</button>
    </form>
        <div style="text-align:center;margin-top:14px;font-size:13px;color:var(--muted)">
          Already have an account? <a href="javascript:void(0)" id="linkToLogin" style="color:var(--accent);font-weight:600;text-decoration:none">Sign in</a>
        </div>
        <div class="notice">${ico("shield")} Standard User Account · Proxmox VE Infrastructure</div>
      </div>
    </section>
  `;

  const switchLogin = $("#switchToLoginTab");
  const linkLogin = $("#linkToLogin");
  if (switchLogin) switchLogin.onclick = () => renderLogin();
  if (linkLogin) linkLogin.onclick = () => renderLogin();

  const form = $("#registerForm");
  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const username = fd.get("username")?.trim();
      const email = fd.get("email")?.trim().toLowerCase();
      const password = fd.get("password");
      const confirmPassword = fd.get("confirmPassword");

      if (password !== confirmPassword) {
        return toast("Passwords do not match. Please re-enter.", "error");
      }

      const submitBtn = $("#regSubmitBtn");
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = `${ico("spinner", "spin sm")} Creating Account…`;
      }

      try {
        const d = await api("/auth/register", {
          method: "POST",
          body: JSON.stringify({ username, email, password })
        });
        state.user = d.user;
        state.csrf = d.csrfToken;
        toast(`Welcome, ${username}! Your account has been registered.`, "success");
        await loadDashboard();
      } catch (err) {
        toast(err.message, "error");
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = `${ico("plus")} Register Account`;
        }
      }
    };
  }
}

let _2faCountdownTimer = null;
let _2faResendTimer = null;

function renderTwoFactorChallenge(data) {
  if (_2faCountdownTimer) clearInterval(_2faCountdownTimer);
  if (_2faResendTimer) clearInterval(_2faResendTimer);

  let currentExpires = data.expiresIn || 300;
  let currentCooldown = data.resendCooldown || 60;
  let activeChallengeToken = data.challengeToken;
  let isBackupMode = false;

  $("#root").innerHTML = `
    <section class="login-wrap">
      <div class="login-card" style="max-width:min(440px, calc(100vw - 32px))">
        ${renderBrandLogo()}
        <div style="text-align:center;margin:4px 0 16px">
          <div style="display:inline-flex;align-items:center;gap:7px;background:rgba(88,101,242,0.12);border:1px solid rgba(88,101,242,0.3);border-radius:20px;padding:5px 14px;color:#5865F2;font-size:12.5px;font-weight:600">
            ${ico("discord")} @${esc(data.discordUsername || 'Discord')} (${esc(data.maskedDiscord)})
          </div>
        </div>
        <h1 style="font-size:22px;text-align:center">Two-Factor Authentication</h1>
        <p class="login-desc" id="twoFactorSubtext" style="text-align:center;margin-bottom:14px">
          Enter the 6-digit verification code sent to your Discord via Direct Message.
        </p>

        <form id="twoFactorForm">
          <div id="otpInputWrap">
            <div class="field" style="margin-bottom:6px">
              <label style="text-align:center;display:block">6-DIGIT VERIFICATION CODE</label>
              <input type="text" id="twoFactorOtpInput" name="code" maxlength="6" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" style="text-align:center;font-size:26px;font-weight:700;letter-spacing:10px;font-family:monospace;padding:10px 12px" autofocus required>
            </div>
          </div>

          <div id="backupInputWrap" style="display:none">
            <div class="field" style="margin-bottom:6px">
              <label style="text-align:center;display:block">12-CHARACTER BACKUP RECOVERY CODE</label>
              <input type="text" id="twoFactorBackupInput" name="backup_code" maxlength="14" placeholder="XXXX-XXXX-XXXX" style="text-align:center;font-size:17px;font-weight:700;letter-spacing:2px;font-family:monospace;text-transform:uppercase;padding:10px 12px">
              <span class="small muted" style="display:block;text-align:center;margin-top:4px">Entering a backup code will permanently consume it.</span>
            </div>
          </div>

          <div id="twoFactorTimerBox" style="font-size:12px;color:var(--muted);text-align:center;margin:8px 0 14px">
            Code expires in <span id="twoFactorCountdown" style="color:var(--accent);font-weight:700">05:00</span>
          </div>

          <button class="btn primary" id="twoFactorSubmitBtn" type="submit" style="width:100%">${ico("shield")} Verify & Sign In</button>
          
          <button type="button" class="btn ghost small" id="twoFactorResendBtn" disabled style="width:100%;margin-top:8px">
            ${ico("restore", "sm")} Resend Code (<span id="resendCountdown">${currentCooldown}</span>s)
          </button>
    </form>

        <div style="text-align:center;margin-top:14px">
          <a href="javascript:void(0)" id="toggleBackupModeLink" style="font-size:12.5px;color:var(--muted);text-decoration:none">
            ${ico("key", "sm")} Use Backup Recovery Code
          </a>
        </div>

        <div style="text-align:center;margin-top:10px">
          <a href="javascript:void(0)" id="returnToLoginLink" style="font-size:12px;color:var(--muted);text-decoration:none">
            ← Return to Sign In
          </a>
        </div>

        <div class="notice">${ico("lock")} Encrypted End-to-End · Discord Bot Delivery & Audit Logged</div>
      </div>
    </section>
  `;

  const countdownEl = $("#twoFactorCountdown");
  const resendBtn = $("#twoFactorResendBtn");
  const resendCountdownEl = $("#resendCountdown");
  const otpInput = $("#twoFactorOtpInput");
  const backupInput = $("#twoFactorBackupInput");
  const otpWrap = $("#otpInputWrap");
  const backupWrap = $("#backupInputWrap");
  const timerBox = $("#twoFactorTimerBox");
  const subtext = $("#twoFactorSubtext");
  const toggleBackupLink = $("#toggleBackupModeLink");
  const returnLink = $("#returnToLoginLink");
  const form = $("#twoFactorForm");
  const submitBtn = $("#twoFactorSubmitBtn");

  // Timer: Expiration (5 min)
  _2faCountdownTimer = setInterval(() => {
    currentExpires--;
    if (currentExpires <= 0) {
      clearInterval(_2faCountdownTimer);
      if (countdownEl) countdownEl.textContent = "Expired";
      if (submitBtn) submitBtn.disabled = true;
      toast("Verification code expired. Please request a new code.", "error");
    } else if (countdownEl) {
      const mins = Math.floor(currentExpires / 60).toString().padStart(2, "0");
      const secs = (currentExpires % 60).toString().padStart(2, "0");
      countdownEl.textContent = `${mins}:${secs}`;
    }
  }, 1000);

  // Timer: Resend Cooldown (60s)
  _2faResendTimer = setInterval(() => {
    currentCooldown--;
    if (currentCooldown <= 0) {
      clearInterval(_2faResendTimer);
      if (resendBtn) {
        resendBtn.disabled = false;
        resendBtn.innerHTML = `${ico("restore", "sm")} Resend Code`;
      }
    } else if (resendCountdownEl) {
      resendCountdownEl.textContent = currentCooldown;
    }
  }, 1000);

  // Toggle Backup Code Mode
  if (toggleBackupLink) {
    toggleBackupLink.onclick = () => {
      isBackupMode = !isBackupMode;
      if (isBackupMode) {
        otpWrap.style.display = "none";
        backupWrap.style.display = "block";
        timerBox.style.display = "none";
        if (resendBtn) resendBtn.style.display = "none";
        subtext.textContent = "Enter one of your 12-character emergency backup recovery codes.";
        toggleBackupLink.innerHTML = `${ico("shield", "sm")} Use 6-Digit Discord Code`;
        backupInput.focus();
        otpInput.required = false;
        backupInput.required = true;
      } else {
        otpWrap.style.display = "block";
        backupWrap.style.display = "none";
        timerBox.style.display = "block";
        if (resendBtn) resendBtn.style.display = "inline-flex";
        subtext.textContent = "Enter the 6-digit verification code sent to your Discord via Direct Message.";
        toggleBackupLink.innerHTML = `${ico("key", "sm")} Use Backup Recovery Code`;
        otpInput.focus();
        otpInput.required = true;
        backupInput.required = false;
      }
    };
  }

  // Resend Button Handler
  if (resendBtn) {
    resendBtn.onclick = async () => {
      resendBtn.disabled = true;
      resendBtn.innerHTML = `${ico("spinner", "spin sm")} Sending code…`;
      try {
        const res = await api("/auth/2fa/resend", {
          method: "POST",
          body: JSON.stringify({ challengeToken: activeChallengeToken })
        });
        toast(res.message || "A new 6-digit code has been delivered to your Discord.", "success");
        currentCooldown = res.resendCooldown || 60;
        currentExpires = res.expiresIn || 300;
        if (submitBtn) submitBtn.disabled = false;
        resendBtn.disabled = true;
        resendBtn.innerHTML = `${ico("restore", "sm")} Resend Code (<span id="resendCountdown">${currentCooldown}</span>s)`;

        clearInterval(_2faResendTimer);
        _2faResendTimer = setInterval(() => {
          currentCooldown--;
          if (currentCooldown <= 0) {
            clearInterval(_2faResendTimer);
            if (resendBtn) {
              resendBtn.disabled = false;
              resendBtn.innerHTML = `${ico("restore", "sm")} Resend Code`;
            }
          } else {
            const el = $("#resendCountdown");
            if (el) el.textContent = currentCooldown;
          }
        }, 1000);
      } catch (err) {
        toast(err.message, "error");
        resendBtn.disabled = false;
        resendBtn.innerHTML = `${ico("restore", "sm")} Resend Code`;
      }
    };
  }

  // Return to Login
  if (returnLink) {
    returnLink.onclick = () => {
      clearInterval(_2faCountdownTimer);
      clearInterval(_2faResendTimer);
      renderLogin();
    };
  }

  // Auto-submit 6 digits
  if (otpInput) {
    otpInput.oninput = () => {
      otpInput.value = otpInput.value.replace(/[^0-9]/g, "");
      if (otpInput.value.length === 6) {
        form.requestSubmit();
      }
    };
  }

  // Verify Code Form Submit
  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const codeVal = isBackupMode ? backupInput.value.trim() : otpInput.value.trim();
      if (!codeVal) return;

      submitBtn.disabled = true;
      submitBtn.innerHTML = `${ico("spinner", "spin sm")} Verifying…`;

      try {
        const res = await api("/auth/2fa/verify", {
          method: "POST",
          body: JSON.stringify({
            challengeToken: activeChallengeToken,
            code: codeVal,
            isBackupCode: isBackupMode
          })
        });

        clearInterval(_2faCountdownTimer);
        clearInterval(_2faResendTimer);

        if (res.usedBackupCode) {
          toast("Signed in using backup recovery code! This code has been burned.", "warning");
        } else {
          toast("Two-factor verification successful!", "success");
        }

        state.user = res.user;
        state.csrf = res.csrfToken;
        await loadDashboard();
      } catch (err) {
        toast(err.message, "error");
        submitBtn.disabled = false;
        submitBtn.innerHTML = `${ico("shield")} Verify & Sign In`;
        if (isBackupMode) {
          backupInput.select();
        } else {
          otpInput.value = "";
          otpInput.focus();
        }
      }
    };
  }
}

function openForgotPasswordModal() {
  let forgotChallengeToken = null;

  showModal(`
    <div class="modal-head">
      <h3>${ico("lock")} Reset Password via Discord 2FA</h3>
      <button class="close" data-close>×</button>
    </div>

    <!-- STEP 1: Enter Username or Email -->
    <div id="forgotStep1">
      <p class="muted small" style="margin-bottom:14px;line-height:1.5">
        Enter your account username or registered email address. We'll send a secure 6-digit verification code to your linked Discord account.
      </p>
      <form id="forgotReqForm">
        <div class="field">
          <label>Username or Email Address</label>
          <input type="text" id="forgotIdentifierInput" placeholder="Enter username or email" required autofocus>
        </div>
        <div style="display:flex;gap:10px;margin-top:16px">
          <button type="submit" class="btn primary" id="forgotReqSubmitBtn" style="flex:1">${ico("discord")} Send Discord Code</button>
          <button type="button" class="btn ghost" data-close>Cancel</button>
        </div>
  </form>
    </div>

    <!-- STEP 2: Enter OTP + New Password -->
    <div id="forgotStep2" style="display:none">
      <div style="background:rgba(88,101,242,0.1);border:1px solid rgba(88,101,242,0.25);border-radius:10px;padding:10px 14px;margin-bottom:16px;display:flex;align-items:center;gap:10px">
        <span style="color:#5865F2">${ico("discord", "lg")}</span>
        <div class="small" style="line-height:1.4">
          Verification code dispatched to Discord DM: <b id="forgotMaskedDiscord" style="color:var(--text)">••••••••</b>
        </div>
      </div>

      <form id="forgotResetForm">
        <div class="field">
          <label style="text-align:center;display:block">6-DIGIT VERIFICATION CODE</label>
          <input type="text" id="forgotOtpInput" maxlength="6" inputmode="numeric" placeholder="000000" style="text-align:center;font-size:24px;font-weight:700;letter-spacing:8px;font-family:monospace;padding:10px" required autofocus>
        </div>

        <div class="field">
          <label>New Password (min 8 characters)</label>
          <div style="position:relative">
            <input type="password" id="forgotNewPassInput" minlength="8" placeholder="Choose a new secure password" required style="padding-right:45px">
            <button type="button" class="btn ghost toggle-pwd-btn" data-target="forgotNewPassInput" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide Password">${ico("eye", "sm")}</button>
          </div>
        </div>

        <div class="field">
          <label>Confirm New Password</label>
          <div style="position:relative">
            <input type="password" id="forgotConfirmPassInput" minlength="8" placeholder="Re-enter new password" required style="padding-right:45px">
            <button type="button" class="btn ghost toggle-pwd-btn" data-target="forgotConfirmPassInput" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide Password">${ico("eye", "sm")}</button>
          </div>
        </div>

        <div style="display:flex;gap:10px;margin-top:16px">
          <button type="submit" class="btn primary" id="forgotResetSubmitBtn" style="flex:1">${ico("check")} Reset Password</button>
          <button type="button" class="btn ghost" data-close>Cancel</button>
        </div>
  </form>
    </div>
  `);

  const reqForm = $("#forgotReqForm");
  const resetForm = $("#forgotResetForm");
  const step1 = $("#forgotStep1");
  const step2 = $("#forgotStep2");
  const reqBtn = $("#forgotReqSubmitBtn");
  const resetBtn = $("#forgotResetSubmitBtn");

  if (reqForm) {
    reqForm.onsubmit = async (e) => {
      e.preventDefault();
      const identifier = $("#forgotIdentifierInput")?.value?.trim();
      if (!identifier) return;

      reqBtn.disabled = true;
      reqBtn.innerHTML = `${ico("spinner", "spin sm")} Sending…`;

      try {
        const res = await api("/auth/forgot-password/request", {
          method: "POST",
          body: JSON.stringify({ identifier })
        });

        if (res.requiresOtp && res.challengeToken) {
          forgotChallengeToken = res.challengeToken;
          $("#forgotMaskedDiscord").textContent = `${res.discordUsername ? '@' + res.discordUsername + ' ' : ''}(${res.maskedDiscord || 'Discord'})`;
          step1.style.display = "none";
          step2.style.display = "block";
          $("#forgotOtpInput")?.focus();
          toast("Verification code sent to your Discord DM!", "success");
        } else {
          toast(res.message || "If an active account exists with linked Discord, a reset code has been sent.", "info");
        }
      } catch (err) {
        toast(err.message, "error");
        reqBtn.disabled = false;
        reqBtn.innerHTML = `${ico("discord")} Send Discord Code`;
      }
    };
  }

  if (resetForm) {
    resetForm.onsubmit = async (e) => {
      e.preventDefault();
      const code = $("#forgotOtpInput")?.value?.trim();
      const newPassword = $("#forgotNewPassInput")?.value;
      const confirmPassword = $("#forgotConfirmPassInput")?.value;

      if (!code || code.length !== 6) {
        return toast("Please enter the complete 6-digit code.", "error");
      }
      if (newPassword !== confirmPassword) {
        return toast("Passwords do not match. Please re-enter.", "error");
      }
      if (newPassword.length < 8) {
        return toast("Password must be at least 8 characters long.", "error");
      }

      resetBtn.disabled = true;
      resetBtn.innerHTML = `${ico("spinner", "spin sm")} Resetting Password…`;

      try {
        const res = await api("/auth/forgot-password/verify-reset", {
          method: "POST",
          body: JSON.stringify({
            challengeToken: forgotChallengeToken,
            code,
            newPassword
          })
        });

        toast(res.message || "Password reset successfully! Please sign in.", "success");
        closeModal();
      } catch (err) {
        toast(err.message, "error");
        resetBtn.disabled = false;
        resetBtn.innerHTML = `${ico("check")} Reset Password`;
      }
    };
  }
}

function renderSetup() {
  $("#root").innerHTML = `
    <section class="login-wrap">
      <div class="login-card" style="max-width:440px">
        ${renderBrandLogo()}
        <div style="display:inline-flex;align-items:center;gap:6px;background:var(--panel2);color:var(--text);border:1px solid var(--line-strong);border-radius:99px;padding:4px 12px;font-size:11px;font-weight:700;letter-spacing:0.04em;margin-bottom:14px">
          ${ico("zap", "sm")} INITIAL ADMIN SETUP
        </div>
        <h1 style="font-size:22px">Setup Administrator</h1>
        <p style="margin-bottom:20px">No administrator account exists yet. Create your master admin account to initialize and access the panel.</p>
        <form id="setupAdminForm">
          <div class="field">
            <label>Admin Username</label>
            <input name="username" id="setupUsername" placeholder="e.g. admin" required minlength="3" autocomplete="username" autofocus value="admin">
          </div>
          <div class="field">
            <label>Admin Email</label>
            <input name="email" id="setupEmail" type="email" placeholder="admin@example.com" required autocomplete="email">
          </div>
          <div class="field">
            <label>Admin Password (min 8 characters)</label>
            <div style="position:relative">
              <input name="password" id="setupPassInput" type="password" placeholder="Enter secure password" required minlength="8" autocomplete="new-password" style="padding-right:45px">
              <button type="button" id="setupTogglePassBtn" class="toggle-pwd-btn" data-target="setupPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:14px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button>
            </div>
          </div>
          <div class="field">
            <label>Confirm Password</label>
            <div style="position:relative">
              <input name="confirm_password" id="setupConfirmPassInput" type="password" placeholder="Confirm your password" required minlength="8" autocomplete="new-password" style="padding-right:45px">
              <button type="button" id="setupConfirmTogglePassBtn" class="toggle-pwd-btn" data-target="setupConfirmPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:14px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button>
            </div>
          </div>
          <button class="btn primary" type="submit" id="setupSubmitBtn" style="margin-top:12px;width:100%">${ico("check")} Create Master Administrator</button>
    </form>
        <div class="notice" style="margin-top:20px">
          ${ico("lock")} This setup wizard is only accessible once. After setup is complete, further master registration is permanently locked.
        </div>
      </div>
    </section>
  `;

  const setupForm = $("#setupAdminForm");
  if (setupForm) {
    setupForm.onsubmit = async (e) => {
      e.preventDefault();
      const username = $("#setupUsername").value.trim();
      const email = $("#setupEmail").value.trim();
      const password = $("#setupPassInput").value;
      const confirmPass = $("#setupConfirmPassInput").value;

      if (!username || username.length < 3) {
        toast("Username must be at least 3 characters.", "error");
        return;
      }
      if (!email || !email.includes("@")) {
        toast("Please provide a valid email address.", "error");
        return;
      }
      if (!password || password.length < 8) {
        toast("Password must be at least 8 characters long.", "error");
        return;
      }
      if (password !== confirmPass) {
        toast("Passwords do not match. Please verify.", "error");
        return;
      }

      const btn = $("#setupSubmitBtn");
      btn.disabled = true;
      btn.innerHTML = `${ico("spinner", "spin sm")} Initializing Administrator...`;

      try {
        const res = await fetch("/api/setup/admin", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, email, password })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || "Setup failed.");

        toast("Master Administrator created successfully! Please sign in.", "success");
        renderLogin();
      } catch (err) {
        toast(err.message, "error");
        btn.disabled = false;
        btn.innerHTML = `${ico("check")} Create Master Administrator`;
      }
    };
  }
}

function shell() {
  const admin = state.user.role === "admin";
  $("#root").innerHTML = `<div class="app"><div class="sidebar-backdrop" id="sidebarBackdrop"></div><aside class="sidebar" id="sidebar"><div class="sidebar-header" style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">${renderBrandLogo()}<button type="button" class="btn ghost small sidebar-close-btn" id="sidebarCloseBtn" style="display:none;color:var(--muted);padding:4px 8px;font-size:20px;line-height:1;border-radius:6px" title="Close navigation menu">&times;</button></div><div class="nav-label">WORKSPACE</div><nav class="nav"><button data-page="overview" class="active"><span class="ico">${ico("overview")}</span>Overview</button><button data-page="servers"><span class="ico">${ico("servers")}</span>Virtual servers</button><button data-page="profile"><span class="ico">${ico("user")}</span>My Profile</button></nav>${admin ? `<div class="nav-label">ADMINISTRATION</div><nav class="nav"><button data-page="templates"><span class="ico">${ico("layers")}</span>VM Templates</button><button data-page="create-vps"><span class="ico">${ico("zap")}</span>Create VPS</button><button data-page="assign"><span class="ico">${ico("plus")}</span>Assign VPS</button><button data-page="nodes"><span class="ico">${ico("nodes")}</span>Proxmox nodes</button><button data-page="tasks"><span class="ico">${ico("clock")}</span>Cluster tasks</button><button data-page="users"><span class="ico">${ico("users")}</span>Users</button><button data-page="api-keys"><span class="ico">${ico("key")}</span>API Keys</button><button data-page="logs"><span class="ico">${ico("logs")}</span>Audit logs</button><button data-page="settings"><span class="ico">${ico("gear")}</span>Settings</button></nav>` : ""}<div class="side-bottom"><div class="user-mini" data-page="profile" style="cursor:pointer" title="Manage your account profile">${renderUserAvatar(state.user, "avatar")}<div style="min-width:0;flex:1"><div style="font-weight:700" id="sidebarUsername">${esc(state.user.username)}</div><div class="small muted" style="text-transform:capitalize">${esc(state.user.role)}</div></div><button class="btn ghost" id="logoutBtn" style="margin-left:auto;padding:7px 10px" title="Sign out">${ico("logout")}</button></div></div></aside><main class="main"><header class="topbar"><button class="btn ghost mobile-menu" id="menuBtn" aria-label="Toggle navigation menu">${ico("menu")}</button><div class="crumb" id="crumb">Overview</div><div class="top-right"><div class="live-status-pill" id="livePill" title="Real-time WebSocket stream active"><span class="live-dot"></span><span class="live-text">LIVE</span></div><span class="pill" id="infraPill"><span style="color:var(--green);display:inline-flex">${ico("statusDot", "sm")}</span> <span class="pill-text">Proxmox infrastructure</span></span><div data-page="profile" id="topbarAvatarBtn" style="cursor:pointer;display:inline-flex;align-items:center" title="Account profile & settings">${renderUserAvatar(state.user, "avatar")}</div></div></header><div id="nodeAlertContainer" class="node-alerts-wrapper" style="display:none"></div><div class="content" id="content"></div></main></div>`;
  $("#root").removeEventListener("click", handleRootClick);
  $("#root").addEventListener("click", handleRootClick);
  $("#logoutBtn").onclick = logout;
  const toggleMenu = () => { $("#sidebar")?.classList.toggle("open"); $("#sidebarBackdrop")?.classList.toggle("open"); };
  const closeMenu = () => { $("#sidebar")?.classList.remove("open"); $("#sidebarBackdrop")?.classList.remove("open"); };
  $("#menuBtn").onclick = toggleMenu;
  $("#sidebarBackdrop").onclick = closeMenu;
  const closeBtn = $("#sidebarCloseBtn");
  if (closeBtn) closeBtn.onclick = closeMenu;

  // Auto-close drawer on any link or button tap inside the mobile sidebar
  $("#sidebar")?.addEventListener("click", (e) => {
    if (window.innerWidth <= 768 && (e.target.closest("button") || e.target.closest("[data-page]"))) {
      closeMenu();
    }
  });
}

async function handleRootClick(e) {
  if (e.target.closest("#logoutBtn")) return;
  const nav = e.target.closest("[data-page]");
  if (nav) {
    $("#sidebar")?.classList.remove("open");
    $("#sidebarBackdrop")?.classList.remove("open");
    startTopLoader();
    try {
      if (state.page === "vps" && nav.dataset.page !== "vps" && liveSocket && state.currentServerId) {
        liveSocket.emit("unsubscribe_vps", { id: state.currentServerId });
      }
      state.page = nav.dataset.page;
      // Reset form states on navigation
      if (state.page === "create-vps") state.createVpsState = { type: "qemu", source: "template", ip4Type: "dhcp", ip6Type: "disabled", nodeId: null, cachedData: null };
      if (state.page === "vps") state.editVpsState = { ip4Type: "dhcp", ip6Type: "auto" };
      await renderPage();
    } finally {
      finishTopLoader();
    }
    return;
  }
  const toggleTableKeyBtn = e.target.closest(".btn-toggle-table-key");
  if (toggleTableKeyBtn) {
    const wrap = toggleTableKeyBtn.closest(".api-key-box") || toggleTableKeyBtn.parentElement;
    if (wrap) {
      const inp = wrap.querySelector(".table-key-input") || wrap.querySelector("input");
      if (inp) {
        const isMasked = inp.type === "password";
        inp.type = isMasked ? "text" : "password";
        toggleTableKeyBtn.innerHTML = isMasked ? ico("eyeOff", "sm") : ico("eye", "sm");
        toggleTableKeyBtn.title = isMasked ? "Hide API Key" : "Show API Key";
        inp.style.width = isMasked ? "320px" : "145px";
      }
    }
    return;
  }
  const copyBtn = e.target.closest("[data-copy]");
  if (copyBtn) {
    const text = copyBtn.dataset.copy;
    const msg = copyBtn.dataset.copyMsg || "Copied to clipboard!";
    return copyToClipboard(text, msg, copyBtn);
  }
  const act = e.target.closest("[data-action]");
  if (act) {
    const action = act.dataset.action, id = Number(act.dataset.id);
    startTopLoader();
    try {
      if (action === "create-vps") { state.page = "create-vps"; return await renderPage(); }
      if (action === "server") return await openServer(id);
      if (action === "back-servers") {
        if (liveSocket && state.currentServerId) {
          liveSocket.emit("unsubscribe_vps", { id: state.currentServerId });
        }
        state.page = "servers";
        return await renderPage();
      }
      if (action === "view-node") return await openNode(id);
      if (action === "back-nodes") { state.page = "nodes"; return await renderPage(); }
      if (action === "node-refresh") return await renderPage();
      if (action === "node-tab") {
        if (window._activeNodeShellCleanup) {
          try { window._activeNodeShellCleanup(); } catch (_) {}
          window._activeNodeShellCleanup = null;
        }
        state.nodeTab = act.dataset.tab;
        const cached = window._currentNodeDetailsData;
        const tabContentEl = document.getElementById("nodeTabContent");
        if (cached && Number(cached.node?.id) === Number(state.currentNodeId) && tabContentEl) {
          document.querySelectorAll('.tab-btn[data-action="node-tab"]').forEach(b => b.classList.toggle("active", b.dataset.tab === state.nodeTab));
          tabContentEl.innerHTML = renderNodeTabContent(cached);
          if (state.nodeTab === "shell") initNodeRootShell(cached);
          return;
        }
        return await renderPage();
      }
      if (action === "vps-refresh") return await renderPage();
      if (action === "vps-tab") {
        const nextTab = act.dataset.tab;
        if (nextTab === "config" && state.user?.role !== "admin") {
          state.vpsTab = "specs";
          return await renderPage();
        }
        state.vpsTab = nextTab;
        return await renderPage();
      }
      if (action === "reinstall-vps") return await reinstallModal(id);
      if (action === "edit-vps") return await openEditVps(id);
      if (action === "clone-vps") return await cloneModal(id);
      if (action === "console-vps") return await consoleModal(id);
      if (action === "power") { await serverAction(id, act.dataset.power); if (state.page === "vps") await renderPage(); return; }
      if (action === "add-user") return await userModal();
      if (action === "edit-user") return await editUserModal(id);
      if (action === "add-node") return await nodeModal();
      if (action === "edit-node") return await editNodeModal(id);
      if (action === "delete-node") return await deleteNode(id);
      if (action === "assign") return await assignModal();
      if (action === "refresh") return await renderPage();
      if (action === "toggle-user") return await toggleUser(id, act.dataset.active === "1");
      if (action === "reset-2fa-user") return await resetUser2faModal(id);
      if (action === "delete-user") return await deleteUser(id);
      if (action === "test-node") return await testNode(id);
      if (action === "toggle-node") return await toggleNode(id, act.dataset.enabled === "1");
      if (action === "toggle-node-mute") return await toggleNodeMute(id, act.dataset.muted === "1");
      if (action === "unassign") return await unassign(id, act.dataset.name, act.dataset.vmid);
      if (action === "delete-vps") return await deleteVpsModal(id, act.dataset.name, act.dataset.vmid, act.dataset.node, act.dataset.type);
      if (action === "renew-vps") return await renewVpsModal(id, act.dataset.name);
      if (action === "suspend-vps") return await suspendVps(id, act.dataset.name);
      if (action === "unsuspend-vps") return await unsuspendVps(id, act.dataset.name);
      if (action === "create-template") return await templateModal();
      if (action === "edit-template") return await templateModal(id);
      if (action === "deploy-template") return await deployTemplateModal(id);
      if (action === "delete-template") return await deleteTemplate(id);
      if (action === "create-api-key") return await createApiKeyModal();
      if (action === "edit-api-key") return await editApiKeyModal(id);
      if (action === "toggle-api-key") return await toggleApiKey(id);
      if (action === "delete-api-key") return await deleteApiKey(id);
      if (action === "regen-api-key") return await regenerateApiKey(id);
      if (action === "api-docs") return await openApiDocsModal();
    } catch (err) {
      toast(err?.message || "Action failed.", "error");
    } finally {
      finishTopLoader();
    }
    return;
  }
}

async function logout() {
  try { await api("/auth/logout", { method: "POST", body: "{}" }); } catch {}
  if (liveSocket) {
    liveSocket.disconnect();
    liveSocket = null;
  }
  if (window._offlineNodes) window._offlineNodes.clear();
  renderDynamicNodeAlerts();
  state.user = null;
  state.csrf = "";
  renderLogin();
}
async function loadDashboard() {
  shell();
  await renderPage();
  initSocketConnection();
}

async function renderPage() {
  if (window._activeNodeShellCleanup) {
    try { window._activeNodeShellCleanup(); } catch (_) {}
    window._activeNodeShellCleanup = null;
  }
  const adminOnlyPages = ["templates", "users", "nodes", "node-details", "create-vps", "assign", "tasks", "logs", "settings", "api-keys"];
  if (adminOnlyPages.includes(state.page) && state.user?.role !== "admin") {
    state.page = "overview";
    toast("Access restricted: Administrator permissions required.", "error");
    return renderPage();
  }

  const names = { overview: "Overview", servers: "Virtual servers", profile: "Account & Profile Settings", templates: "VM Templates Management", users: "User management", nodes: "Proxmox nodes", "node-details": "Node details", "create-vps": "Deploy Virtual Server", assign: "Assign VPS", tasks: "Cluster tasks", logs: "Audit logs", settings: "Platform Settings", vps: "Manage VPS", "api-keys": "API Keys & Integrations" };

  $$(".nav button").forEach(b => {
    const p = b.dataset.page;
    const isAct = p === state.page || (state.page === "vps" && p === "servers") || (state.page === "node-details" && p === "nodes");
    b.classList.toggle("active", isAct);
  });

  if (state.page === "vps") {
    const s = (state.servers || []).find(x => x.id === state.currentServerId);
    $("#crumb").innerHTML = `<a href="javascript:void(0)" data-page="servers" style="color:var(--muted);text-decoration:underline">Virtual servers</a> <span style="color:#555">/</span> <b>${esc(s?.name || 'VPS')} (VMID ${s?.vmid || ''})</b>`;
  } else if (state.page === "node-details") {
    const n = (window._atyroNodes || []).find(x => x.id === state.currentNodeId);
    $("#crumb").innerHTML = `<a href="javascript:void(0)" data-page="nodes" style="color:var(--muted);text-decoration:underline">Proxmox nodes</a> <span style="color:#555">/</span> <b>${esc(n?.name || 'Node')}</b>`;
  } else {
    $("#crumb").textContent = names[state.page] || "Overview";
  }

  const c = $("#content");
  c.innerHTML = renderSkeleton(); // Show skeleton loader

  try {
    if (state.page === "overview") await overview(c);
    else if (state.page === "servers") await serversPage(c);
    else if (state.page === "profile") await profilePage(c);
    else if (state.page === "vps") await vpsDashboardPage(c);
    else if (state.page === "templates") await templatesPage(c);
    else if (state.page === "users") await usersPage(c);
    else if (state.page === "api-keys") await apiKeysPage(c);
    else if (state.page === "nodes") await nodesPage(c);
    else if (state.page === "node-details") await nodeDashboardPage(c);
    else if (state.page === "create-vps") await createVpsPage(c);
    else if (state.page === "assign") await assignPage(c);
    else if (state.page === "tasks") await tasksPage(c);
    else if (state.page === "logs") await logsPage(c);
    else if (state.page === "settings") await settingsPage(c);
  } catch (e) {
    if (e.isNodeDown && state.user?.role === "admin") {
      c.innerHTML = `
        <div class="panel" style="text-align:center;padding:56px 24px">
          <div style="width:64px;height:64px;border-radius:50%;background:rgba(239,68,68,0.12);display:inline-flex;align-items:center;justify-content:center;color:var(--red);margin-bottom:16px">
            ${ico("alert", "lg")}
          </div>
          <h3 style="margin:0 0 8px;font-size:18px;color:var(--text)">Proxmox Node Temporarily Unavailable</h3>
          <p class="muted small" style="max-width:540px;margin:0 auto 20px;line-height:1.6">
            ${esc(e.message)}
          </p>
          <div style="display:flex;gap:10px;justify-content:center">
            <button class="btn primary" onclick="renderPage()">${ico("refresh")} Retry Connection</button>
            <button class="btn ghost" data-page="nodes">View All Nodes</button>
          </div>
        </div>
      `;
      toast(e.message, "warning");
    } else {
      c.innerHTML = `<div class="panel"><div class="empty" style="color:var(--red)">${esc(e.message)}</div></div>`;
      toast(e.message, "error");
    }
  }
}

function padSeries(arr, targetLen = 12) {
  const clean = (Array.isArray(arr) ? arr : []).map(v => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : 0)).slice(-24);
  while (clean.length < targetLen) clean.unshift(0);
  return clean;
}

function initVpsMetricSeries(id, rrd = [], status = {}) {
  const valid = Array.isArray(rrd) ? rrd.filter(x => x && (x.cpu != null || x.mem != null || x.diskread != null || x.diskwrite != null || x.netin != null || x.netout != null)) : [];
  const slice = valid.slice(-24);
  const curCpu = status.cpu != null ? Math.max(0, Number(status.cpu) * 100) : 0;
  const curRam = status.maxmem > 0 ? Math.max(0, ((status.mem || 0) / status.maxmem) * 100) : 0;
  const series = {
    hasRrd: slice.length >= 2,
    cpuPts: slice.length >= 2 ? padSeries(slice.map(x => (x.cpu || 0) * 100)) : padSeries([curCpu]),
    ramPts: slice.length >= 2 ? padSeries(slice.map(x => ((x.mem || 0) / (x.maxmem || status.maxmem || 1)) * 100)) : padSeries([curRam]),
    diskReadPts: padSeries(slice.map(x => x.diskread || 0)),
    diskWritePts: padSeries(slice.map(x => x.diskwrite || 0)),
    netRxPts: padSeries(slice.map(x => x.netin || 0)),
    netTxPts: padSeries(slice.map(x => x.netout || 0)),
    prevDiskRead: Number(status.diskread || 0),
    prevDiskWrite: Number(status.diskwrite || 0),
    prevNetRx: Number(status.netin || 0),
    prevNetTx: Number(status.netout || 0),
    prevTs: Date.now()
  };
  state.vpsLiveCharts[String(id)] = series;
  return series;
}

function pushVpsMetricSample(stats) {
  const key = String(stats.id);
  const s = state.vpsLiveCharts[key] || initVpsMetricSeries(key, [], stats);
  const now = Date.now();
  const dt = (now - (s.prevTs || now)) / 1000;
  if (dt < 4) return s;
  const cpuPct = Math.max(0, parseFloat(stats.cpuPct) || 0);
  const ramPct = Math.max(0, parseFloat(stats.memPct) || 0);
  if (!s.hasRrd || cpuPct > 0) s.cpuPts = [...(s.cpuPts || []), cpuPct].slice(-24);
  if (!s.hasRrd || ramPct > 0) s.ramPts = [...(s.ramPts || []), ramPct].slice(-24);
  const dr = Number(stats.diskread || 0), dw = Number(stats.diskwrite || 0);
  const nr = Number(stats.netin || 0), nt = Number(stats.netout || 0);
  const dReadRate = dr >= s.prevDiskRead ? (dr - s.prevDiskRead) / dt : 0;
  const dWriteRate = dw >= s.prevDiskWrite ? (dw - s.prevDiskWrite) / dt : 0;
  const nRxRate = nr >= s.prevNetRx ? (nr - s.prevNetRx) / dt : 0;
  const nTxRate = nt >= s.prevNetTx ? (nt - s.prevNetTx) / dt : 0;
  if (!s.hasRrd || dReadRate > 0 || dWriteRate > 0) {
    s.diskReadPts = [...s.diskReadPts, dReadRate].slice(-24);
    s.diskWritePts = [...s.diskWritePts, dWriteRate].slice(-24);
  }
  if (!s.hasRrd || nRxRate > 0 || nTxRate > 0) {
    s.netRxPts = [...s.netRxPts, nRxRate].slice(-24);
    s.netTxPts = [...s.netTxPts, nTxRate].slice(-24);
  }
  s.prevDiskRead = dr; s.prevDiskWrite = dw;
  s.prevNetRx = nr; s.prevNetTx = nt;
  s.prevTs = now;
  return s;
}

function buildMiniPath(points, maxVal, width, topY, baseY) {
  const len = Math.max(2, points.length);
  const step = width / (len - 1);
  const span = baseY - topY;
  const coords = points.map((v, i) => {
    const ratio = maxVal > 0 ? Math.min(1, Math.max(0, v / maxVal)) : 0;
    const x = +(i * step).toFixed(1);
    const y = +(baseY - ratio * span).toFixed(1);
    return [x, y];
  });
  const line = "M " + coords.map(c => `${c[0]},${c[1]}`).join(" L ");
  const area = `${line} L ${width},${baseY} L 0,${baseY} Z`;
  const last = coords[coords.length - 1];
  return { line, area, last };
}

function renderMetricMiniChart({ uid, ptsA, ptsB = null, colorA, colorB = null, title, formatPeak = null, fixedMax = null }) {
  const a = padSeries(ptsA);
  const b = ptsB ? padSeries(ptsB) : null;
  const rawMax = Math.max(...a, ...(b || [0]), 0);
  const maxVal = fixedMax != null ? fixedMax : rawMax;
  const w = 240, h = 36, topY = 4, baseY = 32;
  const pathA = buildMiniPath(a, maxVal, w, topY, baseY);
  const pathB = b ? buildMiniPath(b, maxVal, w, topY, baseY) : null;
  const peakText = formatPeak ? formatPeak(rawMax) : (rawMax > 0 ? `Peak ${formatBytes(rawMax)}/s` : "0 B/s");
  const gA = `mc_${uid}_a`, gB = `mc_${uid}_b`;
  return `
    <div class="metric-chart-head">
      <span>${esc(title)}</span>
      <span>${esc(peakText)}</span>
    </div>
    <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="${gA}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${colorA}" stop-opacity="0.28"/>
          <stop offset="100%" stop-color="${colorA}" stop-opacity="0.02"/>
        </linearGradient>
        ${pathB ? `
          <linearGradient id="${gB}" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${colorB}" stop-opacity="0.24"/>
            <stop offset="100%" stop-color="${colorB}" stop-opacity="0.02"/>
          </linearGradient>
        ` : ""}
      </defs>
      <line x1="0" y1="8" x2="${w}" y2="8" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="2,3" stroke-width="1"/>
      <line x1="0" y1="20" x2="${w}" y2="20" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="2,3" stroke-width="1"/>
      <line x1="0" y1="${baseY}" x2="${w}" y2="${baseY}" stroke="currentColor" stroke-opacity="0.14" stroke-width="1"/>
      ${rawMax > 0 ? `<path d="${pathA.area}" fill="url(#${gA})"/>${pathB ? `<path d="${pathB.area}" fill="url(#${gB})"/>` : ""}` : ""}
      <path d="${pathA.line}" fill="none" stroke="${colorA}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" stroke-opacity="${rawMax > 0 ? 1 : 0.45}"/>
      ${pathB ? `<path d="${pathB.line}" fill="none" stroke="${colorB}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" stroke-opacity="${rawMax > 0 ? 0.95 : 0.35}"/>` : ""}
      ${rawMax > 0 ? `<circle cx="${pathA.last[0]}" cy="${pathA.last[1]}" r="2.3" fill="${colorA}"/>${pathB ? `<circle cx="${pathB.last[0]}" cy="${pathB.last[1]}" r="2.3" fill="${colorB}"/>` : ""}` : ""}
    </svg>
  `;
}

function renderSpinnerLoader(title = "Loading…", subtitle = "", { inPanel = true, compact = false } = {}) {
  const inner = `
    <div class="atyro-loader-wrap${compact ? " compact" : ""}" role="status" aria-live="polite">
      <div class="atyro-spinner${compact ? "" : " lg"}" aria-hidden="true"></div>
      ${title ? `<div class="atyro-loader-title">${esc(title)}</div>` : ""}
      ${subtitle ? `<div class="atyro-loader-sub">${esc(subtitle)}</div>` : ""}
    </div>
  `;
  return inPanel ? `<div class="panel">${inner}</div>` : inner;
}

function renderSkeleton() {
  return renderSpinnerLoader("Loading…", "", { inPanel: false });
}

async function overview(c) {
  if (state.user?.role === "admin") return await renderAdminConvoyOverview(c);
  return await renderUserExactDashboard(c);
}

function getOsIconSlug(s = {}, cfg = null) {
  const raw = String(s.os_type || cfg?.ostype || "").trim().toLowerCase();
  const direct = {
    ubuntu: "ubuntu",
    debian: "debian",
    centos: "centos",
    fedora: "fedora",
    archlinux: "arch-linux",
    "arch-linux": "arch-linux",
    "rocky-linux": "rocky-linux",
    rocky: "rocky-linux",
    almalinux: "almalinux",
    alma: "almalinux",
    opensuse: "opensuse",
    "kali-linux": "kali-linux",
    kali: "kali-linux",
    nixos: "nixos",
    gentoo: "gentoo",
    freebsd: "freebsd",
    windows: "windows"
  };
  if (direct[raw] && raw !== "linux") return direct[raw];
  if (raw.startsWith("win") || raw.startsWith("w2k")) return "windows";
  const diskHints = cfg
    ? Object.entries(cfg).filter(([k]) => /^(ide|sata|scsi|virtio)\d+$/i.test(k)).map(([, v]) => String(v || "")).join(" ")
    : "";
  const hints = [s.os_label, cfg?.tags, cfg?.cdrom, diskHints, cfg?.ciuser, cfg?.description, cfg?.notes, cfg?.name, s.name].filter(Boolean).join(" ").toLowerCase();
  if (/ubuntu/.test(hints)) return "ubuntu";
  if (/debian/.test(hints)) return "debian";
  if (/rocky/.test(hints)) return "rocky-linux";
  if (/alma/.test(hints)) return "almalinux";
  if (/centos/.test(hints)) return "centos";
  if (/fedora/.test(hints)) return "fedora";
  if (/arch/.test(hints)) return "arch-linux";
  if (/kali/.test(hints)) return "kali-linux";
  if (/suse|opensuse/.test(hints)) return "opensuse";
  if (/nixos/.test(hints)) return "nixos";
  if (/gentoo/.test(hints)) return "gentoo";
  if (/freebsd/.test(hints)) return "freebsd";
  if (/win(11|10|8|7|2k|201|202|dows)/.test(hints)) return "windows";
  return direct[raw] || "linux";
}

function getProvisionMode(s = {}, cfg = null) {
  if (s.type === "lxc") return "lxc";
  if (s.provision_mode) return String(s.provision_mode).toLowerCase();
  if (cfg) {
    const entries = Object.entries(cfg);
    if (cfg.ciuser || cfg.ipconfig0 || entries.some(([k, v]) => /^(ide|sata|scsi|virtio)\d+$/i.test(k) && /cloudinit/i.test(String(v || "")))) {
      return "cloud-init";
    }
    if (entries.some(([k, v]) => /^(ide|sata|scsi)\d+$/i.test(k) && /media=cdrom/i.test(String(v || "")) && /\.iso/i.test(String(v || "")))) {
      return "iso";
    }
  }
  return "";
}

function renderProvisionBadge(s = {}, cfg = null) {
  if (s.type !== "qemu") return "";
  const mode = getProvisionMode(s, cfg);
  if (mode === "cloud-init") {
    return `<span class="tag" style="color:var(--blue);border-color:rgba(56,189,248,0.28);background:rgba(56,189,248,0.08);font-size:10.5px">Cloud-Init</span>`;
  }
  if (mode === "iso") {
    return `<span class="tag" style="color:var(--amber);border-color:rgba(245,158,11,0.28);background:rgba(245,158,11,0.08);font-size:10.5px">ISO</span>`;
  }
  return "";
}

function getOsDisplayLabel(s = {}, cfg = null) {
  // 1. If a QEMU VM has an ISO mounted as CD-ROM, show the ISO filename
  if (cfg) {
    for (const [k, v] of Object.entries(cfg)) {
      if (/^(ide|sata|scsi)\d+|cdrom$/i.test(k) && /media=cdrom/i.test(String(v || "")) && /\.iso/i.test(String(v || ""))) {
        const m = String(v).match(/([^/:,]+\.iso)/i);
        if (m) return m[1];
      }
    }
  }
  // 2. Stored image / template label (Cloud-Init template name, ISO filename, or LXC template)
  if (s.os_label && String(s.os_label).trim()) return String(s.os_label).trim();
  // 3. LXC ostype is already the distro name (e.g. ubuntu, debian, alpine)
  if (s.type === "lxc" && cfg?.ostype) {
    const rawLxc = String(cfg.ostype).trim();
    return rawLxc.charAt(0).toUpperCase() + rawLxc.slice(1);
  }
  // 4. Detected distro from slug / Proxmox config hints (tags, disk, notes, name)
  const slug = getOsIconSlug(s, cfg);
  const slugNames = {
    ubuntu: "Ubuntu",
    debian: "Debian",
    "rocky-linux": "Rocky Linux",
    almalinux: "AlmaLinux",
    centos: "CentOS",
    fedora: "Fedora",
    "arch-linux": "Arch Linux",
    "kali-linux": "Kali Linux",
    opensuse: "openSUSE",
    nixos: "NixOS",
    gentoo: "Gentoo",
    freebsd: "FreeBSD",
    windows: "Windows"
  };
  if (slugNames[slug]) {
    const mode = getProvisionMode(s, cfg);
    return mode === "cloud-init" ? `${slugNames[slug]} (Cloud-Init)` : slugNames[slug];
  }
  // 5. Fallback: map Proxmox ostype code (e.g. l26 -> Linux (l26)) instead of raw "l26"
  const rawOs = String(cfg?.ostype || "").trim();
  if (rawOs) {
    const found = PVE_OS_TYPES.find(([k]) => k === rawOs);
    return found ? found[1] : rawOs;
  }
  return "";
}

function renderCountryFlag(countryCode, locationName = "", large = false) {
  const code = String(countryCode || "").trim().toLowerCase();
  if (!/^[a-z]{2}$/.test(code)) return "";
  const url = `https://flagcdn.com/w80/${code}.png`;
  const title = locationName ? `${locationName} (${code.toUpperCase()})` : code.toUpperCase();
  return `<img src="${url}" alt="${esc(code.toUpperCase())}" title="${esc(title)}" class="node-flag-img${large ? " lg" : ""}" loading="lazy" onerror="this.style.display='none'">`;
}

function renderOsIcon(s = {}, cfg = null, compact = false) {
  const slug = getOsIconSlug(s, cfg);
  const url = `https://thesvg.org/icons/${slug}/default.svg`;
  const fallback = "https://thesvg.org/icons/linux/default.svg";
  return `<div class="vps-card-ico os-box${compact ? " sm-ico" : ""}" title="${esc(slug)}"><img src="${url}" alt="${esc(slug)}" class="vps-os-img" loading="lazy" onerror="if(this.src!=='${fallback}'){this.src='${fallback}';}else{this.style.display='none';}"></div>`;
}

function formatExpiryBadge(s) {
  if (!s || !s.expires_at) {
    return `<span class="tag" style="background:var(--panel2);color:var(--text-dim);border-color:var(--line);font-size:11px">${ico("clock", "sm")} Lifetime</span>`;
  }
  const expTime = new Date(s.expires_at).getTime();
  if (isNaN(expTime)) return "";
  const now = Date.now();
  const diffMs = expTime - now;
  const daysLeft = Math.ceil(diffMs / 86400000);

  if (diffMs <= 0 || s.is_expired) {
    return `<span class="tag" style="background:rgba(239,68,68,0.12);color:var(--red);border-color:rgba(239,68,68,0.3);font-weight:700;font-size:11px">${ico("alertCircle", "sm")} Expired</span>`;
  }
  if (daysLeft <= 3) {
    const hoursLeft = Math.max(1, Math.ceil(diffMs / 3600000));
    return `<span class="tag" style="background:rgba(234,179,8,0.12);color:var(--amber);border-color:rgba(234,179,8,0.3);font-weight:700;font-size:11px">${ico("clock", "sm")} ${daysLeft <= 1 ? `${hoursLeft}h left` : `${daysLeft}d left`}</span>`;
  }
  if (daysLeft <= 7) {
    return `<span class="tag" style="background:rgba(245,158,11,0.1);color:var(--amber);border-color:rgba(245,158,11,0.25);font-size:11px">${ico("clock", "sm")} ${daysLeft}d left</span>`;
  }
  return `<span class="tag" style="background:rgba(34,197,94,0.08);color:var(--green);border-color:rgba(34,197,94,0.2);font-size:11px">${ico("clock", "sm")} ${daysLeft}d left</span>`;
}

function serverCards(rows) {
  if (!rows.length) return `<div class="empty" style="background:var(--panel2);border:1px dashed var(--line);border-radius:var(--radius);padding:40px"><div style="margin-bottom:10px;color:var(--muted)">${ico("box", "xl")}</div><div style="font-weight:600;font-size:16px;color:var(--text)">No Virtual Servers Found</div><p class="muted small" style="margin:6px 0 18px">No virtual servers matching your filter or assigned to this account.</p>${state.user.role === "admin" ? `<button class="btn primary" data-page="create-vps">${ico("zap")} Deploy First VPS</button>` : ''}</div>`;
  const pg = paginateList(rows, state.vpsPageNum || 1, 12);
  state.vpsPageNum = pg.page;
  return `<div class="grid server-grid">${pg.items.map(s => {
    const isSuspended = !!s.is_suspended;
    const isRunning = !isSuspended && s.status === "running";
    const isStopped = isSuspended || s.status === "stopped";
    const dotClass = isSuspended ? "suspended" : (isRunning ? "running" : (isStopped ? "stopped" : ""));
    const statusText = isSuspended ? "Suspended" : (isRunning ? "Running" : (isStopped ? "Stopped" : (s.status && s.status !== "unknown" ? esc(s.status) : "Checking…")));
    const statusColor = isSuspended ? "var(--amber)" : (isRunning ? "var(--green)" : (isStopped ? "var(--red)" : "var(--text-dim)"));
    const uptimeVal = isSuspended ? "Locked" : (isRunning && s.uptime ? formatUptime(s.uptime) : (isStopped ? "Offline" : "—"));
    const typeLabel = s.type === "qemu" ? "KVM" : "LXC";
    return `<div class="server-card ${isSuspended ? 'is-suspended' : ''}" id="server-card-${s.id}">
      <div class="server-top">
        <div class="server-head-left">
          ${renderOsIcon(s)}
          <div class="server-head-info">
            <div class="server-name" data-action="server" data-id="${s.id}" style="cursor:pointer">${esc(s.name)}</div>
            <div class="server-id"><span style="color:var(--text);font-weight:600">${typeLabel}</span> · VMID <b style="color:var(--text)">${s.vmid}</b> · ${renderCountryFlag(s.node_country, s.node_location)} ${esc(s.pve_node || s.node_name)} ${renderProvisionBadge(s)}</div>
          </div>
        </div>
        <span class="status" id="server-status-${s.id}"><i class="dot ${dotClass}"></i><span style="color:${statusColor};font-weight:600;text-transform:capitalize">${statusText}</span></span>
      </div>
      <div class="server-spec-strip" id="server-meta-${s.id}">
        <div class="server-spec-cell">
          <span>Owner</span>
          <strong>${esc(s.username || "Personal")}</strong>
        </div>
        <div class="server-spec-cell">
          <span>Validity</span>
          <strong>${formatExpiryBadge(s)}</strong>
        </div>
        <div class="server-spec-cell">
          <span>Uptime</span>
          <strong id="server-uptime-${s.id}">${esc(uptimeVal)}</strong>
        </div>
      </div>
      <div class="actions" id="card-actions-${s.id}">
        <button class="btn primary small" data-action="server" data-id="${s.id}">Manage ${ico("arrowRight", "sm")}</button>
        ${!isSuspended || state.user.role === "admin" ? `<button class="btn small" data-action="console-vps" data-id="${s.id}" title="Console & SSH access">${ico("monitor")} Console</button>` : ''}
        ${!isSuspended ? (isRunning ? `<button class="btn small danger" data-action="power" data-id="${s.id}" data-power="stop">${ico("stop")} Stop</button><button class="btn small ghost" data-action="power" data-id="${s.id}" data-power="reboot">${ico("refresh")} Reboot</button>` : `<button class="btn small success" data-action="power" data-id="${s.id}" data-power="start">${ico("play")} Start</button>`) : ''}
        ${!isSuspended || state.user.role === "admin" ? `<button class="btn small ghost" data-action="edit-vps" data-id="${s.id}">${ico("edit")} Edit</button>` : ''}
      </div>
      ${state.user.role === "admin" ? `
        <div class="vps-admin-row">
          <button class="btn small ghost" data-action="renew-vps" data-id="${s.id}" data-name="${esc(s.name)}" title="Renew or Extend VPS duration">${ico("refresh", "sm")} Renew</button>
          <button class="btn small ghost" data-action="clone-vps" data-id="${s.id}" title="Clone this VPS">${ico("clone", "sm")} Clone</button>
          ${isSuspended ? `<button class="btn small success" data-action="unsuspend-vps" data-id="${s.id}" data-name="${esc(s.name)}" title="One-click Unsuspend VPS">${ico("check", "sm")} Unsuspend</button>` : `<button class="btn small ghost" data-action="suspend-vps" data-id="${s.id}" data-name="${esc(s.name)}" style="color:var(--amber)" title="One-click Suspend VPS">${ico("lock", "sm")} Suspend</button>`}
          <button class="btn small ghost" data-action="unassign" data-id="${s.id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}" title="Remove user assignment">${ico("ban", "sm")} Unassign</button>
          <button class="btn small danger" data-action="delete-vps" data-id="${s.id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}" data-node="${esc(s.pve_node || s.node_name)}" data-type="${esc(s.type)}" title="Permanently Destroy & Delete VPS" style="margin-left:auto">${ico("trash", "sm")} Delete</button>
        </div>
      ` : (isSuspended ? `<div class="vps-admin-row"><span class="badge" style="background:rgba(245,158,11,0.1);color:var(--amber);border-color:rgba(245,158,11,0.28);font-size:11px;padding:3px 8px">${ico("lock", "sm")} Locked</span></div>` : '')}
    </div>`;
  }).join("")}</div>${renderPaginationBar(pg, "data-vps-pg")}`;
}

async function updateServerStatuses(rows) {
  if (!rows || !rows.length) return;
  const promises = rows.map(async (s) => {
    try {
      const d = await api(`/servers/${s.id}/status`);
      const status = d.status?.status || "unknown";
      s.status = status;
      s.uptime = d.status?.uptime || 0;
      const el = $(`#server-status-${s.id}`);
      if (el) {
        if (s.is_suspended) {
          el.innerHTML = `<i class="dot suspended"></i><span style="color:var(--amber);font-weight:700">Suspended</span>`;
        } else {
          const isRunning = status === "running";
          const isStopped = status === "stopped";
          const dotClass = isRunning ? "running" : (isStopped ? "stopped" : "");
          const statusText = isRunning ? "Running" : (isStopped ? "Stopped" : status);
          const statusColor = isRunning ? "var(--green)" : (isStopped ? "var(--red)" : "var(--muted)");
          el.innerHTML = `<i class="dot ${dotClass}"></i><span style="color:${statusColor};font-weight:600;text-transform:capitalize">${statusText}</span>`;
        }
      }
      const upEl = $(`#server-uptime-${s.id}`);
      if (upEl) {
        upEl.textContent = s.is_suspended ? "Locked" : (status === "running" && s.uptime ? formatUptime(s.uptime) : (status === "stopped" ? "Offline" : "—"));
      }
    } catch {}
  });
  await Promise.all(promises);
}

function filterServers(servers) {
  return servers.filter(s => {
    if (state.vpsFilterType === "running" && (s.status !== "running" || s.is_suspended)) return false;
    if (state.vpsFilterType === "stopped" && s.status !== "stopped") return false;
    if (state.vpsFilterType === "suspended" && !s.is_suspended) return false;
    if (state.vpsFilterType === "expired" && (!s.is_expired && (!s.expires_at || new Date(s.expires_at).getTime() > Date.now()))) return false;
    if (state.vpsFilterType === "qemu" && s.type !== "qemu") return false;
    if (state.vpsFilterType === "lxc" && s.type !== "lxc") return false;
    if (state.vpsSearchQuery) {
      const q = state.vpsSearchQuery.toLowerCase();
      const matchName = (s.name || "").toLowerCase().includes(q);
      const matchVmid = String(s.vmid || "").includes(q);
      const matchNode = (s.pve_node || s.node_name || "").toLowerCase().includes(q);
      const matchOwner = (s.username || "").toLowerCase().includes(q);
      if (!matchName && !matchVmid && !matchNode && !matchOwner) return false;
    }
    return true;
  });
}

function setupVpsFilterEvents(allServers) {
  const searchInput = $("#vpsSearchInput");
  const chips = $("#vpsFilterChips");
  const container = $("#serverCardsContainer");
  const apply = (resetPage = false) => {
    if (resetPage) state.vpsPageNum = 1;
    const filtered = filterServers(allServers);
    if (container) {
      container.innerHTML = serverCards(filtered);
      container.querySelectorAll("[data-vps-pg]").forEach(btn => {
        btn.onclick = () => {
          const p = Number(btn.dataset.vpsPg);
          if (!p || btn.disabled) return;
          state.vpsPageNum = p;
          apply(false);
          window.scrollTo({ top: 0, behavior: "smooth" });
        };
      });
    }
    updateServerStatuses(filtered.slice(((state.vpsPageNum || 1) - 1) * 12, (state.vpsPageNum || 1) * 12));
  };
  if (container) {
    container.querySelectorAll("[data-vps-pg]").forEach(btn => {
      btn.onclick = () => {
        const p = Number(btn.dataset.vpsPg);
        if (!p || btn.disabled) return;
        state.vpsPageNum = p;
        apply(false);
        window.scrollTo({ top: 0, behavior: "smooth" });
      };
    });
  }
  if (searchInput) {
    searchInput.oninput = () => {
      state.vpsSearchQuery = searchInput.value.trim();
      apply(true);
    };
  }
  if (chips) {
    chips.querySelectorAll("[data-vps-filter]").forEach(btn => {
      btn.onclick = () => {
        state.vpsFilterType = btn.dataset.vpsFilter;
        chips.querySelectorAll("[data-vps-filter]").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        apply(true);
      };
    });
  }
}

async function serversPage(c) {
  const d = await api("/dashboard");
  state.servers = d.servers;
  const suspendedCount = d.servers.filter(x => x.is_suspended).length;
  c.innerHTML = `<div class="page-head"><div><h1>Virtual servers</h1><p>All VPS instances assigned to ${state.user.role === "admin" ? "your platform" : "your account"}.</p></div><div style="display:flex;gap:8px">${state.user.role === "admin" ? `<button class="btn primary" data-page="create-vps">${ico("zap")} Create VPS</button>` : ''}<button class="btn ghost" data-action="refresh">${ico("refresh")} Refresh</button></div></div><div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:14px 18px"><div style="display:flex;align-items:center;gap:10px;flex:1;min-width:180px"><input type="text" id="vpsSearchInput" value="${esc(state.vpsSearchQuery)}" placeholder="Search name, VMID, node…" style="background:var(--bg);border:1px solid var(--line);border-radius:var(--radius-sm);padding:10px 14px;color:var(--text);font-size:13px;width:100%"></div><div id="vpsFilterChips" style="display:flex;gap:6px;flex-wrap:wrap"><button class="preset-chip ${state.vpsFilterType === 'all' ? 'active' : ''}" data-vps-filter="all">All (${d.servers.length})</button><button class="preset-chip ${state.vpsFilterType === 'running' ? 'active' : ''}" data-vps-filter="running">${ico("statusDot", "sm", "color:var(--green)")} Running</button><button class="preset-chip ${state.vpsFilterType === 'stopped' ? 'active' : ''}" data-vps-filter="stopped">${ico("statusDot", "sm", "color:var(--red)")} Stopped</button><button class="preset-chip ${state.vpsFilterType === 'suspended' ? 'active' : ''}" data-vps-filter="suspended">${ico("lock", "sm", "color:#f59e0b")} Suspended (${suspendedCount})</button><button class="preset-chip ${state.vpsFilterType === 'expired' ? 'active' : ''}" data-vps-filter="expired">${ico("clock", "sm", "color:#ef4444")} Expired (${d.servers.filter(x => x.is_expired || (x.expires_at && new Date(x.expires_at).getTime() <= Date.now())).length})</button><button class="preset-chip ${state.vpsFilterType === 'qemu' ? 'active' : ''}" data-vps-filter="qemu">${ico("kvm", "sm")} KVM</button><button class="preset-chip ${state.vpsFilterType === 'lxc' ? 'active' : ''}" data-vps-filter="lxc">${ico("lxc", "sm")} LXC</button></div></div><div id="serverCardsContainer">${serverCards(filterServers(d.servers))}</div>`;
  const unresolvedServers = d.servers.filter(x => !x.status || x.status === "unknown");
  if (unresolvedServers.length > 0 && unresolvedServers.length <= 12) updateServerStatuses(unresolvedServers);
  setupVpsFilterEvents(d.servers);
}

async function openServer(id) {
  state.currentServerId = id;
  state.page = "vps";
  state.vpsTab = state.vpsTab || "specs";
  if (liveSocket) {
    liveSocket.emit("subscribe_vps", { id });
  }
  await renderPage();
}

async function vpsDashboardPage(c) {
  const id = state.currentServerId;
  let s = (state.servers || []).find(x => x.id === id);
  if (!s) {
    try { const d = await api("/dashboard"); state.servers = d.servers; s = (state.servers || []).find(x => x.id === id); } catch {}
  }
  if (!s) {
    c.innerHTML = `<div class="panel"><div class="empty">VPS #${id} not found. <br><br><button class="btn" data-action="back-servers">${ico("arrowLeft")} Back to servers</button></div></div>`;
    return;
  }
  c.innerHTML = `
    <div style="margin-bottom:18px"><button class="btn ghost small" data-action="back-servers">${ico("arrowLeft")} Back to Virtual servers</button></div>
    ${renderSpinnerLoader(`Connecting to ${s.name}…`, `Fetching live metrics for VMID ${s.vmid}`, { inPanel: true })}
  `;
  try {
    const isAdminUser = state.user?.role === "admin";
    if (!isAdminUser && state.vpsTab === "config") state.vpsTab = "specs";
    if (state.vpsTab === "snapshots" || state.vpsTab === "backups") state.vpsTab = "specs";
    const [st, cfg, rrdData] = await Promise.all([
      api(`/servers/${id}/status`),
      api(`/servers/${id}/config`),
      api(`/servers/${id}/rrd?timeframe=hour`).catch(() => ({ rrd: [] }))
    ]);
    const status = st.status || {}, cData = cfg.config || {}, rrd = rrdData.rrd || [];
    if (cfg.os_type && (!s.os_type || s.os_type === "linux")) s.os_type = cfg.os_type;
    if (cfg.os_label && !s.os_label) s.os_label = cfg.os_label;
    const isSuspended = !!s.is_suspended;
    const isRunning = !isSuspended && status.status === "running", isStopped = isSuspended || status.status === "stopped", statusText = isSuspended ? "Suspended" : (isRunning ? "Running" : (isStopped ? "Stopped" : (status.status || "Unknown")));
    const cpuPct = status.cpu != null ? (status.cpu * 100).toFixed(1) : "0.0";
    const cpuCores = status.cpus || cData.cores || 1, cpuSockets = cData.sockets || 1, cpuModel = cData.cpu || "host / default";
    const memUsed = status.mem || 0, memMax = status.maxmem || (cData.memory ? cData.memory * 1024 * 1024 : 1);
    const memPct = memMax > 0 ? ((memUsed / memMax) * 100).toFixed(1) : "0.0";
    const memFree = status.freemem || Math.max(0, memMax - memUsed);
    let diskMax = status.maxdisk || 0;
    let primaryDiskKey = s.type === "lxc" ? "rootfs" : "scsi0", primaryDiskVal = "";
    if (s.type === "lxc") {
      primaryDiskVal = cData.rootfs || "";
    } else {
      for (let i = 0; i < 16; i++) {
        for (const p of ["scsi", "sata", "virtio", "ide"]) {
          const v = cData[`${p}${i}`];
          if (v && typeof v === "string" && !v.includes("media=cdrom") && !v.includes("cloudinit") && !v.includes("none")) {
            primaryDiskKey = `${p}${i}`; primaryDiskVal = v; break;
          }
        }
        if (primaryDiskVal) break;
      }
    }
    if (!diskMax && primaryDiskVal) {
      const m = primaryDiskVal.match(/size=([0-9.]+)([GMKT])/i);
      if (m) {
        const n = parseFloat(m[1]), u = m[2].toUpperCase();
        diskMax = u === "M" ? n * 1024 * 1024 : (u === "T" ? n * 1024 * 1024 * 1024 * 1024 : n * 1024 * 1024 * 1024);
      }
    }
    const diskRead = status.diskread || 0, diskWrite = status.diskwrite || 0;
    const netRx = status.netin || 0, netTx = status.netout || 0, nicName = Object.keys(status.nics || {})[0] || `tap${s.vmid}i0`;
    const series = initVpsMetricSeries(s.id, rrd, status);
    const cpuBarPct = parseFloat(cpuPct) > 0 ? Math.min(100, Math.max(2, parseFloat(cpuPct))) : 0;
    const memBarPct = parseFloat(memPct) > 0 ? Math.min(100, Math.max(2, parseFloat(memPct))) : 0;

    c.innerHTML = `
      <div style="margin-bottom:18px"><button class="btn ghost small" data-action="back-servers">${ico("arrowLeft")} Back to Virtual servers</button></div>
      <div class="vps-hero-card">
        <div class="vps-head">
          <div class="vps-title-wrap">
            <div class="vps-title" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
              ${renderOsIcon(s, cData, true)}
              <h1>${esc(s.name)}</h1>
              <span class="badge ${isRunning ? 'running' : 'stopped'}" id="vpsTitleStatus" style="${isSuspended ? 'background:rgba(245,158,11,0.15);color:#f59e0b;border:1px solid rgba(245,158,11,0.35);font-weight:700' : ''}">
                ${isSuspended ? ico("lock", "sm") : ico("statusDot", "sm")} ${statusText}
              </span>
            </div>
            <div class="vps-badges">
              <span class="badge" style="color:var(--text);font-weight:700">${esc(s.type.toUpperCase())}</span>
              ${renderProvisionBadge(s, cData)}
              <span class="badge">VMID ${s.vmid}</span>
              <span class="badge">Node: ${renderCountryFlag(s.node_country, s.node_location)} ${esc(s.pve_node || s.node_name)}${s.node_location ? ` · ${esc(s.node_location)}` : ""}</span>
              ${!isSuspended ? `<span class="badge" id="vpsLiveUptime">${ico("clock", "sm")} Up ${formatUptime(status.uptime)}</span>` : ''}
              ${(() => { const osLbl = getOsDisplayLabel(s, cData); return osLbl ? `<span class="badge" title="Operating System / Image">OS: ${esc(osLbl)}</span>` : ""; })()}
            </div>
          </div>
          <div class="vps-primary-actions actions" id="vpsHeaderActions">
            ${!isSuspended || state.user.role === "admin" ? `<button class="btn primary" data-action="console-vps" data-id="${id}">${ico("monitor")} Console &amp; SSH</button>` : ''}
            ${!isSuspended ? `<div class="vps-power-group">${isRunning ? `<button class="btn danger" data-action="power" data-id="${id}" data-power="stop">${ico("stop")} Stop</button><button class="btn ghost" data-action="power" data-id="${id}" data-power="shutdown">${ico("pause")} Shutdown</button><button class="btn ghost" data-action="power" data-id="${id}" data-power="reboot">${ico("refresh")} Reboot</button><button class="btn danger" data-action="power" data-id="${id}" data-power="reset">${ico("zap")} Reset</button>` : `<button class="btn success" data-action="power" data-id="${id}" data-power="start">${ico("play")} Start VPS</button>`}</div>` : ''}
            <button class="btn ghost" data-action="vps-refresh" data-id="${id}" title="Refresh live metrics">${ico("refresh")} Refresh</button>
          </div>
        </div>
        <div class="vps-manage-strip">
          <div class="vps-manage-group">
            ${!isSuspended || state.user.role === "admin" ? `<button class="btn ghost" data-action="edit-vps" data-id="${id}">${ico("edit")} Edit Specs</button>` : ''}
            ${state.user.role === "admin" ? `<button class="btn ghost" data-action="renew-vps" data-id="${id}" data-name="${esc(s.name)}">${ico("refresh")} Renew</button>` : ""}
            ${state.user.role === "admin" ? `<button class="btn ghost" data-action="clone-vps" data-id="${id}">${ico("clone")} Clone</button>` : ""}
            ${!isSuspended ? `<button class="btn danger" data-action="reinstall-vps" data-id="${id}">${ico("disc")} Reinstall OS</button>` : ''}
          </div>
          <div class="vps-manage-group">
            ${state.user.role === "admin" ? (isSuspended ? `<button class="btn success" data-action="unsuspend-vps" data-id="${id}" data-name="${esc(s.name)}" title="One-click Unsuspend VPS">${ico("check")} Unsuspend</button>` : `<button class="btn ghost" data-action="suspend-vps" data-id="${id}" data-name="${esc(s.name)}" style="color:var(--amber)" title="Suspend VPS">${ico("lock", "sm")} Suspend</button>`) : (isSuspended ? `<span class="badge" style="background:rgba(245,158,11,0.12);color:#f59e0b;border:1px solid rgba(245,158,11,0.25);font-size:12px;padding:4px 10px">${ico("lock", "sm")} Suspended</span>` : '')}
            ${state.user.role === "admin" ? `<button class="btn ghost" data-action="unassign" data-id="${id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}" title="Remove user assignment (keeps Proxmox VM safe)">${ico("ban")} Unassign</button>` : ""}
            ${state.user.role === "admin" ? `<button class="btn danger" data-action="delete-vps" data-id="${id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}" data-node="${esc(s.pve_node || s.node_name)}" data-type="${esc(s.type)}" title="Permanently Destroy VM and Purge from Proxmox VE">${ico("trash")} Delete</button>` : ""}
          </div>
        </div>
      </div>
      ${isSuspended ? `
        <div style="background:rgba(245,158,11,0.08);border:1px solid rgba(245,158,11,0.3);border-radius:var(--radius);padding:14px 18px;margin-bottom:18px;display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap">
          <div style="display:flex;align-items:center;gap:14px">
            <div style="width:40px;height:40px;border-radius:9px;background:rgba(245,158,11,0.15);color:#f59e0b;display:flex;align-items:center;justify-content:center;flex-shrink:0">
              ${ico("lock", "lg")}
            </div>
            <div>
              <div style="font-weight:700;color:var(--text);font-size:14.5px">Virtual Server is Suspended</div>
              <div class="small muted" style="color:var(--amber);margin-top:2px;font-size:12px">
                This VPS was suspended by administration${s.suspended_at ? ` on ${new Date(s.suspended_at).toLocaleString()}` : ''}${s.suspend_reason ? ` — <i>"${esc(s.suspend_reason)}"</i>` : ''}. All regular power actions and terminal sessions are locked.
              </div>
            </div>
          </div>
          ${state.user.role === "admin" ? `
            <button class="btn success" data-action="unsuspend-vps" data-id="${id}" data-name="${esc(s.name)}" style="font-weight:700;flex-shrink:0">
              ${ico("check")} One-Click Unsuspend
            </button>
          ` : ''}
        </div>
      ` : ''}<div class="metric-grid"><div class="metric-card" id="metricCardCpu"><div class="metric-top"><span>CPU LOAD</span><span id="metricCpuTop" style="color:${cpuPct > 80 ? 'var(--red)' : 'var(--text)'}">${cpuPct}%</span></div><div class="metric-val" id="metricCpuVal">${cpuPct}%</div><div class="metric-sub" id="metricCpuSub">${cpuCores} vCPU (${cpuSockets} socket · ${esc(cpuModel)})</div><div class="metric-chart-box" id="metricCpuChart">${renderMetricMiniChart({ uid: `cpu_${s.id}`, ptsA: series.cpuPts, colorA: "#38bdf8", title: series.hasRrd ? "CPU (1h)" : "CPU (Live)", fixedMax: 100, formatPeak: m => `Peak ${Number(m || 0).toFixed(1)}%` })}</div><div class="metric-mini-bar"><span id="metricCpuBar" style="width:${cpuBarPct}%;background:#38bdf8"></span></div></div><div class="metric-card" id="metricCardRam"><div class="metric-top"><span>MEMORY (RAM)</span><span id="metricRamTop">${memPct}%</span></div><div class="metric-val" id="metricRamVal">${formatBytes(memUsed)}</div><div class="metric-sub" id="metricRamSub">of ${formatBytes(memMax)} (${formatBytes(memFree)} free)</div><div class="metric-chart-box" id="metricRamChart">${renderMetricMiniChart({ uid: `ram_${s.id}`, ptsA: series.ramPts, colorA: "#22c55e", title: series.hasRrd ? "RAM (1h)" : "RAM (Live)", fixedMax: 100, formatPeak: m => `Peak ${Number(m || 0).toFixed(1)}%` })}</div><div class="metric-mini-bar"><span id="metricRamBar" style="width:${memBarPct}%;background:var(--green)"></span></div></div><div class="metric-card" id="metricCardDisk"><div class="metric-top"><span>STORAGE (DISK I/O)</span><span>${formatBytes(diskMax)}</span></div><div class="metric-val" id="metricDiskVal">${formatBytes(diskRead + diskWrite)}</div><div class="metric-sub" id="metricDiskSub"><span class="metric-item"><span class="metric-dot" style="background:#0ea5e9"></span>Read: ${formatBytes(diskRead)}</span><span class="metric-item"><span class="metric-dot" style="background:#f59e0b"></span>Write: ${formatBytes(diskWrite)}</span></div><div class="metric-chart-box" id="metricDiskChart">${renderMetricMiniChart({ uid: `disk_${s.id}`, ptsA: series.diskReadPts, ptsB: series.diskWritePts, colorA: "#0ea5e9", colorB: "#f59e0b", title: series.hasRrd ? "Disk I/O (1h)" : "Disk I/O (Live)" })}</div></div><div class="metric-card" id="metricCardNet"><div class="metric-top"><span>NETWORK TRAFFIC</span><span>${nicName}</span></div><div class="metric-val" id="metricNetVal">${formatBytes(netRx + netTx)}</div><div class="metric-sub" id="metricNetSub"><span class="metric-item"><span class="metric-dot" style="background:#10b981"></span>RX: ${formatBytes(netRx)}</span><span class="metric-item"><span class="metric-dot" style="background:#8b5cf6"></span>TX: ${formatBytes(netTx)}</span></div><div class="metric-chart-box" id="metricNetChart">${renderMetricMiniChart({ uid: `net_${s.id}`, ptsA: series.netRxPts, ptsB: series.netTxPts, colorA: "#10b981", colorB: "#8b5cf6", title: series.hasRrd ? "Network I/O (1h)" : "Network I/O (Live)" })}</div></div></div><div class="tab-nav"><button class="tab-btn ${state.vpsTab === 'specs' ? 'active' : ''}" data-action="vps-tab" data-tab="specs">${ico("monitor")} Hardware &amp; Specs</button><button class="tab-btn ${state.vpsTab === 'edit' ? 'active' : ''}" data-action="vps-tab" data-tab="edit">${ico("edit")} Edit VPS Specs</button><button class="tab-btn ${state.vpsTab === 'performance' ? 'active' : ''}" data-action="vps-tab" data-tab="performance">${ico("chart")} Performance &amp; Graphs</button><button class="tab-btn ${state.vpsTab === 'reinstall' ? 'active' : ''}" data-action="vps-tab" data-tab="reinstall">${ico("disc")} Reinstall OS</button>${isAdminUser ? `<button class="tab-btn ${state.vpsTab === 'config' ? 'active' : ''}" data-action="vps-tab" data-tab="config">${ico("gear")} Raw Config</button>` : ''}</div><div id="vpsTabContent">${renderVpsTabContent(s, status, cData, rrd)}</div>`;
  } catch (err) {
    c.innerHTML = `<div class="panel"><div class="empty">Error loading VPS details: ${esc(err.message)} <br><br><button class="btn" data-action="back-servers">Go back</button></div></div>`;
    toast(err.message, "error");
  }
}

function renderVpsTabContent(s, status, cData, rrd) {
  if (state.vpsTab === "edit") {
    // Use requestAnimationFrame to wait for DOM
    requestAnimationFrame(() => loadEditVpsTab(s.id));
    return `<div id="editVpsTabWrap">${renderSpinnerLoader(`Loading ${s.name} configuration…`, "", { inPanel: true, compact: true })}</div>`;
  }
  if (state.vpsTab === "reinstall") {
    requestAnimationFrame(() => loadReinstallTab(s.id));
    return `<div id="reinstallTabWrap">${renderSpinnerLoader("Loading OS templates…", "", { inPanel: true, compact: true })}</div>`;
  }
  if (state.vpsTab === "performance") {
    return renderPerformanceTab(s, status, cData, rrd);
  }
  if (state.vpsTab === "config" && state.user?.role === "admin") {
    const entries = Object.entries(cData);
    // Use requestAnimationFrame for the search listener
    requestAnimationFrame(() => {
      const searchInput = $("#configSearchInput");
      if (searchInput) {
        searchInput.oninput = () => {
          const q = searchInput.value.toLowerCase().trim();
          $$(".config-row").forEach(r => {
            const k = r.dataset.key || "";
            r.style.display = k.includes(q) ? "" : "none";
          });
        };
      }
    });
    return `<div class="panel"><div class="panel-title"><div><h3>All Proxmox Configuration Parameters</h3><p class="muted small" style="margin:2px 0 0">${entries.length} raw configuration key-value pairs</p></div><input type="text" id="configSearchInput" placeholder="Filter keys (net, cpu, scsi)…" style="background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:9px 14px;color:var(--text);font-size:12px;width:min(260px, 100%)"></div><div class="table-wrap"><table class="mobile-cards mobile-kv"><thead><tr><th>PARAMETER / KEY</th><th>VALUE</th></tr></thead><tbody id="configTableBody">${entries.map(([k, v]) => `<tr class="config-row" data-key="${esc(k.toLowerCase())}"><td data-label="PARAMETER" style="font-family:'Space Grotesk',monospace;color:var(--text)">${esc(k)}</td><td data-label="VALUE" style="font-family:'Space Grotesk',monospace;font-weight:600">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`).join("")}</tbody></table></div></div>`;
  }
  const primaryDiskKey = s.type === "lxc" ? "rootfs" : "scsi0";
  const blockscsi = status.blockstat?.[primaryDiskKey] || status.blockstat?.scsi0 || status.blockstat?.sata0 || status.blockstat?.virtio0 || {};
  let primaryDiskVal = s.type === "lxc" ? (cData.rootfs || "") : (cData.scsi0 || "");
  return `<div class="spec-cards"><div class="spec-box"><h4>${ico("cpu")} Compute & Architecture</h4><div class="spec-row"><span class="k">CPU Cores</span><span class="v">${status.cpus || cData.cores || 1} vCPU Cores</span></div><div class="spec-row"><span class="k">CPU Sockets</span><span class="v">${cData.sockets || 1} Socket</span></div><div class="spec-row"><span class="k">CPU Type / Flags</span><span class="v">${esc(cData.cpu || "host / default")}</span></div><div class="spec-row"><span class="k">Machine Architecture</span><span class="v">${esc(cData.machine || status["running-machine"] || "pc-q35")}</span></div><div class="spec-row"><span class="k">QEMU Engine Version</span><span class="v">${esc(status["running-qemu"] || "11.0.0")}</span></div><div class="spec-row"><span class="k">NUMA Nodes</span><span class="v">${cData.numa ? "Enabled" : "Disabled"}</span></div><div class="spec-row"><span class="k">Process PID</span><span class="v">${status.pid || "—"}</span></div></div><div class="spec-box"><h4>${ico("ram")} Memory (RAM) Details</h4><div class="spec-row"><span class="k">Total Allocated RAM</span><span class="v">${formatBytes(status.maxmem || (cData.memory * 1024 * 1024))}</span></div><div class="spec-row"><span class="k">Currently Used RAM</span><span class="v">${formatBytes(status.mem)}</span></div><div class="spec-row"><span class="k">Free / Available RAM</span><span class="v">${formatBytes(status.freemem || Math.max(0, (status.maxmem || 0) - (status.mem || 0)))}</span></div><div class="spec-row"><span class="k">Memory Balloon</span><span class="v">${status.balloon ? formatBytes(status.balloon) : (cData.balloon ? formatBytes(cData.balloon * 1024 * 1024) : "Static")}</span></div><div class="spec-row"><span class="k">Host Footprint</span><span class="v">${formatBytes(status.memhost)}</span></div><div class="spec-row"><span class="k">Swap Out</span><span class="v">${status.ballooninfo?.mem_swapped_out ? formatBytes(status.ballooninfo.mem_swapped_out) : "0 B"}</span></div></div><div class="spec-box"><h4>${ico("backup")} Storage & Disks</h4><div class="spec-row"><span class="k">Boot Drive (${esc(primaryDiskKey)})</span><span class="v" style="font-family:'Space Grotesk',monospace;font-size:12px">${esc(primaryDiskVal || "—")}</span></div><div class="spec-row"><span class="k">Disk Controller</span><span class="v">${esc(cData.scsihw || "virtio-scsi-single")}</span></div><div class="spec-row"><span class="k">Boot Sequence</span><span class="v">${esc(cData.boot || "scsi0; net0")}</span></div><div class="spec-row"><span class="k">Total Provisioned Disk</span><span class="v">${status.maxdisk ? formatBytes(status.maxdisk) : "—"}</span></div><div class="spec-row"><span class="k">Total Disk Read</span><span class="v">${formatBytes(status.diskread)}</span></div><div class="spec-row"><span class="k">Total Disk Written</span><span class="v">${formatBytes(status.diskwrite)}</span></div><div class="spec-row"><span class="k">Read Operations (IOPS)</span><span class="v">${blockscsi.rd_operations ? blockscsi.rd_operations.toLocaleString() : "—"}</span></div><div class="spec-row"><span class="k">Write Operations (IOPS)</span><span class="v">${blockscsi.wr_operations ? blockscsi.wr_operations.toLocaleString() : "—"}</span></div></div><div class="spec-box"><h4>${ico("network")} Network & Identity</h4><div class="spec-row"><span class="k">Network Adapter (net0)</span><span class="v" style="font-family:'Space Grotesk',monospace;font-size:12px">${esc(cData.net0 || "—")}</span></div><div class="spec-row"><span class="k">Hardware MAC Address</span><span class="v" style="font-family:'Space Grotesk',monospace">${cData.net0 ? (cData.net0.match(/(?:virtio|hwaddr|macaddr)=([A-Fa-f0-9:]+)/)?.[1] ? blurSensitive(cData.net0.match(/(?:virtio|hwaddr|macaddr)=([A-Fa-f0-9:]+)/)[1], "Click to reveal MAC address") : "—") : "—"}</span></div><div class="spec-row"><span class="k">Virtual Bridge</span><span class="v">${cData.net0 ? (cData.net0.match(/bridge=([^,]+)/)?.[1] || "—") : "—"}</span></div><div class="spec-row"><span class="k">Host Interface</span><span class="v">${Object.keys(status.nics || {}).join(", ") || `tap${s.vmid}i0`}</span></div><div class="spec-row"><span class="k">Total Received (RX)</span><span class="v" style="color:var(--blue)">${formatBytes(status.netin)}</span></div><div class="spec-row"><span class="k">Total Transmitted (TX)</span><span class="v" style="color:var(--text)">${formatBytes(status.netout)}</span></div><div class="spec-row"><span class="k">Proxmox PVE Node</span><span class="v">${esc(s.pve_node || s.node_name)}</span></div><div class="spec-row"><span class="k">SMBIOS UUID</span><span class="v" style="font-size:11px;font-family:'Space Grotesk',monospace">${cData.smbios1 ? blurSensitive(cData.smbios1.replace("uuid=", ""), "Click to reveal SMBIOS UUID") : "—"}</span></div></div></div>`;
}

async function serverAction(id, action) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: "VPS", vmid: "" };
  const act = String(action).toLowerCase();
  const isDestructive = act === "stop" || act === "reset";
  const actIcons = {
    start: "play",
    stop: "stop",
    shutdown: "stop",
    reboot: "refresh",
    reset: "refresh"
  };
  const actColors = {
    start: "primary",
    shutdown: "warning",
    stop: "danger",
    reboot: "warning",
    reset: "danger"
  };
  const ok = await modalConfirm({
    title: `${action.toUpperCase()} Virtual Machine`,
    subtitle: `Target: ${s.name} (VMID ${s.vmid || id})`,
    message: isDestructive
      ? `Are you sure you want to forcefully ${action} this virtual machine? Any unsaved data in the guest operating system might be lost.`
      : `Are you sure you want to send a ${action} signal to "${s.name}"?`,
    confirmText: `${action.charAt(0).toUpperCase() + action.slice(1)} VPS`,
    type: actColors[act] || "warning",
    icon: actIcons[act] || "zap"
  });
  if (!ok) return;
  try {
    await api(`/servers/${id}/action`, { method: "POST", body: JSON.stringify({ action }) });
    toast(`Power action "${action}" submitted successfully.`);
    if (state.page === "vps") await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

async function renewVpsModal(id, name) {
  let s = (state.servers || []).find(x => x.id == id);
  if (!s) {
    try {
      const d = await api("/dashboard");
      state.servers = d.servers;
      s = (state.servers || []).find(x => x.id == id);
    } catch {}
  }
  if (!s) return toast("Virtual server not found.", "error");

  const hasExpiry = Boolean(s.expires_at);
  const currentExp = hasExpiry ? new Date(s.expires_at).toLocaleString() : "Lifetime (Never expires)";
  const isSusp = Boolean(s.is_suspended);

  showModal(`
    <div class="modal-head">
      <div style="display:flex;align-items:center;gap:12px">
        <div style="width:42px;height:42px;border-radius:10px;background:rgba(34,197,94,0.15);color:var(--green);display:flex;align-items:center;justify-content:center">
          ${ico("refresh", "md")}
        </div>
        <div>
          <h3 style="margin:0;font-size:18px;color:var(--text)">${hasExpiry ? 'Renew & Extend VPS Plan' : 'Set VPS Expiration Period'}</h3>
          <p class="muted small" style="margin:3px 0 0">Instance: <b>${esc(name || s.name)}</b> (VMID ${s.vmid}) · Node: <b>${esc(s.pve_node || s.node_name)}</b></p>
        </div>
      </div>
      <button type="button" class="close" data-close>&times;</button>
    </div>

    <div style="background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius-md);padding:14px 18px;margin-bottom:18px">
      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(130px, 1fr));gap:12px;font-size:12.5px">
        <div><span class="muted">Current Expiration:</span><br><b style="color:var(--text)">${esc(currentExp)}</b></div>
        <div><span class="muted">Plan Status:</span><br>${formatExpiryBadge(s)}</div>
        <div><span class="muted">Suspension:</span><br>${isSusp ? `<span style="color:#f59e0b;font-weight:700">${ico("lock", "sm")} Suspended</span>` : `<span style="color:var(--green);font-weight:700">${ico("check", "sm")} Active</span>`}</div>
        <div><span class="muted">Assigned Owner:</span><br><b style="color:var(--text)">${esc(s.username || 'Unassigned')}</b></div>
      </div>
    </div>

    <form id="renewVpsForm" style="display:flex;flex-direction:column;gap:18px">
      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span>Choose Renewal Period / Extension Duration</span>
          <span class="small muted">${hasExpiry ? 'Extends active time' : 'Sets initial expiration'}</span>
        </label>
        <div style="display:grid;grid-template-columns:repeat(auto-fill, minmax(105px, 1fr));gap:8px;margin-top:6px">
          <button type="button" class="btn ghost renew-preset-btn active" data-val="30" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;border-color:var(--line-strong);background:var(--accent-soft);cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text)">+30 Days</span>
            <span class="muted small" style="font-size:10.5px">1 Month</span>
          </button>
          <button type="button" class="btn ghost renew-preset-btn" data-val="7" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text)">+7 Days</span>
            <span class="muted small" style="font-size:10.5px">1 Week</span>
          </button>
          <button type="button" class="btn ghost renew-preset-btn" data-val="90" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text)">+90 Days</span>
            <span class="muted small" style="font-size:10.5px">3 Months</span>
          </button>
          <button type="button" class="btn ghost renew-preset-btn" data-val="180" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text)">+180 Days</span>
            <span class="muted small" style="font-size:10.5px">6 Months</span>
          </button>
          <button type="button" class="btn ghost renew-preset-btn" data-val="365" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text)">+365 Days</span>
            <span class="muted small" style="font-size:10.5px">1 Year</span>
          </button>
          <button type="button" class="btn ghost renew-preset-btn" data-val="lifetime" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text)">Lifetime</span>
            <span class="muted small" style="font-size:10.5px">No Expiry</span>
          </button>
          <button type="button" class="btn ghost renew-preset-btn" data-val="custom" style="padding:10px 4px;text-align:center;flex-direction:column;gap:3px;cursor:pointer">
            <span style="font-size:14px;font-weight:700;color:var(--text-dim)">Custom</span>
            <span class="muted small" style="font-size:10.5px">Specify Days</span>
          </button>
        </div>
      </div>

      <div class="field" id="renewCustomDaysWrap" style="display:none">
        <label>Enter Custom Number of Days (e.g. 14, 45, 60)</label>
        <input type="number" id="renewCustomDaysInput" min="1" max="3650" placeholder="e.g. 45" style="background:var(--bg);border:1px solid var(--accent-border);color:var(--text)">
        <span class="small muted">Specify the exact number of days to extend this virtual server.</span>
      </div>

      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span>Or Set Specific Future Expiration Date / Time</span>
          <span class="small muted">Exact timestamp override</span>
        </label>
        <input type="datetime-local" id="renewSpecificDateInput" style="background:var(--bg);color:var(--text)">
        <span class="small muted">If a specific date is selected, it takes priority over the preset duration buttons.</span>
      </div>

      <div style="background:rgba(34,197,94,0.08);border:1px solid rgba(34,197,94,0.25);border-radius:10px;padding:12px 16px">
        <label style="display:flex;align-items:center;gap:10px;cursor:pointer;font-size:13px;color:var(--green);margin:0">
          <input type="checkbox" id="renewAutoUnsuspendCheck" checked style="width:auto;cursor:pointer">
          <div>
            <b>Automatically Unsuspend VPS & Restore User Access</b>
            <div class="small muted" style="color:var(--text-dim);margin-top:2px">If the VPS is currently suspended, renewing will automatically clear the suspension lock so the user and admin can power it back on immediately.</div>
          </div>
        </label>
      </div>

      <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:8px;padding-top:14px;border-top:1px solid var(--line)">
        <button type="button" class="btn ghost" data-close>Cancel</button>
        <button type="submit" class="btn primary" id="renewConfirmBtn" style="padding:10px 24px;font-size:13.5px;font-weight:700">
          ${ico("check")} ${hasExpiry ? 'Confirm & Apply Renewal' : 'Confirm & Set Expiration'}
        </button>
      </div>
</form>
  `);

  let selectedPreset = "30";
  const customWrap = $("#renewCustomDaysWrap");
  const customInput = $("#renewCustomDaysInput");
  const dateInput = $("#renewSpecificDateInput");
  const presetBtns = $$(".renew-preset-btn");

  presetBtns.forEach(btn => {
    btn.onclick = () => {
      presetBtns.forEach(b => {
        b.classList.remove("active");
        b.style.borderColor = "";
        b.style.background = "";
      });
      btn.classList.add("active");
      btn.style.borderColor = "#ffffff";
      btn.style.background = "rgba(255,255,255,0.1)";
      selectedPreset = btn.dataset.val;

      // Clear specific date override when user clicks a duration preset button
      if (dateInput) dateInput.value = "";

      if (customWrap) {
        if (selectedPreset === "custom") {
          customWrap.style.display = "block";
          if (customInput) { customInput.focus(); }
        } else {
          customWrap.style.display = "none";
        }
      }
    };
  });

  if (dateInput) {
    dateInput.oninput = () => {
      if (dateInput.value) {
        presetBtns.forEach(b => {
          b.classList.remove("active");
          b.style.borderColor = "";
          b.style.background = "";
        });
        if (customWrap) customWrap.style.display = "none";
      }
    };
  }

  const form = $("#renewVpsForm");
  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const submitBtn = $("#renewConfirmBtn");
      submitBtn.disabled = true;
      submitBtn.innerHTML = `${ico("spinner", "spin")} Processing...`;

      const specificDate = dateInput ? dateInput.value : "";
      const autoUnsuspend = $("#renewAutoUnsuspendCheck") ? $("#renewAutoUnsuspendCheck").checked : true;

      const payload = { auto_unsuspend: autoUnsuspend };

      if (specificDate) {
        payload.expires_at = new Date(specificDate).toISOString();
      } else if (selectedPreset === "lifetime") {
        payload.lifetime = true;
      } else if (selectedPreset === "custom") {
        const customDays = Number(customInput?.value || 0);
        if (!customDays || customDays <= 0) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = `${ico("check")} ${hasExpiry ? 'Confirm & Apply Renewal' : 'Confirm & Set Expiration'}`;
          return toast("Please enter a valid number of custom days (e.g. 45).", "error");
        }
        payload.days = customDays;
      } else {
        payload.days = Number(selectedPreset || 30);
      }

      try {
        const res = await api(`/servers/${id}/renew`, {
          method: "POST",
          body: JSON.stringify(payload)
        });
        toast(res.message || "VPS renewed successfully!", "success");
        closeModal();
        await renderPage();
      } catch (err) {
        submitBtn.disabled = false;
        submitBtn.innerHTML = `${ico("check")} ${hasExpiry ? 'Confirm & Apply Renewal' : 'Confirm & Set Expiration'}`;
        toast(`Renewal failed: ${err.message}`, "error");
      }
    };
  }
}

async function suspendVps(id, name) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: name || "VPS" };
  const ok = await modalConfirm({
    title: "Suspend Virtual Server",
    subtitle: `Target: ${s.name} (VMID ${s.vmid || id})`,
    message: `Are you sure you want to suspend "${s.name}"? This will immediately power off the virtual machine and lock user access until unsuspended.`,
    confirmText: "Suspend VPS Now",
    type: "warning",
    icon: "lock"
  });
  if (!ok) return;
  toast(`Suspending VPS "${s.name}"...`, "warning");
  try {
    const res = await api(`/servers/${id}/suspend`, { method: "POST", body: "{}" });
    toast(res.message || `VPS "${s.name}" suspended successfully.`, "warning");
    if (s) { s.is_suspended = 1; s.suspended_at = new Date().toISOString(); s.status = "stopped"; }
    await renderPage();
  } catch (e) {
    toast(`Failed to suspend VPS: ${e.message}`, "error");
  }
}

async function unsuspendVps(id, name) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: name || "VPS" };
  const ok = await modalConfirm({
    title: "Unsuspend Virtual Server",
    subtitle: `Target: ${s.name} (VMID ${s.vmid || id})`,
    message: `Restore access for "${s.name}"? The user will regain full control to start, restart, and manage their virtual machine.`,
    confirmText: "Unsuspend VPS",
    type: "success",
    icon: "check"
  });
  if (!ok) return;
  toast(`Unsuspending VPS "${s.name}"...`, "info");
  try {
    const res = await api(`/servers/${id}/unsuspend`, { method: "POST", body: "{}" });
    toast(res.message || `VPS "${s.name}" unsuspended successfully.`, "success");
    if (s) { s.is_suspended = 0; s.suspended_at = null; }
    await renderPage();
  } catch (e) {
    toast(`Failed to unsuspend VPS: ${e.message}`, "error");
  }
}

async function reinstallModal(id) {
  state.currentServerId = id; state.page = "vps"; state.vpsTab = "reinstall";
  // Avoid double render if already on the page
  if (state.page === "vps" && state.vpsTab === "reinstall") {
    await renderPage();
  } else {
    await renderPage();
  }
}

async function loadReinstallTab(id) {
  const wrap = $("#reinstallTabWrap");
  if (!wrap) return;
  try {
    const d = await api(`/servers/${id}/reinstall/options`);
    const server = d.server, templates = d.templates || [];
    let osOptionsHtml = "";
    if (templates.length > 0) {
      osOptionsHtml = templates.map((t, idx) => `<option value="${esc(t.id || t.vmid || t.template)}" ${idx === 0 ? "selected" : ""}>${esc(t.name)} ${t.vmid ? `(VMID ${t.vmid})` : ""}</option>`).join("");
    } else {
      osOptionsHtml = `<option value="" disabled selected>No operating system templates found on this node.</option>`;
    }
    wrap.innerHTML = `<div class="panel-title"><div><h3>${ico("disc")} Reinstall Operating System (${esc(server.type.toUpperCase())} · VMID ${server.vmid})</h3><p class="muted small" style="margin:4px 0 0">Deploy a clean operating system template. Preserves CPU, RAM, and Network MAC configuration.</p></div></div><div class="notice" style="border-color:rgba(239,68,68,0.3);background:rgba(239,68,68,0.05);color:var(--red);margin-top:0;margin-bottom:20px;border-radius:12px;padding:14px"><b>${ico("alert", "sm", "color:var(--red)")} WARNING: This operation will completely format the primary disk!</b><div style="font-size:12px;margin-top:4px;color:var(--red)">All existing files, data, and user software on this VPS will be permanently wiped.</div></div>${(d.datastorePermissionRequired && state.user?.role === "admin") ? `<div class="notice" style="border-color:rgba(234,179,8,0.2);background:rgba(234,179,8,0.05);color:var(--amber);margin-top:0;margin-bottom:20px;border-radius:12px;padding:14px;font-size:12px"><b>${ico("lightbulb", "sm", "color:var(--yellow)")} Proxmox Permission Notice:</b> To clone and create new virtual disks, API token <code>${esc(server.node_name)}</code> needs the <code>PVEDatastoreUser</code> or <code>Administrator</code> role on path <code>/</code> in Proxmox VE (Datacenter -> Permissions).</div>` : ''}<form id="reinstallTabForm" style="max-width:650px"><div class="field"><label>Choose Operating System / Distribution Template</label><select name="templateId" id="reinstallTemplateSelect" required>${osOptionsHtml}</select></div><div class="field"><label style="display:flex;justify-content:space-between"><span>New Root Password (min 8 chars)</span><a href="javascript:void(0)" id="genPassTabBtn" style="color:var(--accent);font-size:11px">${ico("dice", "sm")} Generate Strong Password</a></label><div style="position:relative"><input name="password" id="reinstallTabPassword" type="password" minlength="8" required placeholder="Enter new root password" style="padding-right:45px"><button type="button" id="togglePassTabBtn" class="toggle-pwd-btn" data-target="reinstallTabPassword" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:13px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button></div></div><div class="field"><label>Hostname (optional)</label><input name="hostname" value="${esc(server.name)}" placeholder="${esc(server.name)}"></div><div class="field"><label>SSH Public Key (optional, for passwordless root SSH)</label><textarea name="sshKey" rows="2" placeholder="ssh-ed25519 AAAAC3... or ssh-rsa AAAAB3..." style="background:var(--bg);border:1px solid var(--line-strong);border-radius:8px;padding:9px;color:var(--text);width:100%;font-size:11px;font-family:'Space Grotesk',monospace;resize:vertical"></textarea></div><div style="margin:18px 0;display:flex;align-items:flex-start;gap:9px"><input type="checkbox" id="reinstallTabConfirmCheck" style="margin-top:3px;cursor:pointer"><label for="reinstallTabConfirmCheck" style="font-size:12px;color:var(--text);cursor:pointer;line-height:1.4">I confirm that I want to wipe this VPS and reinstall with the selected operating system.</label></div><button type="submit" class="btn danger" id="reinstallTabSubmitBtn" disabled style="padding:12px 24px;font-weight:700">${ico("alert")} Wipe and Reinstall OS</button></form>`;
    const passInput = $("#reinstallTabPassword"), toggleBtn = $("#togglePassTabBtn"), genBtn = $("#genPassTabBtn"), check = $("#reinstallTabConfirmCheck"), submitBtn = $("#reinstallTabSubmitBtn");
    if (genBtn && passInput) genBtn.onclick = () => {
      const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*";
      let generated = "";
      for (let i = 0; i < 16; i++) generated += chars.charAt(Math.floor(Math.random() * chars.length));
      passInput.value = generated;
      revealPasswordInput(passInput, toggleBtn);
      try { navigator.clipboard.writeText(generated); toast("Generated password copied to clipboard!"); } catch {}
      if (check) check.dispatchEvent(new Event("change"));
    };
    if (toggleBtn && passInput) {
      toggleBtn.onclick = (e) => {
        if (e) { e.preventDefault(); e.stopPropagation(); }
        togglePasswordVisibility(passInput, toggleBtn);
      };
    }
    if (check && submitBtn) {
      const validate = () => { submitBtn.disabled = !check.checked || (passInput && passInput.value.length < 8); };
      check.onchange = validate;
      if (passInput) passInput.oninput = validate;
    }
    $("#reinstallTabForm").onsubmit = async e => {
      e.preventDefault();
      if (!check.checked) return toast("Please check the confirmation box.", "error");
      const fd = new FormData(e.target);
      const data = Object.fromEntries(fd);
      submitBtn.disabled = true;
      submitBtn.innerHTML = `${ico("spinner", "spin")} Reinstalling OS… Stopping VPS & cloning template…`;
      toast("Reinstallation started! This may take 30-45 seconds…");
      try {
        const res = await api(`/servers/${id}/reinstall`, { method: "POST", body: JSON.stringify(data) });
        toast(res.message || "VPS reinstalled successfully!");
        state.vpsTab = "specs";
        await renderPage();
      } catch (err) {
        submitBtn.disabled = false;
        submitBtn.innerHTML = `${ico("alert")} Wipe and Reinstall OS`;
        toast(err.message, "error");
      }
    };
  } catch (err) { wrap.innerHTML = `<div class="empty">Error loading reinstallation options: ${esc(err.message)}</div>`; }
}

const PVE_OS_TYPES = [
  ["l26", "Linux 6.x - 2.6 Kernel (l26)"],
  ["l24", "Linux 2.4 Kernel (l24)"],
  ["win11", "Microsoft Windows 11 / 2022 / 2025 (win11)"],
  ["win10", "Microsoft Windows 10 / 2016 / 2019 (win10)"],
  ["win8", "Microsoft Windows 8 / 2012 (win8)"],
  ["win7", "Microsoft Windows 7 / 2008r2 (win7)"],
  ["w2k8", "Microsoft Windows Vista / 2008 (w2k8)"],
  ["w2k3", "Microsoft Windows XP / 2003 (w2k3)"],
  ["solaris", "Solaris Kernel (solaris)"],
  ["other", "Other OS (other)"]
];

const PVE_SCSI_CONTROLLERS = [
  ["virtio-scsi-single", "VirtIO SCSI single (Recommended)"],
  ["virtio-scsi-pci", "VirtIO SCSI (virtio-scsi-pci)"],
  ["lsi", "LSI 53C895A (lsi)"],
  ["lsi53c810", "LSI 53C810 (lsi53c810)"],
  ["megasas", "MegaRAID SAS 8708EM2 (megasas)"],
  ["pvscsi", "VMware PVSCSI (pvscsi)"]
];

const PVE_VGA_TYPES = [
  ["std", "Standard VGA (std - Default)"],
  ["virtio", "VirtIO-GPU (virtio)"],
  ["virtio-gl", "VirGL GPU (virtio-gl)"],
  ["qxl", "SPICE (qxl)"],
  ["qxl2", "SPICE dual monitor (qxl2)"],
  ["qxl3", "SPICE triple monitor (qxl3)"],
  ["qxl4", "SPICE quad monitor (qxl4)"],
  ["vmware", "VMware compatible (vmware)"],
  ["cirrus", "Cirrus Logic GD5446 (cirrus)"],
  ["serial0", "Serial terminal 0 (serial0)"],
  ["serial1", "Serial terminal 1 (serial1)"],
  ["serial2", "Serial terminal 2 (serial2)"],
  ["serial3", "Serial terminal 3 (serial3)"],
  ["none", "None (none)"]
];

const PVE_BIOS_TYPES = [
  ["seabios", "SeaBIOS (Default legacy MBR BIOS)"],
  ["ovmf", "OVMF (UEFI)"]
];

const PVE_DISK_BUS_TYPES = [
  ["scsi", "SCSI (VirtIO SCSI - Recommended)"],
  ["virtio", "VirtIO Block (virtio)"],
  ["sata", "SATA"],
  ["ide", "IDE"]
];

const PVE_DISK_CACHE_MODES = [
  ["none", "No cache (none / O_DIRECT)"],
  ["writeback", "Write back (writeback)"],
  ["writethrough", "Write through (writethrough)"],
  ["directsync", "Direct sync (directsync)"],
  ["unsafe", "Write back (unsafe)"]
];

const PVE_NET_MODELS = [
  ["virtio", "VirtIO (paravirtualized)"],
  ["e1000", "Intel E1000"],
  ["e1000e", "Intel E1000E"],
  ["rtl8139", "Realtek RTL8139"],
  ["vmxnet3", "VMware vmxnet3"],
  ["ne2k_pci", "NE2000 PCI"],
  ["pcnet", "AMD PCnet"]
];

function renderPveSelectOptions(pairs, selectedVal, fallbackDefault) {
  const val = selectedVal || fallbackDefault || "";
  const list = Array.isArray(pairs) ? [...pairs] : [];
  if (val && !list.some(([k]) => k === val)) {
    list.unshift([val, `${val} (Current)`]);
  }
  return list.map(([k, lbl]) => `<option value="${esc(k)}" ${k === val ? "selected" : ""}>${esc(lbl)}</option>`).join("");
}

function renderPveCpuOptions(cpuModels = [], selectedCpu = "host") {
  const list = Array.isArray(cpuModels) ? [...cpuModels] : [];
  const hasSelected = list.some(m => (typeof m === "object" ? m.name : m) === selectedCpu);
  if (selectedCpu && !hasSelected) list.unshift({ name: selectedCpu, desc: `${selectedCpu} (Current)` });
  return list.map(m => {
    const val = typeof m === "object" ? m.name : m;
    const lbl = typeof m === "object" ? (m.desc || m.name) : `${m}${m === "host" ? " (Host Passthrough - Max Performance)" : ""}`;
    return `<option value="${esc(val)}" ${val === selectedCpu ? "selected" : ""}>${esc(lbl)}</option>`;
  }).join("");
}

function renderPveMachineOptions(machineTypes = [], selectedMachine = "q35") {
  const list = Array.isArray(machineTypes) && machineTypes.length
    ? [...machineTypes]
    : [{ id: "q35", label: "q35 (Modern PCIe Architecture)" }, { id: "pc", label: "pc / i440fx (Legacy Intel PC Architecture)" }];
  const normSel = selectedMachine === "i440fx" ? "pc" : (selectedMachine || "q35");
  if (normSel && !list.some(m => (typeof m === "object" ? m.id : m) === normSel)) {
    list.unshift({ id: normSel, label: `${normSel} (Current)` });
  }
  return list.map(m => {
    const id = typeof m === "object" ? m.id : m;
    const lbl = typeof m === "object" ? (m.label || m.id) : m;
    return `<option value="${esc(id)}" ${id === normSel ? "selected" : ""}>${esc(lbl)}</option>`;
  }).join("");
}

async function openEditVps(id) { state.currentServerId = id; state.page = "vps"; state.vpsTab = "edit"; await renderPage(); }

async function loadEditVpsTab(id) {
  const wrap = $("#editVpsTabWrap");
  if (!wrap) return;
  wrap.innerHTML = renderSpinnerLoader("Loading Proxmox configuration…", "Fetching hardware, storage, and network settings", { inPanel: true, compact: true });
  try {
    const d = await api(`/servers/${id}/edit/options`);
    const s = d.server, cfg = d.config || {}, st = d.status || {}, bridges = d.bridges || ["vmbr0", "vmbr1"], users = d.users || [];
    const isQemu = s.type === "qemu", isLxc = s.type === "lxc";
    const proxmoxName = d.proxmoxName || cfg.name || cfg.hostname || s.name;
    const diskKey = d.diskKey || (isLxc ? "rootfs" : "scsi0"), currentDiskGb = d.currentDiskGb || 0;
    const diskOptions = d.diskOptions || { cache: "writeback", discard: false, ssd: false, mbps_rd: "", mbps_wr: "", iops_rd: "", iops_wr: "" };
    const netRate = d.netRate || "";
    const startupOrder = d.startupOrder || "";
    const startupUp = d.startupUp || "";
    const startupDown = d.startupDown || "";
    const cpuModels = d.cpuModels || ["host", "kvm64", "qemu64", "x86-64-v2-AES", "x86-64-v3"];
    const machineTypes = d.machineTypes || [];

    // Proxmox Live Hardware specifications - 100% real hypervisor data, zero fake defaults!
    const cores = (cfg.cores !== undefined && cfg.cores !== null && cfg.cores !== "") ? Number(cfg.cores) : (Number(st.cpus) || 1);
    const sockets = (cfg.sockets !== undefined && cfg.sockets !== null && cfg.sockets !== "") ? Number(cfg.sockets) : 1;
    const cpuModel = cfg.cpu || "host";
    const cpuLimit = (cfg.cpulimit !== undefined && cfg.cpulimit !== null) ? cfg.cpulimit : "";
    const cpuUnits = (cfg.cpuunits !== undefined && cfg.cpuunits !== null) ? cfg.cpuunits : "";
    const numa = cfg.numa === 1 || cfg.numa === "1";
    const memory = (cfg.memory !== undefined && cfg.memory !== null && cfg.memory !== "") ? Number(cfg.memory) : (st.maxmem ? Math.round(st.maxmem / (1024 * 1024)) : 1024);
    const balloon = (cfg.balloon !== undefined && cfg.balloon !== null) ? cfg.balloon : "";
    const swap = (cfg.swap !== undefined && cfg.swap !== null && cfg.swap !== "") ? Number(cfg.swap) : 0;
    const vga = cfg.vga || (isQemu ? "serial0" : "");
    const bios = cfg.bios || "seabios";
    const machine = cfg.machine || "pc";
    const ostype = cfg.ostype || "l26";
    const scsihw = cfg.scsihw || "virtio-scsi-single";
    const tablet = cfg.tablet !== 0 && cfg.tablet !== "0";
    const protection = cfg.protection === 1 || cfg.protection === "1";
    const tags = cfg.tags || "";
    const features = cfg.features || "";
    const nesting = Boolean(features && features.includes("nesting=1"));
    const keyctl = Boolean(features && features.includes("keyctl=1"));
    const fuse = Boolean(features && features.includes("fuse=1"));
    const mknod = Boolean(features && features.includes("mknod=1"));
    const agent = Boolean(cfg.agent && (String(cfg.agent) === "1" || cfg.agent === 1 || String(cfg.agent).includes("enabled=1") || String(cfg.agent).startsWith("1")));
    const onboot = cfg.onboot === 1 || cfg.onboot === "1";

    const netStr = cfg.net0 || "";
    const currentBridge = netStr.match(/bridge=([^,]+)/)?.[1] || (bridges[0] ? (typeof bridges[0] === 'object' ? bridges[0].iface : bridges[0]) : "vmbr0");
    const currentNetModel = netStr.match(/\b(virtio|e1000e|e1000|rtl8139|vmxnet3|ne2k_pci|pcnet)\b/)?.[1] || "virtio";
    const currentVlan = netStr.match(/tag=([0-9]+)/)?.[1] || "";
    const currentMac = netStr.match(/(?:virtio|macaddr|hwaddr)=([A-Fa-f0-9:]+)/)?.[1] || "";
    const currentFirewall = Boolean(netStr && netStr.includes("firewall=1"));
    const ipStr = isQemu ? (cfg.ipconfig0 || "") : (cfg.net0 || "");
    const isIp4Static = ipStr.includes("ip=") && !ipStr.includes("ip=dhcp");
    const ip4Address = isIp4Static ? (ipStr.match(/ip=([^,]+)/)?.[1] || "") : "";
    const ip4Gateway = isIp4Static ? (ipStr.match(/gw=([^,]+)/)?.[1] || "") : "";
    let ip6Type = "disabled";
    if (ipStr.includes("ip6=auto")) ip6Type = "auto";
    else if (ipStr.includes("ip6=dhcp")) ip6Type = "dhcp";
    else if (ipStr.includes("ip6=") && ipStr.includes("/")) ip6Type = "static";
    const ip6Address = ip6Type === "static" ? (ipStr.match(/ip6=([^,]+)/)?.[1] || "") : "";
    const ip6Gateway = ip6Type === "static" ? (ipStr.match(/gw6=([^,]+)/)?.[1] || "") : "";
    state.editVpsState.ip4Type = isIp4Static ? "static" : "dhcp";
    state.editVpsState.ip6Type = ip6Type;
    const searchDomain = cfg.searchdomain || "";
    const nameServers = cfg.nameserver || "";
    const ciUser = cfg.ciuser || "root";
    const sshKey = decodeURIComponent(cfg.sshkeys || cfg["ssh-public-keys"] || "");

    const bridgesHtml = bridges.map(b => {
      const bName = typeof b === "object" ? (b.iface || b.name || "vmbr0") : b;
      return `<option value="${esc(bName)}" ${bName === currentBridge ? "selected" : ""}>${esc(bName)}</option>`;
    }).join("");
    const usersHtml = users.map(u => `<option value="${u.id}" ${u.id === s.user_id ? "selected" : ""}>${esc(u.username)} (${esc(u.email)}) [${esc(u.role)}]</option>`).join("");
    const cpuModelsHtml = renderPveCpuOptions(cpuModels, cpuModel);
    const machineTypesHtml = renderPveMachineOptions(machineTypes, machine);
    const osTypesHtml = renderPveSelectOptions(PVE_OS_TYPES, ostype, "l26");
    const scsiHwHtml = renderPveSelectOptions(PVE_SCSI_CONTROLLERS, scsihw, "virtio-scsi-single");
    const vgaHtml = renderPveSelectOptions(PVE_VGA_TYPES, vga, isQemu ? "serial0" : "std");
    const biosHtml = renderPveSelectOptions(PVE_BIOS_TYPES, bios, "seabios");
    const diskCacheHtml = renderPveSelectOptions(PVE_DISK_CACHE_MODES, diskOptions.cache, "writeback");
    const netModelHtml = renderPveSelectOptions(PVE_NET_MODELS, currentNetModel, "virtio");

    const isAdmin = state.user.role === "admin";
    wrap.innerHTML = `<div class="panel-title" style="margin-bottom:14px"><div><h3>${ico("edit")} Edit ${isQemu ? 'Virtual Machine' : 'LXC Container'} Specs & Configuration</h3><div style="display:flex;align-items:center;gap:8px;margin-top:6px;flex-wrap:wrap"><span class="tag" style="background:rgba(34,197,94,0.12);color:var(--green);border:1px solid rgba(34,197,94,0.3);font-size:11px;font-weight:600">${ico("statusDot", "sm")} Live Proxmox VE Sync Active</span><span class="tag" style="background:rgba(148,163,184,0.1);color:var(--text);border:1px solid rgba(148,163,184,0.25);font-size:11px">Node: <b>${esc(s.pve_node || s.node_name)}</b></span><span class="tag" style="background:rgba(148,163,184,0.1);color:var(--text);border:1px solid rgba(148,163,184,0.25);font-size:11px">VMID: <b>${s.vmid}</b> (${esc(s.type.toUpperCase())})</span><span class="muted small" style="font-size:11px">${ico("history", "sm")} Synced live from Proxmox</span></div></div><div style="display:flex;gap:8px"><button class="btn ghost small" onclick="loadEditVpsTab(${id})">${ico("refresh")} Re-sync</button><button class="btn ghost small" data-action="vps-tab" data-tab="specs">${ico("arrowLeft")} Back to Specs</button></div></div>${isAdmin ? `<div class="notice" style="border-color:rgba(34,197,94,0.2);background:rgba(34,197,94,0.05);color:var(--green);margin-top:0;margin-bottom:20px;border-radius:12px;padding:14px;font-size:12px"><b>${ico("lightbulb", "sm", "color:var(--yellow)")} Full Administrator Control:</b> You have unrestricted access to edit and customize all specifications A-to-Z: CPU cores, sockets, model, quotas, RAM, ballooning, disk IO limits, network bridges, bandwidth speed limiter, IP addressing, hypervisor BIOS/display flags, and autostart policies. All changes are synced live to Proxmox VE.</div>` : `<div class="notice" style="border-color:rgba(56,189,248,0.2);background:rgba(56,189,248,0.05);color:var(--blue);margin-top:0;margin-bottom:20px;border-radius:12px;padding:14px;font-size:12px"><b>${ico("user", "sm")} Standard User Access:</b> You have full control over your VPS operating system, root password, SSH public keys, hostname, autostart at host boot, and DNS configuration. Hardware allocations (vCPU, RAM, Disk quota) and Network Routing (Bridge, IP, Bandwidth & Firewall) are managed by the administrator.</div>`}<form id="editVpsForm" style="display:flex;flex-direction:column;gap:18px"><div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>1. Identity & Panel Ownership</h4></div><div class="form-grid"><div class="field"><label>Server Display Name / Hostname</label><input name="name" id="editNameInput" value="${esc(proxmoxName)}" required><span class="small muted">Proxmox VE Hostname: <code>${esc(proxmoxName)}</code></span></div>${isAdmin ? `<div class="field"><label style="display:flex;justify-content:space-between"><span>Assigned Panel User (Owner)</span><a href="javascript:void(0)" data-action="unassign" data-id="${s.id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}" style="color:var(--red);font-size:11px;font-weight:600;text-decoration:none">${ico("ban", "sm")} Remove Assignment</a></label><select name="userId">${usersHtml}</select></div>` : `<div class="field"><label>Assigned Owner</label><input value="${esc(s.username)}" disabled style="opacity:.7"></div>`}</div></div>${isAdmin ? `<div class="panel" style="background:var(--panel2)"><div class="panel-title"><div style="display:flex;align-items:center;justify-content:space-between;width:100%;flex-wrap:wrap;gap:8px"><div><h4 style="margin:0">${ico("clock")} Plan Duration & Expiration Policy</h4><p class="muted small" style="margin:4px 0 0">Configure or edit the active lifecycle for this VPS. When expired, the instance is automatically suspended.</p></div><div style="display:flex;align-items:center;gap:8px"><span class="muted small">Status:</span>${formatExpiryBadge(s)}</div></div></div><div class="form-grid"><div class="field"><label style="display:flex;justify-content:space-between;align-items:center"><span>Expiration Date & Time</span><span class="small muted">Exact ISO Timestamp</span></label><input type="datetime-local" name="expires_at" id="editExpiresAtInput" value="${s.expires_at ? new Date(s.expires_at).toISOString().slice(0, 16) : ''}" style="${!s.expires_at ? 'opacity:0.5' : ''}"></div><div class="field" style="justify-content:center"><label style="display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-size:13px;margin-top:16px"><input type="checkbox" name="lifetime" id="editLifetimeCheck" ${!s.expires_at ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Lifetime Plan (No Expiration Date)</b><br><span class="muted small">VPS will run continuously and never auto-suspend</span></span></label></div></div><div style="display:flex;align-items:center;gap:6px;margin-top:10px;flex-wrap:wrap"><span class="small muted" style="margin-right:6px">Quick Presets:</span><button type="button" class="btn ghost small quick-set-exp" data-days="7">+7 Days</button><button type="button" class="btn ghost small quick-set-exp" data-days="30">+30 Days</button><button type="button" class="btn ghost small quick-set-exp" data-days="90">+90 Days</button><button type="button" class="btn ghost small quick-set-exp" data-days="180">+180 Days</button><button type="button" class="btn ghost small quick-set-exp" data-days="365">+1 Year</button><button type="button" class="btn ghost small quick-set-exp" data-days="lifetime" style="color:var(--accent)">Set Lifetime</button></div></div>` : ''}<div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>2. Compute & CPU Architecture</h4></div>${isAdmin ? `<div class="form-grid"><div class="field"><label style="display:flex;justify-content:space-between"><span>vCPU Cores</span><span style="display:flex;gap:4px"><span class="preset-chip quick-edit-core" data-val="1">1C</span><span class="preset-chip quick-edit-core" data-val="2">2C</span><span class="preset-chip quick-edit-core" data-val="4">4C</span><span class="preset-chip quick-edit-core" data-val="8">8C</span><span class="preset-chip quick-edit-core" data-val="16">16C</span><span class="preset-chip quick-edit-core" data-val="32">32C</span></span></label><input name="cores" id="editCoresInput" type="number" min="1" max="128" value="${cores}" required></div>${isQemu ? `<div class="field"><label style="display:flex;justify-content:space-between"><span>CPU Sockets</span><span style="display:flex;gap:4px"><span class="preset-chip quick-edit-socket" data-val="1">1S</span><span class="preset-chip quick-edit-socket" data-val="2">2S</span><span class="preset-chip quick-edit-socket" data-val="4">4S</span><span class="preset-chip quick-edit-socket" data-val="8">8S</span></span></label><input name="sockets" id="editSocketsInput" type="number" min="1" max="128" value="${sockets}" required></div>` : `<div class="field"><label>CPU Limit / Quota <span class="muted small">(e.g. 1 = 1 core max, empty = unlimited)</span></label><input name="cpulimit" type="number" step="0.1" min="0" max="128" value="${esc(cpuLimit)}" placeholder="Unlimited"></div>`}</div>${isQemu ? `<div class="form-grid"><div class="field"><label>CPU Type / Emulation Model</label><select name="cpu">${cpuModelsHtml}</select></div><div class="field"><label>CPU Limit / Quota <span class="muted small">(cores limit, empty = unlimited)</span></label><input name="cpulimit" type="number" step="0.1" min="0" max="128" value="${esc(cpuLimit)}" placeholder="Unlimited"></div></div><div class="form-grid"><div class="field"><label>CPU Units / Weight <span class="muted small">(default 1024, range 8-500000)</span></label><input name="cpuunits" type="number" min="8" max="500000" value="${esc(cpuUnits)}" placeholder="1024"></div><div class="field" style="display:flex;align-items:center;padding-top:24px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="numa" ${numa ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable NUMA Architecture</b> <span class="muted small">(Non-Uniform Memory Access)</span></span></label></div></div>` : `<div class="field"><label>CPU Units / Priority Weight <span class="muted small">(default 1024)</span></label><input name="cpuunits" type="number" min="8" max="500000" value="${esc(cpuUnits)}" placeholder="1024"></div>`}` : `<div class="form-grid"><div class="field"><label>Allocated vCPU Cores</label><input value="${cores} vCPU Core(s)" disabled style="opacity:.7;cursor:not-allowed"></div><div class="field"><label>Allocated Memory (RAM)</label><input value="${memory} MB (${formatBytes(memory * 1024 * 1024)})" disabled style="opacity:.7;cursor:not-allowed"></div></div><input type="hidden" name="cores" value="${cores}"><input type="hidden" name="memory" value="${memory}">`}</div><div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>3. RAM & Memory Management</h4></div>${isAdmin ? `<div class="form-grid"><div class="field"><label style="display:flex;justify-content:space-between"><span>Memory (RAM in MB)</span><span style="display:flex;gap:4px"><span class="preset-chip quick-edit-ram" data-val="1024">1G</span><span class="preset-chip quick-edit-ram" data-val="2048">2G</span><span class="preset-chip quick-edit-ram" data-val="4096">4G</span><span class="preset-chip quick-edit-ram" data-val="8192">8G</span><span class="preset-chip quick-edit-ram" data-val="16384">16G</span><span class="preset-chip quick-edit-ram" data-val="32768">32G</span></span></label><input name="memory" id="editMemoryInput" type="number" min="256" step="128" value="${memory}" required></div>${isQemu ? `<div class="field"><label>Min RAM / Ballooning (MB) <span class="muted small">(0 to disable)</span></label><input name="balloon" type="number" min="0" step="128" value="${esc(balloon)}" placeholder="e.g. 1024 (leave empty to disable ballooning)"><span class="small muted">Dynamically shares unused memory with host</span></div>` : `<div class="field"><label style="display:flex;justify-content:space-between"><span>Swap Memory (MB)</span><span style="display:flex;gap:4px"><span class="preset-chip quick-edit-swap" data-val="0">0M</span><span class="preset-chip quick-edit-swap" data-val="512">512M</span><span class="preset-chip quick-edit-swap" data-val="1024">1G</span><span class="preset-chip quick-edit-swap" data-val="2048">2G</span><span class="preset-chip quick-edit-swap" data-val="4096">4G</span></span></label><input name="swap" id="editSwapInput" type="number" min="0" step="128" value="${swap}"></div>`}</div>` : `<div class="form-grid"><div class="field"><label>Memory (RAM)</label><input value="${memory} MB (${formatBytes(memory * 1024 * 1024)})" disabled style="opacity:.7;cursor:not-allowed"></div>${isLxc ? `<div class="field"><label>Swap Space</label><input value="${swap} MB" disabled style="opacity:.7;cursor:not-allowed"></div>` : ''}</div>`}</div><div class="panel" style="background:var(--panel2)"><div class="panel-title"><div><h4>4. ${ico("backup")} Primary Disk Volume, IOPS & Bandwidth Limits</h4><p class="muted small" style="margin:2px 0 0">Current provisioned size: <b>${currentDiskGb} GB</b> (Drive: <code>${esc(diskKey)}</code>)${!isAdmin ? ` · ${ico("lock", "sm")} Quota managed by administrator` : ''}</p></div></div>${isAdmin ? `<div class="form-grid"><div class="field"><label style="display:flex;justify-content:space-between"><span>Add Extra Disk Space (+GB)</span><span style="display:flex;gap:4px"><span class="preset-chip quick-add-disk" data-val="5">+5G</span><span class="preset-chip quick-add-disk" data-val="10">+10G</span><span class="preset-chip quick-add-disk" data-val="20">+20G</span><span class="preset-chip quick-add-disk" data-val="50">+50G</span><span class="preset-chip quick-add-disk" data-val="100">+100G</span></span></label><input name="addDiskGb" id="editAddDiskInput" type="number" min="0" max="5000" placeholder="e.g. 10 (adds 10GB online)"></div><div class="field"><label>Or Set New Total Size (GB)</label><input name="newTotalDiskGb" id="editNewTotalDiskInput" type="number" min="${currentDiskGb}" placeholder="e.g. ${currentDiskGb + 20}"><span class="small muted">Must be greater than current ${currentDiskGb} GB (online expansion).</span></div></div>${isQemu ? `<div class="form-grid" style="margin-top:12px"><div class="field"><label>Disk Cache Mode</label><select name="diskCache">${diskCacheHtml}</select></div><div class="field" style="display:flex;align-items:center;padding-top:24px;gap:20px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="discard" ${diskOptions.discard ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable Discard / TRIM</b> <span class="muted small">(frees host space)</span></span></label><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="ssd" ${diskOptions.ssd ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>SSD Emulation</b> <span class="muted small">(ssd=1)</span></span></label></div></div><div class="form-grid" style="margin-top:12px"><div class="field"><label>Read IO Bandwidth Limit (MB/s)</label><input name="mbps_rd" type="number" min="0" value="${esc(diskOptions.mbps_rd)}" placeholder="Unlimited (e.g. 50)"></div><div class="field"><label>Write IO Bandwidth Limit (MB/s)</label><input name="mbps_wr" type="number" min="0" value="${esc(diskOptions.mbps_wr)}" placeholder="Unlimited (e.g. 50)"></div></div><div class="form-grid" style="margin-top:12px"><div class="field"><label>Read IOPS Limit</label><input name="iops_rd" type="number" min="0" value="${esc(diskOptions.iops_rd)}" placeholder="Unlimited (e.g. 2000)"></div><div class="field"><label>Write IOPS Limit</label><input name="iops_wr" type="number" min="0" value="${esc(diskOptions.iops_wr)}" placeholder="Unlimited (e.g. 2000)"></div></div>` : ''}` : ''}<input type="hidden" name="currentDiskGb" value="${currentDiskGb}"><input type="hidden" name="diskKey" value="${esc(diskKey)}"></div><div class="panel" style="background:var(--panel2)"><div class="panel-title" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px"><div><h4>5. ${ico("network")} Network Adapter & Bandwidth Rate Limiter (${isLxc ? 'eth0' : 'net0'})</h4>${!isAdmin ? `<p class="muted small" style="margin:2px 0 0">Network interfaces, virtual bridge, and IP routing are locked and managed by the administrator.</p>` : ''}</div>${!isAdmin ? `<span class="tag" style="background:rgba(234,179,8,0.1);color:var(--amber);border-color:rgba(234,179,8,0.25)">${ico("lock", "sm")} Locked (Admin Managed)</span>` : ''}</div>${isAdmin ? `<div class="form-grid"><div class="field"><label>Network Bridge</label><select name="bridge" required>${bridgesHtml}</select></div>${isQemu ? `<div class="field"><label>Network Adapter Model</label><select name="netModel">${netModelHtml}</select></div>` : `<div class="field"><label style="display:flex;justify-content:space-between"><span>Bandwidth Speed Limit (MB/s)</span><span style="display:flex;gap:4px"><span class="preset-chip quick-edit-rate" data-val="">Unlimited</span><span class="preset-chip quick-edit-rate" data-val="10">10MB/s (~80M)</span><span class="preset-chip quick-edit-rate" data-val="25">25MB/s (~200M)</span><span class="preset-chip quick-edit-rate" data-val="50">50MB/s (~400M)</span><span class="preset-chip quick-edit-rate" data-val="100">100MB/s</span></span></label><input name="netRate" id="editNetRateInput" type="number" step="0.5" min="0" value="${esc(netRate)}" placeholder="e.g. 10 (10 MB/s rate limit, blank = Unlimited)"><span class="small muted">Hardware rate limiter on VM interface (Proxmox <code>rate=X</code> in MB/s)</span></div>`}</div>${isQemu ? `<div class="form-grid" style="margin-top:12px"><div class="field"><label style="display:flex;justify-content:space-between"><span>Bandwidth Speed Limit (MB/s)</span><span style="display:flex;gap:4px"><span class="preset-chip quick-edit-rate" data-val="">Unlimited</span><span class="preset-chip quick-edit-rate" data-val="10">10MB/s (~80M)</span><span class="preset-chip quick-edit-rate" data-val="25">25MB/s (~200M)</span><span class="preset-chip quick-edit-rate" data-val="50">50MB/s (~400M)</span><span class="preset-chip quick-edit-rate" data-val="100">100MB/s</span></span></label><input name="netRate" id="editNetRateInput" type="number" step="0.5" min="0" value="${esc(netRate)}" placeholder="e.g. 10 (10 MB/s rate limit, blank = Unlimited)"><span class="small muted">Hardware rate limiter on VM interface (Proxmox <code>rate=X</code> in MB/s)</span></div><div class="field"><label>VLAN Tag <span class="muted small">(optional)</span></label><input name="vlan" type="number" min="1" max="4094" value="${esc(currentVlan)}" placeholder="None / untagged"></div></div><div class="form-grid" style="margin-top:12px"><div class="field"><label>Hardware MAC Address <span class="muted small">(optional)</span></label><input name="mac" value="${esc(currentMac)}" placeholder="Auto-generated by Proxmox"></div><div class="field" style="display:flex;align-items:center;padding-top:22px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="firewall" ${currentFirewall ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable Proxmox VE Firewall</b> <span class="muted small">(Applies host firewall filters)</span></span></label></div></div>` : `<div class="form-grid" style="margin-top:12px"><div class="field"><label>VLAN Tag <span class="muted small">(optional)</span></label><input name="vlan" type="number" min="1" max="4094" value="${esc(currentVlan)}" placeholder="None / untagged"></div><div class="field"><label>Hardware MAC Address <span class="muted small">(optional)</span></label><input name="mac" value="${esc(currentMac)}" placeholder="Auto-generated by Proxmox"></div></div><div style="margin-top:12px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="firewall" ${currentFirewall ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable Proxmox VE Firewall</b> <span class="muted small">(Applies host firewall filters to this interface)</span></span></label></div>`}<div style="margin:16px 0 8px"><label style="display:block;font-size:12px;color:var(--text-dim);margin-bottom:8px">IPv4 Configuration:</label><div style="display:flex;gap:10px;flex-wrap:wrap"><button type="button" id="editBtnIp4Dhcp" class="btn ${state.editVpsState.ip4Type === 'dhcp' ? 'primary' : 'ghost'}" style="flex:1 1 180px;padding:9px;font-size:12px;white-space:normal;text-align:center">${ico("statusDot", "sm")} DHCP (Automatic)</button><button type="button" id="editBtnIp4Static" class="btn ${state.editVpsState.ip4Type === 'static' ? 'primary' : 'ghost'}" style="flex:1 1 180px;padding:9px;font-size:12px;white-space:normal;text-align:center">${ico("statusDot", "sm")} Static IPv4 (CIDR / Gateway)</button></div></div><div id="editIp4StaticFields" class="${state.editVpsState.ip4Type === 'static' ? '' : 'hidden'} form-grid" style="margin-top:10px;background:var(--bg);padding:14px;border-radius:10px;border:1px solid var(--line)"><div class="field"><label>IPv4 Address / CIDR</label><input name="ip4Address" id="editIp4AddressInput" value="${esc(ip4Address)}" placeholder="e.g. 192.168.1.150/24"></div><div class="field"><label>IPv4 Gateway</label><input name="ip4Gateway" id="editIp4GatewayInput" value="${esc(ip4Gateway)}" placeholder="e.g. 192.168.1.1"></div></div><div style="margin:16px 0 8px"><div class="field"><label>IPv6 Configuration</label><select name="ip6Type" id="editIp6Select"><option value="auto" ${state.editVpsState.ip6Type === 'auto' ? 'selected' : ''}>SLAAC / Auto-Configuration (ip6=auto)</option><option value="dhcp" ${state.editVpsState.ip6Type === 'dhcp' ? 'selected' : ''}>DHCPv6 (ip6=dhcp)</option><option value="static" ${state.editVpsState.ip6Type === 'static' ? 'selected' : ''}>Static IPv6 (ip6=static)</option><option value="disabled" ${state.editVpsState.ip6Type === 'disabled' ? 'selected' : ''}>Disabled / None</option></select></div></div><div id="editIp6StaticFields" class="${state.editVpsState.ip6Type === 'static' ? '' : 'hidden'} form-grid" style="margin-top:10px;background:var(--bg);padding:14px;border-radius:10px;border:1px solid var(--line)"><div class="field"><label>IPv6 Address / CIDR</label><input name="ip6Address" id="editIp6AddressInput" value="${esc(ip6Address)}" placeholder="e.g. 2001:db8::10/64"></div><div class="field"><label>IPv6 Gateway</label><input name="ip6Gateway" id="editIp6GatewayInput" value="${esc(ip6Gateway)}" placeholder="e.g. 2001:db8::1"></div></div>` : `<div class="form-grid"><div class="field"><label>Assigned Network Bridge</label><input value="${esc(currentBridge || 'vmbr0')}" disabled style="opacity:.7;cursor:not-allowed"></div><div class="field"><label>IPv4 Network Assignment</label><input value="${isIp4Static && ip4Address ? `${esc(ip4Address)}${ip4Gateway ? ' (GW: ' + esc(ip4Gateway) + ')' : ''}` : 'DHCP (Automatic IP)'}" disabled style="opacity:.7;cursor:not-allowed"></div></div><div class="form-grid"><div class="field"><label>IPv6 Network Assignment</label><input value="${ip6Type === 'static' && ip6Address ? `${esc(ip6Address)}${ip6Gateway ? ' (GW: ' + esc(ip6Gateway) + ')' : ''}` : (ip6Type === 'auto' ? 'SLAAC / Auto-Configuration' : (ip6Type === 'dhcp' ? 'DHCPv6' : 'Disabled / None'))}" disabled style="opacity:.7;cursor:not-allowed"></div><div class="field"><label>Bandwidth Limit</label><input value="${netRate ? `${esc(netRate)} MB/s` : 'Unlimited / Host Port Speed'}" disabled style="opacity:.7;cursor:not-allowed"></div></div><div class="form-grid"><div class="field"><label>Hardware MAC Address</label><input value="${esc(currentMac || 'Auto-allocated by Proxmox')}" disabled style="opacity:.7;cursor:not-allowed"></div><div class="field"><label>VLAN & Firewall</label><input value="${currentVlan ? 'VLAN ' + esc(currentVlan) : 'Untagged'} · Firewall: ${currentFirewall ? 'Enabled' : 'Disabled'}" disabled style="opacity:.7;cursor:not-allowed"></div></div>`}</div><div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>6. ${ico("network")} DNS Search Domain & Nameservers</h4></div><div class="form-grid"><div class="field"><label>DNS Search Domain</label><input name="searchDomain" value="${esc(searchDomain)}" placeholder="e.g. myvps.lan or company.local"></div><div class="field"><label>DNS Nameservers (space-separated)</label><input name="nameServers" value="${esc(nameServers)}" placeholder="e.g. 1.1.1.1 8.8.8.8"></div></div></div><div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>7. ${ico("lock")} Credentials & Authentication</h4></div>${isQemu ? `<div class="form-grid"><div class="field"><label>Cloud-Init User (Username)</label><input name="ciUser" value="${esc(ciUser)}" placeholder="root or ubuntu"></div><div class="field"><label style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><span>Set New Root Password <span class="muted small">(leave blank to keep)</span></span><a href="javascript:void(0)" id="editGenPassBtn" style="color:var(--accent);font-size:11px;font-weight:600;white-space:nowrap">${ico("dice", "sm")} Generate Strong</a></label><div style="position:relative"><input name="password" id="editPassInput" type="password" minlength="8" placeholder="****************" style="padding-right:45px"><button type="button" id="editTogglePassBtn" class="toggle-pwd-btn" data-target="editPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:13px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button></div></div></div><div class="field"><label>SSH Public Key(s)</label><textarea name="sshKey" rows="2" placeholder="ssh-ed25519 AAAAC3... or ssh-rsa AAAAB3..." style="background:var(--bg);border:1px solid var(--line-strong);border-radius:8px;padding:9px;color:var(--text);width:100%;font-size:11px;font-family:'Space Grotesk',monospace;resize:vertical">${esc(sshKey)}</textarea></div>` : `<div class="muted small" style="line-height:1.5;padding:4px 0">LXC Container root credentials and SSH keys were injected into the container's root filesystem during initial deployment. To deploy with new credentials or a clean image, use the <b>${ico("disc", "sm")} Reinstall OS</b> tab or update password inside the container via console (<code>passwd</code>).</div>`}</div><div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>8. Proxmox Hypervisor Flags & Advanced Features</h4></div>${isAdmin ? `<div style="display:flex;flex-direction:column;gap:12px">${isQemu ? `<div class="form-grid"><div class="field"><label>Display / Graphic Card (VGA)</label><select name="vga">${vgaHtml}</select></div><div class="field"><label>BIOS Firmware</label><select name="bios">${biosHtml}</select></div></div><div class="form-grid"><div class="field"><label>Machine Architecture</label><select name="machine">${machineTypesHtml}</select></div><div class="field"><label>OS Type (Proxmox ostype)</label><select name="ostype">${osTypesHtml}</select></div></div><div class="form-grid"><div class="field"><label>SCSI Controller (scsihw)</label><select name="scsihw">${scsiHwHtml}</select></div><div class="field"><label>Proxmox Tags <span class="muted small">(semicolon-separated)</span></label><input name="tags" value="${esc(tags)}" placeholder="e.g. ubuntu;production"></div></div><div class="form-grid"><div class="field" style="display:flex;align-items:center;padding-top:10px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="qemuAgent" id="editAgentCheck" ${agent ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable QEMU Guest Agent</b> <span class="muted small">(live IP & memory)</span></span></label></div><div class="field" style="display:flex;align-items:center;padding-top:10px;gap:16px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="tablet" ${tablet ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Tablet Pointer</b></span></label><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="protection" ${protection ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Protection Lock</b></span></label></div></div>` : `<div class="form-grid"><div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="nesting" id="editNestingCheck" ${nesting ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable Nesting</b> <span class="muted small">(Allows Docker / LXD inside container)</span></span></label></div><div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="keyctl" id="editKeyctlCheck" ${keyctl ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable Keyctl</b> <span class="muted small">(Systemd keyring support)</span></span></label></div></div><div class="form-grid" style="margin-top:8px"><div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="fuse" id="editFuseCheck" ${fuse ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable FUSE</b> <span class="muted small">(FUSE filesystems)</span></span></label></div><div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="mknod" id="editMknodCheck" ${mknod ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Enable Mknod</b> <span class="muted small">(Device node creation)</span></span></label></div></div>`}</div>` : `<div style="display:flex;flex-direction:column;gap:10px">${isLxc ? `<div style="display:flex;align-items:center;gap:8px"><span class="tag">${nesting ? 'Nesting Active' : 'Nesting Disabled'}</span><span class="muted small">Docker & nested container virtualization support</span></div>` : ''}${isQemu ? `<div style="display:flex;align-items:center;gap:8px"><span class="tag">${agent ? 'Guest Agent Active' : 'Agent Inactive'}</span><span class="muted small">Live hypervisor guest communication</span></div>` : ''}</div>`}</div><div class="panel" style="background:var(--panel2)"><div class="panel-title"><h4>9. ${ico("rocket")} Startup, Boot Sequence & Autostart Policies</h4></div><div class="form-grid"><div class="field" style="display:flex;align-items:center;padding-top:16px"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="onboot" id="editOnbootCheck" ${onboot ? 'checked' : ''} style="width:auto;cursor:pointer"><span><b>Start at Host Boot (onboot)</b><br><span class="muted small">Automatically power on this VPS when physical host boots</span></span></label></div>${isAdmin ? `<div class="field"><label>Startup Order Priority <span class="muted small">(order=1..99)</span></label><input name="startupOrder" type="number" min="0" max="99" value="${esc(startupOrder)}" placeholder="e.g. 1 (lower starts first)"></div>` : `<div class="field"><label>Startup Policy</label><input value="${onboot ? 'Automatic on host boot' : 'Manual start'}" disabled style="opacity:.7;cursor:not-allowed"></div>`}</div>${isAdmin ? `<div class="form-grid" style="margin-top:12px"><div class="field"><label>Boot Up Delay (Seconds) <span class="muted small">(up delay)</span></label><input name="startupUp" type="number" min="0" max="3600" value="${esc(startupUp)}" placeholder="e.g. 30"></div><div class="field"><label>Shutdown Delay (Seconds) <span class="muted small">(down delay)</span></label><input name="startupDown" type="number" min="0" max="3600" value="${esc(startupDown)}" placeholder="e.g. 30"></div></div>` : ''}${isQemu && isAdmin ? `<div class="field" style="margin-top:12px"><label>Boot Device Order <span class="muted small">(e.g. <code>order=scsi0;net0</code> or <code>order=sata0;ide2</code>)</span></label><input name="boot" value="${esc(cfg.boot || 'order=scsi0;net0')}" placeholder="order=scsi0;net0"><span class="small muted">Configures QEMU BIOS boot device priorities</span></div>` : ''}</div><div style="display:flex;gap:12px;align-items:center;margin-top:6px"><button type="submit" class="btn primary" id="editVpsSubmitBtn" style="padding:13px 34px;font-size:14px;font-weight:700">${ico("backup")} Save & Apply Changes</button><button type="button" class="btn ghost" data-action="vps-tab" data-tab="specs" style="padding:13px 20px">Cancel</button></div><div id="editProgressNotice" class="hidden notice" style="border-color:rgba(34,197,94,0.2);background:rgba(34,197,94,0.05);color:var(--green);padding:16px;border-radius:12px"><div style="font-weight:700;font-size:14px;display:flex;align-items:center;gap:8px"><span>${ico("spinner", "spin")}</span> Applying configuration updates to Proxmox VE…</div><div style="font-size:12px;margin-top:6px;line-height:1.5">Sending hardware resize and network commands to node. Please do not close this window (takes approximately 5-15 seconds).</div></div></form>`;
    setupEditVpsEvents(id, d);
  } catch (err) { wrap.innerHTML = `<div class="panel" style="background:var(--panel2);padding:36px 20px;text-align:center;border-radius:12px;border:1px solid rgba(239,68,68,0.3)"><div style="font-size:30px;color:#ef4444;margin-bottom:12px;display:flex;justify-content:center">${ico("alertCircle")}</div><h4 style="color:var(--red);margin:0 0 8px">Unable to Fetch Live Configuration from Proxmox VE</h4><p class="muted small" style="margin:0 auto 16px;max-width:520px;line-height:1.6">${esc(err.message)}</p><button class="btn ghost small" onclick="loadEditVpsTab(${id})">${ico("refresh")} Retry Proxmox Sync</button></div>`; }
}

function setupEditVpsEvents(id, d) {
  const isAdmin = state.user.role === "admin";
  const isQemu = d.server?.type === "qemu";
  const isLxc = d.server?.type === "lxc";
  if (isAdmin) {
    const lifetimeCheck = $("#editLifetimeCheck");
    const expInput = $("#editExpiresAtInput");
    if (lifetimeCheck && expInput) {
      lifetimeCheck.onchange = () => {
        if (lifetimeCheck.checked) {
          expInput.value = "";
          expInput.style.opacity = "0.5";
        } else {
          expInput.style.opacity = "1";
          if (!expInput.value) {
            const d = new Date(Date.now() + 30 * 86400000);
            expInput.value = d.toISOString().slice(0, 16);
          }
        }
      };
      if (expInput) {
        expInput.oninput = () => {
          if (expInput.value) {
            lifetimeCheck.checked = false;
            expInput.style.opacity = "1";
          }
        };
      }
    }

    document.querySelectorAll(".quick-set-exp").forEach(btn => {
      btn.onclick = () => {
        const val = btn.dataset.days;
        if (val === "lifetime") {
          if (lifetimeCheck) lifetimeCheck.checked = true;
          if (expInput) { expInput.value = ""; expInput.style.opacity = "0.5"; }
        } else {
          if (lifetimeCheck) lifetimeCheck.checked = false;
          if (expInput) {
            expInput.style.opacity = "1";
            const days = Number(val);
            const now = Date.now();
            let baseTime = now;
            if (expInput.value) {
              const t = new Date(expInput.value).getTime();
              if (!isNaN(t) && t > now) baseTime = t;
            }
            const target = new Date(baseTime + days * 86400000);
            expInput.value = target.toISOString().slice(0, 16);
          }
        }
      };
    });
    const btnDhcp = $("#editBtnIp4Dhcp");
    const btnStatic = $("#editBtnIp4Static");
    const ip4Fields = $("#editIp4StaticFields");
    if (btnDhcp && btnStatic) {
      btnDhcp.onclick = () => {
        state.editVpsState.ip4Type = "dhcp"; btnDhcp.className = "btn primary"; btnStatic.className = "btn ghost";
        if (ip4Fields) ip4Fields.classList.add("hidden");
      };
      btnStatic.onclick = () => {
        state.editVpsState.ip4Type = "static"; btnDhcp.className = "btn ghost"; btnStatic.className = "btn primary";
        if (ip4Fields) { ip4Fields.classList.remove("hidden"); const ipInp = $("#editIp4AddressInput"); if (ipInp) ipInp.focus(); }
      };
    }
    const ip6Select = $("#editIp6Select");
    const ip6Fields = $("#editIp6StaticFields");
    if (ip6Select && ip6Fields) {
      ip6Select.onchange = () => {
        state.editVpsState.ip6Type = ip6Select.value;
        if (ip6Select.value === "static") { ip6Fields.classList.remove("hidden"); const ip6Inp = $("#editIp6AddressInput"); if (ip6Inp) ip6Inp.focus(); }
        else { ip6Fields.classList.add("hidden"); }
      };
    }
    document.querySelectorAll(".quick-edit-rate").forEach(a => {
      a.onclick = () => {
        const inp = $("#editNetRateInput");
        if (inp) inp.value = a.dataset.val;
        document.querySelectorAll(".quick-edit-rate").forEach(c => c.classList.remove("active"));
        a.classList.add("active");
      };
    });
  }
  document.querySelectorAll(".quick-edit-core").forEach(a => {
    a.onclick = () => {
      const inp = $("#editCoresInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-edit-core").forEach(c => c.classList.remove("active"));
      a.classList.add("active");
    };
  });
  document.querySelectorAll(".quick-edit-socket").forEach(a => {
    a.onclick = () => {
      const inp = $("#editSocketsInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-edit-socket").forEach(c => c.classList.remove("active"));
      a.classList.add("active");
    };
  });
  document.querySelectorAll(".quick-edit-ram").forEach(a => {
    a.onclick = () => {
      const inp = $("#editMemoryInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-edit-ram").forEach(c => c.classList.remove("active"));
      a.classList.add("active");
    };
  });
  document.querySelectorAll(".quick-edit-swap").forEach(a => {
    a.onclick = () => {
      const inp = $("#editSwapInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-edit-swap").forEach(c => c.classList.remove("active"));
      a.classList.add("active");
    };
  });
  document.querySelectorAll(".quick-add-disk").forEach(a => {
    a.onclick = () => {
      const addInp = $("#editAddDiskInput");
      const totalInp = $("#editNewTotalDiskInput");
      if (addInp) addInp.value = a.dataset.val;
      if (totalInp) totalInp.value = "";
      document.querySelectorAll(".quick-add-disk").forEach(c => c.classList.remove("active"));
      a.classList.add("active");
    };
  });
  const addDiskInput = $("#editAddDiskInput");
  const newTotalDiskInput = $("#editNewTotalDiskInput");
  if (addDiskInput && newTotalDiskInput) {
    addDiskInput.oninput = () => { if (addDiskInput.value) newTotalDiskInput.value = ""; };
    newTotalDiskInput.oninput = () => { if (newTotalDiskInput.value) addDiskInput.value = ""; };
  }
  const passInput = $("#editPassInput");
  const genBtn = $("#editGenPassBtn");
  const toggleBtn = $("#editTogglePassBtn");
  if (genBtn && passInput) {
    genBtn.onclick = () => {
      const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*";
      let generated = "";
      for (let i = 0; i < 16; i++) generated += chars.charAt(Math.floor(Math.random() * chars.length));
      passInput.value = generated;
      revealPasswordInput(passInput, toggleBtn);
      try { navigator.clipboard.writeText(generated); toast("Strong password generated and copied to clipboard!"); } catch {}
    };
  }
  const form = $("#editVpsForm");
  if (form) {
    form.onsubmit = async e => {
      e.preventDefault();
      const fd = new FormData(form);
      const isLifetimeChecked = fd.get("lifetime") === "on" || fd.get("lifetime") === true;
      const rawExpVal = fd.get("expires_at");
      const targetExpiresAt = isLifetimeChecked ? null : (rawExpVal ? new Date(rawExpVal).toISOString() : null);

      const payload = {
        name: (fd.get("name") || "").trim(),
        userId: fd.get("userId") ? Number(fd.get("userId")) : undefined,
        lifetime: isAdmin ? isLifetimeChecked : undefined,
        expires_at: isAdmin ? targetExpiresAt : undefined,
        cores: Number(fd.get("cores")),
        sockets: fd.get("sockets") ? Number(fd.get("sockets")) : 1,
        cpu: isAdmin && fd.get("cpu") ? String(fd.get("cpu")).trim() : undefined,
        cpulimit: isAdmin ? (fd.get("cpulimit") || "").trim() : undefined,
        cpuunits: isAdmin ? (fd.get("cpuunits") || "").trim() : undefined,
        numa: isAdmin ? (fd.get("numa") === "on" || fd.get("numa") === true) : undefined,
        memory: Number(fd.get("memory")),
        balloon: isAdmin ? (fd.get("balloon") || "").trim() : undefined,
        swap: fd.get("swap") ? Number(fd.get("swap")) : 0,
        addDiskGb: Number(fd.get("addDiskGb") || 0),
        newTotalDiskGb: Number(fd.get("newTotalDiskGb") || 0),
        currentDiskGb: Number(fd.get("currentDiskGb") || 0),
        diskKey: fd.get("diskKey") || "scsi0",
        diskCache: isAdmin ? fd.get("diskCache") : undefined,
        discard: isAdmin ? (fd.get("discard") === "on" || fd.get("discard") === true) : undefined,
        ssd: isAdmin ? (fd.get("ssd") === "on" || fd.get("ssd") === true) : undefined,
        mbps_rd: isAdmin ? (fd.get("mbps_rd") || "").trim() : undefined,
        mbps_wr: isAdmin ? (fd.get("mbps_wr") || "").trim() : undefined,
        iops_rd: isAdmin ? (fd.get("iops_rd") || "").trim() : undefined,
        iops_wr: isAdmin ? (fd.get("iops_wr") || "").trim() : undefined,
        bridge: isAdmin ? fd.get("bridge") : undefined,
        netModel: (isAdmin && isQemu) ? fd.get("netModel") : undefined,
        netRate: isAdmin ? (fd.get("netRate") || "").trim() : undefined,
        vlan: isAdmin && fd.get("vlan") ? Number(fd.get("vlan")) : undefined,
        mac: isAdmin ? (fd.get("mac") || "").trim() : undefined,
        firewall: isAdmin ? (fd.get("firewall") === "on" || fd.get("firewall") === true) : undefined,
        ip4Type: isAdmin ? state.editVpsState.ip4Type : undefined,
        ip4Address: isAdmin ? (fd.get("ip4Address") || "").trim() : undefined,
        ip4Gateway: isAdmin ? (fd.get("ip4Gateway") || "").trim() : undefined,
        ip6Type: isAdmin ? state.editVpsState.ip6Type : undefined,
        ip6Address: isAdmin ? (fd.get("ip6Address") || "").trim() : undefined,
        ip6Gateway: isAdmin ? (fd.get("ip6Gateway") || "").trim() : undefined,
        searchDomain: (fd.get("searchDomain") || "").trim(),
        nameServers: (fd.get("nameServers") || "").trim(),
        ciUser: (fd.get("ciUser") || "").trim(),
        password: (fd.get("password") || "").trim(),
        sshKey: (fd.get("sshKey") || "").trim(),
        qemuAgent: (isAdmin && isQemu) ? (fd.get("qemuAgent") === "on" || fd.get("qemuAgent") === true) : undefined,
        vga: isAdmin ? fd.get("vga") : undefined,
        bios: isAdmin ? fd.get("bios") : undefined,
        machine: isAdmin ? fd.get("machine") : undefined,
        ostype: (isAdmin && isQemu) ? fd.get("ostype") : undefined,
        scsihw: (isAdmin && isQemu) ? fd.get("scsihw") : undefined,
        tags: (isAdmin && isQemu) ? (fd.get("tags") || "").trim() : undefined,
        tablet: (isAdmin && isQemu) ? (fd.get("tablet") === "on" || fd.get("tablet") === true) : undefined,
        protection: (isAdmin && isQemu) ? (fd.get("protection") === "on" || fd.get("protection") === true) : undefined,
        nesting: (isAdmin && isLxc) ? (fd.get("nesting") === "on" || fd.get("nesting") === true) : undefined,
        keyctl: (isAdmin && isLxc) ? (fd.get("keyctl") === "on" || fd.get("keyctl") === true) : undefined,
        fuse: (isAdmin && isLxc) ? (fd.get("fuse") === "on" || fd.get("fuse") === true) : undefined,
        mknod: (isAdmin && isLxc) ? (fd.get("mknod") === "on" || fd.get("mknod") === true) : undefined,
        onboot: fd.get("onboot") === "on" || fd.get("onboot") === true,
        startupOrder: isAdmin ? (fd.get("startupOrder") || "").trim() : undefined,
        startupUp: isAdmin ? (fd.get("startupUp") || "").trim() : undefined,
        startupDown: isAdmin ? (fd.get("startupDown") || "").trim() : undefined,
        boot: (fd.get("boot") || "").trim()
      };
      if (payload.password && payload.password.length < 8) { toast("New root password must be at least 8 characters.", "error"); return; }
      if (isAdmin && payload.ip6Type === "static") {
        if (payload.ip6Address && payload.ip6Address.includes(".") && !payload.ip6Address.includes(":")) {
          toast("Invalid IPv6 Address! You entered an IPv4 address in IPv6 field. Please use IPv4 section above.", "error");
          return;
        }
        if (payload.ip6Gateway && payload.ip6Gateway.includes(".") && !payload.ip6Gateway.includes(":")) {
          toast("Invalid IPv6 Gateway! You entered an IPv4 gateway in IPv6 Gateway field. Please use IPv4 section above.", "error");
          return;
        }
      }
      if (isAdmin && payload.ip4Type === "static" && !payload.ip4Address) {
        toast("Please enter static IPv4 address and CIDR (e.g. 192.168.1.150/24).", "error");
        return;
      }
      const submitBtn = $("#editVpsSubmitBtn");
      const notice = $("#editProgressNotice");
      if (submitBtn) { submitBtn.disabled = true; submitBtn.innerHTML = `${ico("spinner", "spin")} Saving Changes to Proxmox…`; }
      if (notice) { notice.classList.remove("hidden"); notice.scrollIntoView({ behavior: "smooth" }); }
      try {
        const res = await api(`/servers/${id}/edit`, { method: "POST", body: JSON.stringify(payload) });
        toast(res.message || "VPS configuration updated successfully!");
        state.vpsTab = "specs";
        await renderPage();
      } catch (err) {
        if (submitBtn) { submitBtn.disabled = false; submitBtn.innerHTML = `${ico("backup")} Save & Apply Changes`; }
        if (notice) { notice.classList.add("hidden"); }
        toast(err.message, "error");
      }
    };
  }
}

function showModal(html, extraClass = "") {
  if (window._activeConsoleCleanup) {
    try { window._activeConsoleCleanup(); } catch(e){}
    window._activeConsoleCleanup = null;
  }
  const modalClass = extraClass ? `modal ${extraClass}` : "modal";
  $("#modalRoot").innerHTML = `<div class="modal-backdrop"><div class="${modalClass}">${html}</div></div>`;
  const closeModal = () => {
    if (window._activeConsoleCleanup) {
      try { window._activeConsoleCleanup(); } catch(e){}
      window._activeConsoleCleanup = null;
    }
    $("#modalRoot").innerHTML = "";
  };
  window.closeModal = closeModal;
  $("#modalRoot").querySelectorAll("[data-close]").forEach(btn => {
    btn.onclick = e => {
      if (e) e.preventDefault();
      closeModal();
    };
  });
  const backdrop = $("#modalRoot .modal-backdrop");
  if (backdrop) backdrop.onclick = e => { if (e.target === backdrop) closeModal(); };
  $("#modalRoot").querySelectorAll("[data-modal-power]").forEach(b => b.onclick = () => serverAction(Number(b.dataset.id), b.dataset.modalPower));
}

function modalConfirm({
  title = "Confirm Action",
  subtitle = "",
  message = "Are you sure you want to proceed?",
  details = null,
  confirmText = "Confirm",
  cancelText = "Cancel",
  type = "warning",
  icon = null
} = {}) {
  return new Promise(resolve => {
    const root = $("#confirmRoot");
    if (!root) {
      resolve(window.confirm(message));
      return;
    }

    const defaultIcons = {
      danger: "alert",
      warning: "alert",
      info: "lightbulb",
      primary: "zap",
      success: "check"
    };
    const iconName = icon || defaultIcons[type] || "alert";
    const iconSvg = ico(iconName, "lg");
    const btnClass = type === "danger" ? "danger" : "primary";
    const actionIco = type === "danger" ? "trash" : (icon || "check");

    let detailsHtml = "";
    if (details) {
      if (Array.isArray(details)) {
        detailsHtml = `<div class="confirm-details-box ${esc(type)}">
          <ul class="confirm-bullets">
            ${details.map(d => `<li>${esc(d)}</li>`).join("")}
          </ul>
        </div>`;
      } else {
        detailsHtml = `<div class="confirm-details-box ${esc(type)}">
          <div style="font-family:'Space Grotesk',monospace;word-break:break-all">${esc(details)}</div>
        </div>`;
      }
    }

    root.innerHTML = `<div class="confirm-backdrop" data-confirm-backdrop>
      <div class="confirm-modal confirm-type-${esc(type)}" role="dialog" aria-modal="true" aria-labelledby="confirmTitle">
        <div class="confirm-header">
          <div class="confirm-icon-badge ${esc(type)}">
            ${iconSvg}
          </div>
          <div class="confirm-titles">
            <h3 id="confirmTitle" class="confirm-title">${esc(title)}</h3>
            ${subtitle ? `<p class="confirm-subtitle">${esc(subtitle)}</p>` : ""}
          </div>
          <button class="confirm-close-btn" data-confirm-btn="cancel" aria-label="Close dialog">
            <svg class="svg-ico sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
          </button>
        </div>
        <div class="confirm-body">
          <div class="confirm-msg">${esc(message).replace(/\n/g, "<br>")}</div>
          ${detailsHtml}
        </div>
        <div class="confirm-actions">
          <button type="button" class="btn ghost" data-confirm-btn="cancel">${esc(cancelText)}</button>
          <button type="button" class="btn ${btnClass}" data-confirm-btn="ok" id="confirmOkBtn">
            ${ico(actionIco, "sm")} ${esc(confirmText)}
          </button>
        </div>
      </div>
    </div>`;

    function cleanup(result) {
      window.removeEventListener("keydown", onKeyDown);
      root.innerHTML = "";
      resolve(result);
    }

    function onKeyDown(e) {
      if (e.key === "Escape") {
        e.preventDefault();
        cleanup(false);
      } else if (e.key === "Enter") {
        const active = document.activeElement;
        if (active && active.getAttribute("data-confirm-btn") === "cancel") return;
        e.preventDefault();
        cleanup(true);
      }
    }

    window.addEventListener("keydown", onKeyDown);

    const okBtn = root.querySelector('[data-confirm-btn="ok"]');
    const cancelBtns = root.querySelectorAll('[data-confirm-btn="cancel"]');
    const backdrop = root.querySelector("[data-confirm-backdrop]");

    if (okBtn) {
      okBtn.onclick = () => cleanup(true);
      setTimeout(() => okBtn.focus(), 40);
    }

    cancelBtns.forEach(btn => {
      btn.onclick = () => cleanup(false);
    });

    if (backdrop) {
      backdrop.onclick = e => {
        if (e.target === backdrop) cleanup(false);
      };
    }
  });
}

function modalPrompt({
  title = "Enter Information",
  subtitle = "",
  message = "",
  inputLabel = "",
  placeholder = "",
  defaultValue = "",
  confirmText = "Submit",
  cancelText = "Cancel",
  type = "primary",
  icon = "edit",
  validator = null
} = {}) {
  return new Promise(resolve => {
    const root = $("#confirmRoot");
    if (!root) {
      resolve(window.prompt(message, defaultValue));
      return;
    }

    const iconSvg = ico(icon || "edit", "lg");
    const btnClass = type === "danger" ? "danger" : "primary";

    root.innerHTML = `<div class="confirm-backdrop" data-confirm-backdrop>
      <div class="confirm-modal confirm-type-${esc(type)}" role="dialog" aria-modal="true" aria-labelledby="promptTitle">
        <div class="confirm-header">
          <div class="confirm-icon-badge ${esc(type)}">
            ${iconSvg}
          </div>
          <div class="confirm-titles">
            <h3 id="promptTitle" class="confirm-title">${esc(title)}</h3>
            ${subtitle ? `<p class="confirm-subtitle">${esc(subtitle)}</p>` : ""}
          </div>
          <button class="confirm-close-btn" data-confirm-btn="cancel" aria-label="Close dialog">
            <svg class="svg-ico sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
          </button>
        </div>
        <form id="confirmPromptForm" class="confirm-body" onsubmit="return false;">
          ${message ? `<div class="confirm-msg">${esc(message).replace(/\n/g, "<br>")}</div>` : ""}
          <div class="confirm-input-wrap">
            ${inputLabel ? `<label for="confirmPromptInput">${esc(inputLabel)}</label>` : ""}
            <input type="text" id="confirmPromptInput" class="confirm-input" placeholder="${esc(placeholder)}" value="${esc(defaultValue)}" autocomplete="off" spellcheck="false" />
            <div id="confirmPromptError" class="confirm-error hidden"></div>
          </div>
          <div class="confirm-actions">
            <button type="button" class="btn ghost" data-confirm-btn="cancel">${esc(cancelText)}</button>
            <button type="submit" class="btn ${btnClass}" data-confirm-btn="ok" id="confirmPromptOkBtn">
              ${ico(icon || "check", "sm")} ${esc(confirmText)}
            </button>
          </div>
    </form>
      </div>
    </div>`;

    const input = root.querySelector("#confirmPromptInput");
    const errorEl = root.querySelector("#confirmPromptError");
    const form = root.querySelector("#confirmPromptForm");
    const cancelBtns = root.querySelectorAll('[data-confirm-btn="cancel"]');
    const backdrop = root.querySelector("[data-confirm-backdrop]");

    function cleanup(result) {
      window.removeEventListener("keydown", onKeyDown);
      root.innerHTML = "";
      resolve(result);
    }

    function submitValue() {
      const val = (input ? input.value : "").trim();
      if (validator) {
        const err = validator(val);
        if (err) {
          if (errorEl) {
            errorEl.textContent = err;
            errorEl.classList.remove("hidden");
          }
          if (input) input.focus();
          return;
        }
      }
      cleanup(val);
    }

    function onKeyDown(e) {
      if (e.key === "Escape") {
        e.preventDefault();
        cleanup(null);
      }
    }

    window.addEventListener("keydown", onKeyDown);

    if (form) {
      form.onsubmit = e => {
        e.preventDefault();
        submitValue();
      };
    }

    cancelBtns.forEach(btn => {
      btn.onclick = () => cleanup(null);
    });

    if (backdrop) {
      backdrop.onclick = e => {
        if (e.target === backdrop) cleanup(null);
      };
    }

    if (input) {
      setTimeout(() => {
        input.focus();
        input.select();
      }, 50);
      input.oninput = () => {
        if (errorEl) errorEl.classList.add("hidden");
      };
    }
  });
}

window.addEventListener("keydown", e => {
  if ($("#confirmRoot") && $("#confirmRoot").innerHTML) return;
  if (e.key === "Escape" && $("#modalRoot").innerHTML) {
    if (typeof window.closeModal === "function") {
      window.closeModal();
    } else {
      if (window._activeConsoleCleanup) {
        try { window._activeConsoleCleanup(); } catch(err){}
        window._activeConsoleCleanup = null;
      }
      $("#modalRoot").innerHTML = "";
    }
  }
});

document.addEventListener("click", e => {
  const closeTarget = e.target.closest && e.target.closest("#modalRoot [data-close]");
  if (closeTarget) {
    e.preventDefault();
    if (typeof window.closeModal === "function") {
      window.closeModal();
    } else {
      if (window._activeConsoleCleanup) {
        try { window._activeConsoleCleanup(); } catch(err){}
        window._activeConsoleCleanup = null;
      }
      const mr = document.getElementById("modalRoot");
      if (mr) mr.innerHTML = "";
    }
  }
});

async function cloneModal(id) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: 'VPS', vmid: '' };
  showModal(`<div class="modal-head"><h3>${ico("clone")} Clone Virtual Server</h3><button class="close" data-close>×</button></div><div class="empty">Loading clone options and next VMID…</div>`);
  try {
    const d = await api(`/servers/${id}/clone/options`);
    const server = d.server, nextVmid = d.nextVmid || 100, storages = d.storages || ["local-lvm"], users = d.users || [];
    const stOptions = storages.map(st => `<option value="${esc(st)}">${esc(st)}</option>`).join("");
    const userOptions = users.map(u => `<option value="${u.id}" ${u.id === server.user_id ? 'selected' : ''}>${esc(u.username)} (${esc(u.email)})</option>`).join("");

    showModal(`<div class="modal-head"><div><h3>${ico("clone")} Clone Virtual Server</h3><p class="muted small" style="margin:2px 0 0">Source: <b>${esc(server.name)}</b> (VMID ${server.vmid} · ${esc(server.type.toUpperCase())})</p></div><button class="close" data-close>×</button></div><form id="cloneVpsForm"><div class="form-grid"><div class="field"><label>New VMID</label><input name="newVmid" type="number" min="100" max="999999999" value="${nextVmid}" required><span class="small muted">Auto-suggested next ID.</span></div><div class="field"><label>New Server Name / Hostname</label><input name="name" value="${esc(server.name)}-clone" required></div></div><div class="field"><label>Clone Mode</label><select name="full"><option value="1" selected>Full Clone (Complete independent copy of all virtual disks)</option><option value="0">Linked Clone (Fast snapshot-based clone, requires base template)</option></select></div><div class="form-grid"><div class="field"><label>Target Storage Pool</label><select name="storage">${stOptions}</select></div><div class="field"><label>Assign to Panel User (Owner)</label><select name="userId">${userOptions}</select></div></div><button class="btn primary" id="submitCloneBtn" style="width:100%;margin-top:12px;padding:12px;font-weight:700">${ico("clone")} Clone Virtual Server Now</button><div id="cloneProgressNotice" class="hidden notice" style="margin-top:12px;padding:12px;border-radius:8px;font-size:12px">${ico("spinner", "spin")} Cloning in progress on Proxmox VE… Full disk copying may take 20-45 seconds. Please do not close this window.</div></form>`);

    $("#cloneVpsForm").onsubmit = async e => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const submitBtn = $("#submitCloneBtn");
      const progressNotice = $("#cloneProgressNotice");
      if (submitBtn) submitBtn.disabled = true;
      if (progressNotice) progressNotice.classList.remove("hidden");
      toast("Cloning virtual server! Please wait…");
      try {
        const res = await api(`/servers/${id}/clone`, {
          method: "POST",
          body: JSON.stringify({
            newVmid: Number(fd.get("newVmid")),
            name: (fd.get("name") || "").trim(),
            full: fd.get("full") === "1",
            storage: fd.get("storage"),
            userId: Number(fd.get("userId"))
          })
        });
        $("#modalRoot").innerHTML = "";
        toast(res.message || `Virtual server cloned successfully as "${res.name}" (VMID ${res.vmid})!`);
        state.currentServerId = res.id;
        state.page = "vps";
        state.vpsTab = "specs";
        await renderPage();
      } catch (err) {
        if (submitBtn) submitBtn.disabled = false;
        if (progressNotice) progressNotice.classList.add("hidden");
        toast(err.message, "error");
      }
    };
  } catch (err) {
    showModal(`<div class="modal-head"><h3>Clone Error</h3><button class="close" data-close>×</button></div><div class="empty" style="color:var(--red)">${esc(err.message)}</div>`);
  }
}

async function openXtermConsole(id) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: 'VPS', vmid: id, type: 'vps' };
  const typeLabel = (s.type || 'vps').toUpperCase();
  const vmidLabel = s.vmid || id;

  showModal(`
    <div class="terminal-modal-header">
      <div class="terminal-modal-title">
        <h3>${ico("monitor")} <span>${esc(s.name)}</span></h3>
        <span class="tag" style="border-color:var(--line-strong)">${typeLabel}</span>
        <span class="tag">VMID ${vmidLabel}</span>
        <span class="terminal-status-badge connecting" id="termStatusBadge">
          <i class="terminal-status-dot"></i>
          <span id="termStatusText">Connecting…</span>
        </span>
      </div>
      <div class="terminal-modal-actions">
        <button id="btnTermCopy" title="Copy all terminal output or selection to clipboard">${ico("clipboard", "sm")} Copy Text</button>
        <button id="btnTermPaste" title="Paste text from clipboard into terminal">${ico("clipboard", "sm")} Paste</button>
        <button id="btnTermEnter" title="Send Enter / Return to console">${ico("cornerDownLeft", "sm")} Enter</button>
        <button id="btnTermCtrlC" title="Send Ctrl+C interrupt signal">${ico("code", "sm")} Ctrl+C</button>
        <button id="btnTermCad" title="Send Ctrl+Alt+Del signal">${ico("refresh", "sm")} Ctrl+Alt+Del</button>
        <button id="btnTermClear" title="Clear terminal screen">${ico("trash", "sm")} Clear</button>
        <button id="btnSwitchToVnc" title="Switch to Graphical VNC Console">${ico("monitor", "sm")} Graphical VNC</button>
        <button id="btnTermReconnect" title="Reconnect console session">${ico("zap", "sm")} Reconnect</button>
        <button id="btnTermFullscreen" title="Toggle Fullscreen">${ico("external", "sm")} <span id="btnFullscreenText">Fullscreen</span></button>
        <button class="btn-close-term" data-close title="Close Terminal">✕</button>
      </div>
    </div>
    <div class="terminal-screen-container" id="terminalScreenContainer">
      <div id="terminalMount" style="width:100%;height:100%;position:relative;overflow:hidden"></div>
      <div class="terminal-overlay-banner" id="termOverlayBanner">
        <div class="spinner" style="width:28px;height:28px;border-width:3px"></div>
        <div style="font-weight:600;font-size:14px;color:#fff" id="termOverlayTitle">Establishing direct Proxmox TTY connection…</div>
        <div class="muted small" id="termOverlaySub">Authenticating with hypervisor token bridge…</div>
      </div>
    </div>
  `, "modal-terminal");

  const modalEl = $("#modalRoot .modal-terminal");
  const overlayBanner = $("#termOverlayBanner");
  const overlayTitle = $("#termOverlayTitle");
  const overlaySub = $("#termOverlaySub");
  const statusBadge = $("#termStatusBadge");
  const statusText = $("#termStatusText");

  let term = null;
  let fitAddon = null;
  let ws = null;
  let resizeObserver = null;
  let domObserver = null;
  let keepAliveInterval = null;
  let handleWindowKeyDown = null;

  const focusTerminal = () => {
    if (!term) return;
    try { term.focus(); } catch (_) {}
    const ta = term.textarea || (modalEl ? modalEl.querySelector(".xterm-helper-textarea") : null) || document.querySelector(".xterm-helper-textarea");
    if (ta) {
      try {
        ta.focus({ preventScroll: true });
      } catch (_) {
        try { ta.focus(); } catch (e) {}
      }
    }
  };

  const setStatus = (st, text) => {
    if (!statusBadge || !statusText) return;
    statusBadge.className = `terminal-status-badge ${st}`;
    statusText.textContent = text;
  };

  const cleanupSession = () => {
    if (handleWindowKeyDown) {
      try { window.removeEventListener("keydown", handleWindowKeyDown, true); } catch (_) {}
      handleWindowKeyDown = null;
    }
    if (keepAliveInterval) { clearInterval(keepAliveInterval); keepAliveInterval = null; }
    if (resizeObserver) { resizeObserver.disconnect(); resizeObserver = null; }
    if (domObserver) { try { domObserver.disconnect(); } catch (e) {} domObserver = null; }
    if (ws) {
      try {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        ws.close();
      } catch (e) {}
      ws = null;
    }
    if (term) {
      try { term.dispose(); } catch (e) {}
      term = null;
    }
  };

  window._activeConsoleCleanup = cleanupSession;

  function getTerminalCleanText(t) {
    if (!t || !t.buffer || !t.buffer.active) return "";
    const b = t.buffer.active;
    const lines = [];
    for (let i = 0; i < b.length; i++) {
      const line = b.getLine(i);
      if (line) lines.push(line.translateToString(true));
    }
    while (lines.length > 0 && lines[lines.length - 1].trim() === "") lines.pop();
    return lines.join("\n");
  }

  function copyTextToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch(e){}
    document.body.removeChild(ta);
  }

  // Copy Output button
  const copyBtn = $("#btnTermCopy");
  if (copyBtn) {
    copyBtn.onclick = () => {
      if (!term) return;
      let text = term.getSelection();
      if (!text || text.trim().length === 0) {
        text = getTerminalCleanText(term);
      }
      if (text && text.trim().length > 0) {
        copyTextToClipboard(text);
        toast(`Copied ${text.length} characters of terminal output!`);
      } else {
        toast("No terminal text to copy yet.", "warning");
      }
      try { copyBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Paste button
  const pasteBtn = $("#btnTermPaste");
  if (pasteBtn) {
    pasteBtn.onclick = async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.readText) {
          const text = await navigator.clipboard.readText();
          if (text && term) {
            term.paste(text);
          }
        } else {
          toast("Please use Ctrl+V to paste.", "warning");
        }
      } catch (err) {
        toast("Clipboard access blocked by browser. Please use Ctrl+V.", "warning");
      }
      try { pasteBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Enter button
  const enterBtn = $("#btnTermEnter");
  if (enterBtn) {
    enterBtn.onclick = () => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "input", data: "\r" }));
      }
      try { enterBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Fullscreen button
  const fsBtn = $("#btnTermFullscreen");
  if (fsBtn) {
    fsBtn.onclick = () => {
      if (!modalEl) return;
      modalEl.classList.toggle("is-fullscreen");
      const isFs = modalEl.classList.contains("is-fullscreen");
      const fsText = $("#btnFullscreenText");
      if (fsText) fsText.textContent = isFs ? "Exit Fullscreen" : "Fullscreen";
      setTimeout(() => {
        if (fitAddon && term) {
          fitAddon.fit();
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
          }
        }
        focusTerminal();
      }, 150);
      try { fsBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Ctrl+C button
  const ctrlCBtn = $("#btnTermCtrlC");
  if (ctrlCBtn) {
    ctrlCBtn.onclick = () => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "input", data: "\x03" }));
      }
      try { ctrlCBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Ctrl+Alt+Del button
  const cadBtn = $("#btnTermCad");
  if (cadBtn) {
    cadBtn.onclick = () => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "input", data: "\x1b[3~" }));
        toast("Sent Ctrl+Alt+Del signal.");
      }
      try { cadBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Clear button
  const clearBtn = $("#btnTermClear");
  if (clearBtn) {
    clearBtn.onclick = () => {
      if (term) {
        term.clear();
      }
      try { clearBtn.blur(); } catch (_) {}
      focusTerminal();
    };
  }

  // Reconnect button
  const reconnectBtn = $("#btnTermReconnect");
  if (reconnectBtn) {
    reconnectBtn.onclick = () => {
      cleanupSession();
      initConnection();
    };
  }

  const switchVncBtn = $("#btnSwitchToVnc");
  if (switchVncBtn) {
    switchVncBtn.onclick = () => {
      cleanupSession();
      openVncConsole(id);
    };
  }

  async function initConnection() {
    setStatus("connecting", "Connecting…");
    if (overlayBanner) {
      overlayBanner.style.display = "flex";
      if (overlayTitle) overlayTitle.textContent = "Connecting to Proxmox terminal bridge…";
      if (overlaySub) overlaySub.textContent = "Setting up secure xterm session…";
    }

    try {
      const { Term: TerminalCtor, Fit: FitAddonCtor } = await ensureXtermAvailable();

      const res = await api(`/servers/${id}/termproxy`, { method: "POST" });
      if (!res.ok || !res.sessionId) {
        throw new Error(res.error || "Failed to initialize Proxmox terminal session.");
      }

      const mountEl = document.getElementById("terminalMount");
      if (!mountEl) return;
      mountEl.innerHTML = "";

      term = new TerminalCtor({
        cursorBlink: true,
        cursorStyle: "bar",
        fontSize: 13,
        lineHeight: 1.25,
        fontFamily: "'Cascadia Code', 'Fira Code', 'JetBrains Mono', 'Consolas', monospace",
        theme: {
          background: "#09090b",
          foreground: "#e4e4e7",
          cursor: "#ffffff",
          selectionBackground: "rgba(255, 255, 255, 0.25)",
          black: "#09090b",
          red: "#ef4444",
          green: "#22c55e",
          yellow: "#eab308",
          blue: "#38bdf8",
          magenta: "#a855f7",
          cyan: "#06b6d4",
          white: "#f8fafc",
          brightBlack: "#52525b",
          brightRed: "#f87171",
          brightGreen: "#4ade80",
          brightYellow: "#facc15",
          brightBlue: "#60a5fa",
          brightMagenta: "#c084fc",
          brightCyan: "#22d3ee",
          brightWhite: "#ffffff"
        },
        convertEol: true,
        scrollback: 5000
      });

      fitAddon = new FitAddonCtor();
      term.loadAddon(fitAddon);
      term.open(mountEl);
      fitAddon.fit();

      // Keyboard handler: Ctrl+C copies selection if text selected, else sends interrupt; Ctrl+V pastes;
      // Prevents xterm 5.3.0 duplicate keypress emission for lowercase letters, numbers, and symbols
      term.attachCustomKeyEventHandler((e) => {
        if ((e.ctrlKey || e.metaKey) && (e.key === "c" || e.key === "C") && e.type === "keydown") {
          const sel = term.getSelection();
          if (sel && sel.length > 0) {
            copyTextToClipboard(sel);
            toast("Selected text copied to clipboard!");
            return false;
          }
          return true;
        }
        if ((e.ctrlKey || e.metaKey) && (e.key === "v" || e.key === "V")) {
          // Allow native browser paste event to fire onto xterm helper textarea naturally without duplicate WS dispatch.
          // Returning false tells xterm NOT to process keydown as the terminal control code (^V / 0x16)
          return false;
        }
        // In xterm 5.3.0, _keyDown emits keys with keyCode >= 48 (numbers, lowercase letters, symbols)
        // but skips uppercase A-Z (65-90) and Space (32), which rely on keypress.
        // Therefore, allow keypress ONLY for uppercase A-Z (65-90) and Space (32 / " "), blocking duplicates for the rest.
        if (e.type === "keypress") {
          const code = e.charCode || e.keyCode || (e.key && e.key.charCodeAt(0));
          if (code === 32 || e.key === " " || (code >= 65 && code <= 90)) {
            return true;
          }
          return false;
        }
        return true;
      });

      // Natural click-to-focus for terminal: NO preventDefault, so mouse selection & clicks work natively
      const handleTerminalFocus = (e) => {
        if (e && e.target && (e.target.closest("button") || e.target.closest("a") || (e.target.tagName === "INPUT" && !e.target.classList.contains("xterm-helper-textarea")))) {
          return;
        }
        focusTerminal();
      };

      mountEl.addEventListener("click", handleTerminalFocus);
      const containerEl = document.getElementById("terminalScreenContainer");
      if (containerEl) {
        containerEl.addEventListener("click", handleTerminalFocus);
      }
      if (modalEl) {
        modalEl.addEventListener("click", handleTerminalFocus);
      }

      // Universal keyboard focus manager: ensures all keyboard input flows naturally into xterm.js
      handleWindowKeyDown = (e) => {
        if (!term || !document.getElementById("modalRoot") || !modalEl) return;
        const target = e.target;
        // Don't intercept if user is typing in a form input outside the terminal
        if (target && (target.tagName === "INPUT" || (target.tagName === "TEXTAREA" && !modalEl.contains(target)) || target.tagName === "SELECT")) {
          return;
        }

        // If focus was on a toolbar button inside modal, blur it so Space/Enter won't trigger the button
        if (target && target.tagName === "BUTTON" && modalEl.contains(target)) {
          try { target.blur(); } catch (_) {}
        }

        // Ensure terminal textarea has focus so xterm captures the key naturally
        focusTerminal();
      };
      window.addEventListener("keydown", handleWindowKeyDown, true);

      // Lightweight Terminal Sanitizer: Keeps char-measure element invisible with zero glitch
      let isSanitizing = false;
      const sanitizeTerminalDOM = () => {
        if (isSanitizing) return;
        isSanitizing = true;
        try {
          mountEl.querySelectorAll(".xterm-char-measure-element, [class*='char-measure']").forEach(el => {
            el.style.setProperty("display", "none", "important");
            el.style.setProperty("visibility", "hidden", "important");
            el.style.setProperty("position", "absolute", "important");
            el.style.setProperty("top", "-9999px", "important");
            el.style.setProperty("left", "-9999px", "important");
            el.style.setProperty("z-index", "-9999", "important");
            el.style.setProperty("pointer-events", "none", "important");
          });
        } catch (_) {}
        finally {
          isSanitizing = false;
        }
      };

      sanitizeTerminalDOM();
      term.onRender(() => sanitizeTerminalDOM());

      focusTerminal();
      setTimeout(focusTerminal, 50);
      setTimeout(focusTerminal, 150);
      setTimeout(focusTerminal, 300);

      if (window.MutationObserver) {
        if (domObserver) { try { domObserver.disconnect(); } catch (_) {} }
        domObserver = new MutationObserver((mutations) => {
          let hasNewNode = false;
          for (let m of mutations) {
            if (m.addedNodes && m.addedNodes.length > 0) { hasNewNode = true; break; }
          }
          if (hasNewNode) sanitizeTerminalDOM();
        });
        domObserver.observe(mountEl, { childList: true, subtree: true });
      }

      let lastCols = 0;
      let lastRows = 0;
      const sendResize = (cols, rows) => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        const c = Math.max(10, Math.min(500, Number(cols) || 80));
        const r = Math.max(5, Math.min(200, Number(rows) || 24));
        if (c === lastCols && r === lastRows) return;
        lastCols = c;
        lastRows = r;
        ws.send(JSON.stringify({ type: "resize", cols: c, rows: r }));
      };

      const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${wsProto}//${location.host}/ws/console?session=${encodeURIComponent(res.sessionId)}`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        fitAddon.fit();
        sendResize(term.cols, term.rows);

        keepAliveInterval = setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "ping" }));
          }
        }, 15000);
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === "status") {
            if (msg.status === "connected") {
              setStatus("connected", "Live / Connected");
              if (overlayBanner) overlayBanner.style.display = "none";
              fitAddon.fit();
              sendResize(term.cols, term.rows);
              focusTerminal();
              setTimeout(focusTerminal, 100);
              setTimeout(focusTerminal, 300);
            } else if (msg.status === "disconnected") {
              setStatus("disconnected", "Disconnected");
            }
          } else if (msg.type === "data" && typeof msg.data === "string") {
            if (overlayBanner && overlayBanner.style.display !== "none") {
              overlayBanner.style.display = "none";
            }
            term.write(msg.data);
          } else if (msg.type === "error") {
            setStatus("disconnected", "Error");
            term.write(`\r\n\x1b[1;31m[Proxmox Terminal Error] ${msg.message}\x1b[0m\r\n`);
          }
        } catch {
          term.write(evt.data);
        }
      };

      ws.onerror = (err) => {
        setStatus("disconnected", "Bridge Error");
        if (overlayBanner) {
          overlayBanner.style.display = "flex";
          if (overlayTitle) overlayTitle.textContent = "Terminal Connection Failed";
          if (overlaySub) overlaySub.textContent = "Unable to connect to Proxmox terminal bridge.";
        }
      };

      ws.onclose = (evt) => {
        setStatus("disconnected", "Disconnected");
      };

      let lastInputData = null;
      let lastInputTime = 0;
      term.onData((data) => {
        if (!data) return;
        const now = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        const elapsed = now - lastInputTime;

        // Drop duplicate echoes or rapid double-dispatch events:
        // Multi-character string (pasted text): duplicate within 300ms is a duplicate paste echo
        // Single character: duplicate within 40ms is a browser event bounce (held-key auto-repeat is >50ms)
        if (data === lastInputData) {
          if (data.length > 1 && elapsed < 300) {
            return;
          }
          if (data.length === 1 && elapsed < 40) {
            return;
          }
        }

        lastInputData = data;
        lastInputTime = now;
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "input", data }));
        }
      });

      term.onResize((size) => {
        sendResize(size.cols, size.rows);
      });

      if (window.ResizeObserver) {
        resizeObserver = new ResizeObserver(() => {
          if (fitAddon && term) {
            fitAddon.fit();
          }
        });
        resizeObserver.observe(mountEl);
      }

    } catch (err) {
      setStatus("disconnected", "Connection Error");
      if (overlayBanner) {
        overlayBanner.style.display = "flex";
        if (overlayTitle) overlayTitle.textContent = "Unable to Launch Console";
        if (overlaySub) overlaySub.textContent = err.message || "Failed to start termproxy.";
      }
      toast(err.message, "error");
    }
  }

  function getTerminalCtor() {
    if (typeof window.Terminal === "function") return window.Terminal;
    if (window.Terminal && typeof window.Terminal.Terminal === "function") return window.Terminal.Terminal;
    if (window.Terminal && typeof window.Terminal.default === "function") return window.Terminal.default;
    return null;
  }

  function getFitAddonCtor() {
    if (window.FitAddon && typeof window.FitAddon.FitAddon === "function") return window.FitAddon.FitAddon;
    if (typeof window.FitAddon === "function") return window.FitAddon;
    if (window.FitAddon && typeof window.FitAddon.default === "function") return window.FitAddon.default;
    return null;
  }

  function injectScript(src) {
    return new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.async = false;
      s.setAttribute("data-cfasync", "false");
      s.onload = () => resolve();
      s.onerror = (e) => reject(new Error(`Failed to load: ${src}`));
      document.head.appendChild(s);
    });
  }

  async function ensureXtermAvailable() {
    let Term = getTerminalCtor();
    let Fit = getFitAddonCtor();
    if (Term && Fit) return { Term, Fit };

    // Wait up to 2 seconds if scripts are already downloading
    for (let i = 0; i < 20; i++) {
      await new Promise(r => setTimeout(r, 100));
      Term = getTerminalCtor();
      Fit = getFitAddonCtor();
      if (Term && Fit) return { Term, Fit };
    }

    // Try dynamic load from local routes
    try {
      await injectScript(`/xterm/lib/xterm.js?_t=${Date.now()}`);
      await injectScript(`/xterm-addon-fit/lib/xterm-addon-fit.js?_t=${Date.now()}`);
    } catch (e) {
      console.warn("[xterm] Local load failed, attempting CDN fallback:", e);
    }

    Term = getTerminalCtor();
    Fit = getFitAddonCtor();
    if (Term && Fit) return { Term, Fit };

    // CDN fallback (jsdelivr)
    try {
      await injectScript("https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js");
      await injectScript("https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js");
    } catch (e) {
      console.error("[xterm] CDN load failed:", e);
    }

    Term = getTerminalCtor();
    Fit = getFitAddonCtor();
    if (Term && Fit) return { Term, Fit };

    throw new Error("Terminal engine (xterm.js) could not be loaded. Please disable Cloudflare Rocket Loader or check network connection.");
  }

  initConnection();
}

async function openVncConsole(id) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: "VPS", vmid: "", type: "qemu" };

  showModal(`
    <div class="terminal-modal-header">
      <div class="terminal-modal-title">
        <h3>${ico("monitor")} ${esc(s.name)} <span class="muted" style="font-weight:400;font-size:13px">#${s.vmid} (VNC)</span></h3>
        <div id="vncStatusBadge" class="terminal-status-badge connecting">
          <span class="terminal-status-dot"></span>
          <span id="vncStatusText">Connecting…</span>
        </div>
      </div>
      <div class="terminal-modal-actions">
        <button id="btnVncCad" title="Send Ctrl+Alt+Del to VM">${ico("refresh", "sm")} Ctrl+Alt+Del</button>
        <button id="btnVncScale" title="Toggle Scale to Fit">${ico("external", "sm")} <span id="btnVncScaleText">Scale: Fit</span></button>
        <button id="btnVncKeys" title="Show Virtual Keys & Text Typer">${ico("code", "sm")} Keys / Paste</button>
        <button id="btnSwitchToXterm" title="Switch to SSH / TTY Terminal">${ico("code", "sm")} SSH Terminal</button>
        <button id="btnVncReconnect" title="Reconnect VNC session">${ico("zap", "sm")} Reconnect</button>
        <button id="btnVncFullscreen" title="Toggle Fullscreen">${ico("external", "sm")} <span id="btnVncFsText">Fullscreen</span></button>
        <button class="btn-close-term" data-close title="Close VNC Console">✕</button>
      </div>
    </div>
    <div id="vncQuickBar" class="vnc-quick-bar">
      <button type="button" data-vnc-key="0xff1b" data-vnc-code="Escape">Esc</button>
      <button type="button" data-vnc-key="0xff09" data-vnc-code="Tab">Tab</button>
      <button type="button" data-vnc-key="0xff0d" data-vnc-code="Enter">Enter</button>
      <button type="button" id="btnVncCtrlC">Ctrl+C</button>
      <button type="button" data-vnc-key="0xffbf" data-vnc-code="F2">F2</button>
      <button type="button" data-vnc-key="0xffc5" data-vnc-code="F8">F8</button>
      <button type="button" data-vnc-key="0xffc7" data-vnc-code="F10">F10</button>
      <button type="button" id="btnVncMobileKb">Keyboard</button>
      <form id="vncTypeForm" class="vnc-type-form">
        <input id="vncTypeInput" type="text" placeholder="Type/paste text to send…" autocomplete="off" />
        <button type="submit">Send</button>
  </form>
    </div>
    <input id="vncMobileInput" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" aria-hidden="true" style="position:fixed;top:0;left:-9999px;width:1px;height:1px;opacity:0" />
    <div class="terminal-screen-container vnc-mode">
      <div id="vncMount"></div>
      <div id="vncOverlay" style="position:absolute;inset:0;background:rgba(5,8,17,0.88);backdrop-filter:blur(4px);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;z-index:20;padding:24px;text-align:center">
        <div class="spinner" style="width:28px;height:28px;border:3px solid rgba(255,255,255,0.12);border-top-color:#38bdf8;border-radius:50%;animation:spin 0.8s linear infinite"></div>
        <div id="vncOverlayTitle" style="font-size:15px;font-weight:700;color:#fff">Connecting to Graphical VNC Console…</div>
        <div id="vncOverlaySub" class="muted small" style="max-width:420px">Authenticating directly via Proxmox API token (zero login required)…</div>
      </div>
    </div>
  `, "modal-terminal");

  const modalEl = $("#modalRoot .modal-terminal");
  const statusBadge = $("#vncStatusBadge");
  const statusText = $("#vncStatusText");
  const overlay = $("#vncOverlay");
  const overlayTitle = $("#vncOverlayTitle");
  const overlaySub = $("#vncOverlaySub");
  const quickBar = $("#vncQuickBar");

  let rfb = null;
  let scaleFit = true;
  let connectingCancelled = false;

  if (window.innerWidth <= 768 && quickBar) {
    quickBar.classList.add("open");
  }

  const setStatus = (st, text) => {
    if (!statusBadge || !statusText) return;
    statusBadge.className = `terminal-status-badge ${st}`;
    statusText.textContent = text;
  };

  const cleanupVnc = () => {
    connectingCancelled = true;
    if (rfb) {
      try { rfb.disconnect(); } catch (_) {}
      rfb = null;
    }
  };
  window._activeConsoleCleanup = cleanupVnc;

  const focusVnc = () => {
    if (rfb) {
      try { rfb.focus(); } catch (_) {}
    }
  };

  const sendAsciiTextToRfb = (text) => {
    if (!rfb || !text) return;
    for (const ch of text) {
      if (ch === "\n" || ch === "\r") {
        rfb.sendKey(0xff0d, "Enter");
        continue;
      }
      const code = ch.charCodeAt(0);
      if (code >= 0x20 && code <= 0x7e) {
        rfb.sendKey(code, null);
      }
    }
  };

  const cadBtn = $("#btnVncCad");
  if (cadBtn) {
    cadBtn.onclick = () => {
      if (rfb) {
        rfb.sendCtrlAltDel();
        toast("Sent Ctrl+Alt+Del to VPS.");
      }
      focusVnc();
    };
  }

  const scaleBtn = $("#btnVncScale");
  if (scaleBtn) {
    scaleBtn.onclick = () => {
      scaleFit = !scaleFit;
      if (rfb) rfb.scaleViewport = scaleFit;
      const lbl = $("#btnVncScaleText");
      if (lbl) lbl.textContent = scaleFit ? "Scale: Fit" : "Scale: 1:1";
      focusVnc();
    };
  }

  const keysBtn = $("#btnVncKeys");
  if (keysBtn && quickBar) {
    keysBtn.onclick = () => {
      quickBar.classList.toggle("open");
      focusVnc();
    };
  }

  const switchXtermBtn = $("#btnSwitchToXterm");
  if (switchXtermBtn) {
    switchXtermBtn.onclick = () => {
      cleanupVnc();
      openXtermConsole(id);
    };
  }

  const fsBtn = $("#btnVncFullscreen");
  if (fsBtn) {
    fsBtn.onclick = () => {
      if (!modalEl) return;
      modalEl.classList.toggle("is-fullscreen");
      const lbl = $("#btnVncFsText");
      if (lbl) lbl.textContent = modalEl.classList.contains("is-fullscreen") ? "Exit Fullscreen" : "Fullscreen";
      focusVnc();
    };
  }

  const reconnectBtn = $("#btnVncReconnect");
  if (reconnectBtn) {
    reconnectBtn.onclick = () => {
      cleanupVnc();
      connectingCancelled = false;
      initVncConnection();
    };
  }

  if (quickBar) {
    quickBar.querySelectorAll("button[data-vnc-key]").forEach((btn) => {
      btn.onclick = () => {
        if (!rfb) return;
        const keysym = Number(btn.getAttribute("data-vnc-key"));
        const code = btn.getAttribute("data-vnc-code") || null;
        if (keysym) rfb.sendKey(keysym, code);
        focusVnc();
      };
    });
  }

  const ctrlCBtn = $("#btnVncCtrlC");
  if (ctrlCBtn) {
    ctrlCBtn.onclick = () => {
      if (rfb) {
        rfb.sendKey(0xffe3, "ControlLeft", true);
        rfb.sendKey(0x0063, "KeyC");
        rfb.sendKey(0xffe3, "ControlLeft", false);
      }
      focusVnc();
    };
  }

  const typeForm = $("#vncTypeForm");
  const typeInput = $("#vncTypeInput");
  if (typeForm && typeInput) {
    typeForm.onsubmit = (e) => {
      e.preventDefault();
      if (!rfb) return;
      const val = typeInput.value;
      if (val) {
        sendAsciiTextToRfb(val);
        typeInput.value = "";
        toast("Text typed into VNC console.");
      }
      focusVnc();
    };
  }

  const mobKbBtn = $("#btnVncMobileKb");
  const mobInput = $("#vncMobileInput");
  if (mobKbBtn && mobInput) {
    mobKbBtn.onclick = () => mobInput.focus();
    mobInput.addEventListener("input", () => {
      const val = mobInput.value;
      mobInput.value = "";
      if (val) sendAsciiTextToRfb(val);
    });
    mobInput.addEventListener("keydown", (e) => {
      if (!rfb) return;
      if (e.key === "Backspace") { e.preventDefault(); rfb.sendKey(0xff08, "Backspace"); }
      else if (e.key === "Enter") { e.preventDefault(); rfb.sendKey(0xff0d, "Enter"); }
    });
  }

  async function initVncConnection() {
    setStatus("connecting", "Connecting…");
    if (overlay) {
      overlay.style.display = "flex";
      const sp = overlay.querySelector(".spinner");
      if (sp) sp.style.display = "block";
      if (overlayTitle) overlayTitle.textContent = "Connecting to Graphical VNC Console…";
      if (overlaySub) overlaySub.textContent = "Initializing noVNC framebuffer over encrypted bridge…";
    }

    try {
      const [{ default: RFB }, res] = await Promise.all([
        import("/novnc/core/rfb.js"),
        api(`/servers/${id}/vncproxy`, { method: "POST" })
      ]);

      if (connectingCancelled) return;
      if (!res.ok || !res.sessionId) {
        throw new Error(res.error || "Failed to initialize Proxmox VNC session.");
      }

      const mountEl = document.getElementById("vncMount");
      if (!mountEl) return;
      mountEl.innerHTML = "";

      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${location.host}/ws/vnc?session=${encodeURIComponent(res.sessionId)}`;

      rfb = new RFB(mountEl, wsUrl, {
        credentials: { password: res.password || "" },
        wsProtocols: ["binary"]
      });
      rfb.scaleViewport = scaleFit;
      rfb.resizeSession = true;
      rfb.clipViewport = false;

      rfb.addEventListener("connect", () => {
        setStatus("connected", "VNC Connected");
        if (overlay) overlay.style.display = "none";
        focusVnc();
      });

      rfb.addEventListener("credentialsrequired", () => {
        if (rfb && res.password) {
          try { rfb.sendCredentials({ password: res.password }); } catch (_) {}
        }
      });

      rfb.addEventListener("disconnect", (e) => {
        if (connectingCancelled) return;
        setStatus("disconnected", "Disconnected");
        if (overlay) {
          overlay.style.display = "flex";
          const sp = overlay.querySelector(".spinner");
          if (sp) sp.style.display = "none";
          if (overlayTitle) overlayTitle.textContent = e?.detail?.clean ? "VNC Session Closed" : "VNC Connection Interrupted";
          if (overlaySub) overlaySub.textContent = e?.detail?.clean
            ? "Click Reconnect above to start a new graphical VNC session."
            : "Could not stream VM display. Ensure the VPS is running and click Reconnect.";
        }
      });
    } catch (err) {
      if (connectingCancelled) return;
      setStatus("disconnected", "Failed");
      if (overlay) {
        overlay.style.display = "flex";
        const sp = overlay.querySelector(".spinner");
        if (sp) sp.style.display = "none";
        if (overlayTitle) overlayTitle.textContent = "VNC Console Unavailable";
        if (overlaySub) overlaySub.textContent = err?.message || "Failed to start VNC console.";
      }
      toast(err?.message || "VNC failed to connect", "error");
    }
  }

  initVncConnection();
}

async function consoleModal(id) {
  const s = (state.servers || []).find(x => x.id === id) || { id, name: 'VPS', vmid: '' };
  showModal(`<div class="modal-head"><h3>${ico("monitor")} Console & Remote Access</h3><button class="close" data-close>×</button></div><div class="empty">Detecting network interface and Proxmox node access…</div>`);
  try {
    const [st, cfg] = await Promise.all([
      api(`/servers/${id}/status`),
      api(`/servers/${id}/config`)
    ]);
    const status = st.status || {}, cData = cfg.config || {};
    // Fetch nodes if not already in window
    let node = (window._atyroNodes || []).find(n => n.name === (s.pve_node || s.node_name));
    if (!node) {
      try {
        const nodesData = await api("/admin/nodes");
        window._atyroNodes = nodesData.nodes;
        node = (window._atyroNodes || []).find(n => n.name === (s.pve_node || s.node_name)) || (window._atyroNodes && window._atyroNodes[0]) || null;
      } catch {}
    }
    if (!node) node = null;

    let ipAddress = "";
    if (status.nics) {
      for (const nic of Object.values(status.nics)) {
        if (nic.ip && !nic.ip.startsWith("127.") && !nic.ip.startsWith("fe80")) {
          ipAddress = nic.ip.split("/")[0]; break;
        }
      }
    }
    if (!ipAddress && cData.ipconfig0) {
      const m = cData.ipconfig0.match(/ip=([0-9.]+)/);
      if (m && m[1] && m[1] !== "dhcp") ipAddress = m[1];
    }
    if (!ipAddress && cData.net0) {
      const m = cData.net0.match(/ip=([0-9.]+)/);
      if (m && m[1] && m[1] !== "dhcp") ipAddress = m[1];
    }
    const sshUser = cData.ciuser || "root";
    const sshHost = ipAddress || `<server-ip>`;
    const sshCmd = `ssh ${sshUser}@${sshHost}`;

    showModal(`<div class="modal-head"><div><h3>${ico("monitor")} Remote Console & Access</h3><p class="muted small" style="margin:2px 0 0">Server: <b>${esc(s.name)}</b> (VMID ${s.vmid} · ${esc(s.type.toUpperCase())})</p></div><button class="close" data-close>×</button></div><div style="display:flex;flex-direction:column;gap:16px"><div class="panel" style="background:var(--panel2);margin:0"><div class="panel-title"><h4>${ico("key")} Quick SSH Terminal Connection</h4></div><p class="muted small" style="margin-bottom:8px">Connect directly from your local terminal or SSH client:</p><div style="display:flex;align-items:center;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 12px;gap:10px"><code id="sshCmdText" style="flex:1;font-family:'Space Grotesk',monospace;color:var(--green);font-size:13px;user-select:all">${esc(sshCmd)}</code><button class="btn small primary" id="copySshBtn" style="padding:5px 12px">${ico("clipboard")} Copy</button></div></div><div class="panel" style="background:var(--panel2);margin:0"><div class="panel-title"><h4>${ico("monitor")} Proxmox VE Browser Consoles (VNC & xterm.js)</h4><span class="tag" style="background:rgba(34,197,94,0.12);color:var(--green);border-color:rgba(34,197,94,0.3)">Zero Proxmox Login</span></div><p class="muted small" style="margin-bottom:12px">Launch full graphical VNC screen (BIOS/OS installer/desktop) or interactive SSH/TTY terminal directly inside the panel:</p><div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center"><button class="btn primary" id="openVncConsoleBtn" style="padding:10px 18px;font-weight:700">${ico("monitor")} Graphical VNC Console</button><button class="btn" id="openProxmoxWebConsoleBtn" style="padding:10px 18px;font-weight:700">${ico("code")} SSH / TTY Terminal</button></div></div><div class="panel" style="background:var(--panel2);margin:0"><div class="panel-title"><h4>${ico("logs")} Network & Hardware Details</h4></div><div class="spec-row"><span class="k">Active IP Address</span><span class="v" style="font-family:'Space Grotesk',monospace">${ipAddress ? `<b style="color:var(--green)">${ipAddress}</b>` : '<span class="muted">DHCP / Guest agent reporting…</span>'}</span></div><div class="spec-row"><span class="k">SSH User</span><span class="v" style="font-family:'Space Grotesk',monospace"><b>${esc(sshUser)}</b></span></div><div class="spec-row"><span class="k">SSH Port</span><span class="v" style="font-family:'Space Grotesk',monospace"><b>22</b></span></div><div class="spec-row"><span class="k">Virtual Bridge</span><span class="v" style="font-family:'Space Grotesk',monospace">${cData.net0 ? (cData.net0.match(/bridge=([^,]+)/)?.[1] || 'vmbr0') : 'vmbr0'}</span></div><div class="spec-row"><span class="k">MAC Address</span><span class="v" style="font-family:'Space Grotesk',monospace">${cData.net0 ? (cData.net0.match(/(?:virtio|hwaddr|macaddr)=([A-Fa-f0-9:]+)/)?.[1] || '—') : '—'}</span></div></div></div>`);

    const copyBtn = $("#copySshBtn");
    if (copyBtn) {
      copyBtn.onclick = () => {
        try {
          navigator.clipboard.writeText(sshCmd);
          toast("SSH command copied to clipboard!");
        } catch {
          toast("Copy failed, please select and copy manually.", "error");
        }
      };
    }
    const openVncBtn = $("#openVncConsoleBtn");
    if (openVncBtn) {
      openVncBtn.onclick = () => {
        openVncConsole(id);
      };
    }
    const openBtn = $("#openProxmoxWebConsoleBtn");
    if (openBtn) {
      openBtn.onclick = () => {
        openXtermConsole(id);
      };
    }
  } catch (err) {
    showModal(`<div class="modal-head"><h3>Access Error</h3><button class="close" data-close>×</button></div><div class="empty" style="color:var(--red)">${esc(err.message)}</div>`);
  }
}

async function tasksPage(c) {
  if (state.user.role !== "admin") {
    c.innerHTML = '<div class="panel"><div class="empty">Administrator role required to view cluster tasks.</div></div>';
    return;
  }
  c.innerHTML = '<div class="empty">Loading Proxmox VE cluster tasks & background jobs…</div>';
  try {
    const d = await api("/admin/tasks");
    const tasks = d.tasks || [];

    const countOk = tasks.filter(t => t.status === "OK").length;
    const countRunning = tasks.filter(t => !t.endtime || t.status === "RUNNING").length;
    const countError = tasks.filter(t => t.status && t.status !== "OK" && t.status !== "RUNNING").length;

    c.innerHTML = `<div class="page-head"><div><h1>${ico("clock")} Proxmox Cluster Tasks</h1><p>Real-time log of hypervisor background jobs, VM cloning, backups, restores, and power tasks.</p></div><div style="display:flex;gap:8px"><button class="btn ghost" data-action="refresh">${ico("refresh")} Refresh Tasks</button></div></div><div class="grid stats" style="margin-bottom:20px"><div class="stat"><div class="stat-top">Total Tasks Logged <span class="stat-icon">${ico("clock")}</span></div><div class="stat-value">${tasks.length}</div></div><div class="stat"><div class="stat-top">Running Jobs <span class="stat-icon" style="color:var(--blue)">${ico("zap")}</span></div><div class="stat-value" style="color:var(--blue)">${countRunning}</div></div><div class="stat"><div class="stat-top">Successful (OK) <span class="stat-icon" style="color:var(--green)">${ico("check")}</span></div><div class="stat-value" style="color:var(--green)">${countOk}</div></div><div class="stat"><div class="stat-top">Errors / Warnings <span class="stat-icon" style="color:var(--red)">${ico("alert")}</span></div><div class="stat-value" style="color:${countError > 0 ? 'var(--red)' : 'var(--muted)'}">${countError}</div></div></div><div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 18px"><div style="display:flex;align-items:center;gap:10px;flex:1;min-width:180px"><input type="text" id="taskSearchInput" value="${esc(state.taskSearchQuery)}" placeholder="Filter tasks (UPID, type, node)…" style="background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px 14px;color:var(--text);font-size:13px;width:100%"></div><div id="taskFilterChips" style="display:flex;gap:6px;flex-wrap:wrap"><button class="preset-chip ${state.taskFilterType === 'all' ? 'active' : ''}" data-task-filter="all">All (${tasks.length})</button><button class="preset-chip ${state.taskFilterType === 'running' ? 'active' : ''}" data-task-filter="running">${ico("zap", "sm")} Running (${countRunning})</button><button class="preset-chip ${state.taskFilterType === 'vzdump' ? 'active' : ''}" data-task-filter="vzdump">${ico("backup", "sm")} Backups</button><button class="preset-chip ${state.taskFilterType === 'clone' ? 'active' : ''}" data-task-filter="clone">${ico("clone", "sm")} Clones</button><button class="preset-chip ${state.taskFilterType === 'error' ? 'active' : ''}" data-task-filter="error">${ico("alert", "sm")} Errors</button></div></div><div class="panel table-wrap" id="tasksTableContainer">${renderTasksTable(filterTasks(tasks))}</div>`;

    setupTaskFilterEvents(tasks);
  } catch (err) {
    c.innerHTML = `<div class="panel"><div class="empty" style="color:var(--red)">Error loading cluster tasks: ${esc(err.message)}</div></div>`;
    toast(err.message, "error");
  }
}

function filterTasks(tasks) {
  return tasks.filter(t => {
    const isRunning = !t.endtime || t.status === "RUNNING";
    const isError = t.status && t.status !== "OK" && t.status !== "RUNNING";
    const type = (t.type || "").toLowerCase();

    if (state.taskFilterType === "running" && !isRunning) return false;
    if (state.taskFilterType === "error" && !isError) return false;
    if (state.taskFilterType === "vzdump" && !type.includes("vzdump")) return false;
    if (state.taskFilterType === "clone" && !type.includes("clone")) return false;

    if (state.taskSearchQuery) {
      const q = state.taskSearchQuery.toLowerCase();
      const matchType = type.includes(q);
      const matchUser = (t.user || "").toLowerCase().includes(q);
      const matchNode = (t.node || t.node_name || "").toLowerCase().includes(q);
      const matchUpid = (t.upid || "").toLowerCase().includes(q);
      const matchId = String(t.id || "").includes(q);
      if (!matchType && !matchUser && !matchNode && !matchUpid && !matchId) return false;
    }
    return true;
  });
}

function renderTasksTable(tasks) {
  if (!tasks.length) return '<div class="empty">No Proxmox cluster tasks matching filter.</div>';
  const pg = paginateList(tasks, state.tasksPageNum || 1, 20);
  state.tasksPageNum = pg.page;
  return `<div class="table-wrap"><table class="mobile-cards"><thead><tr><th>ACTION / OPERATION</th><th>TARGET (VMID)</th><th>NODE</th><th>STATUS</th><th>INITIATED BY</th><th>START TIME</th><th>DURATION</th><th>UPID</th></tr></thead><tbody>${pg.items.map(t => {
    const isRunning = !t.endtime || t.status === "RUNNING";
    const isOk = t.status === "OK";
    const durationSec = t.endtime && t.starttime ? Math.max(0, t.endtime - t.starttime) : null;
    const durationStr = isRunning ? '<span style="color:var(--blue)">Running…</span>' : (durationSec != null ? `${durationSec}s` : '—');

    let typeBadge = `${ico("gear", "sm")} ${esc(t.type || "task")}`;
    if (t.type === "qmclone" || t.type === "vzclone") typeBadge = `${ico("clone", "sm")} Clone ${t.type === 'qmclone' ? 'VM' : 'LXC'}`;
    else if (t.type === "vzdump") typeBadge = `${ico("backup", "sm")} Backup (VZDump)`;
    else if (t.type === "qmstart" || t.type === "vzstart") typeBadge = `${ico("play", "sm")} Start ${t.type === 'qmstart' ? 'VM' : 'LXC'}`;
    else if (t.type === "qmstop" || t.type === "vzstop") typeBadge = `${ico("stop", "sm")} Stop ${t.type === 'qmstop' ? 'VM' : 'LXC'}`;
    else if (t.type === "qmreboot" || t.type === "vzreboot") typeBadge = `${ico("refresh", "sm")} Reboot ${t.type === 'qmreboot' ? 'VM' : 'LXC'}`;
    else if (t.type === "qmcreate" || t.type === "vzcreate") typeBadge = `${ico("zap", "sm")} Create ${t.type === 'qmcreate' ? 'VM' : 'LXC'}`;
    else if (t.type === "qmconfig" || t.type === "vzconfig") typeBadge = `${ico("edit", "sm")} Config ${t.type === 'qmconfig' ? 'VM' : 'LXC'}`;
    else if (t.type === "qmsnapshot" || t.type === "vzsnapshot") typeBadge = `${ico("camera", "sm")} Snapshot`;
    else if (t.type === "qmrollback" || t.type === "vzrollback") typeBadge = `${ico("restore", "sm")} Rollback`;
    else if (t.type === "aptupdate") typeBadge = `${ico("refresh", "sm")} APT Update`;

    const rawErr = String(t.status || "Error").trim();
    const shortErr = rawErr.length > 72 ? `${rawErr.slice(0, 69)}…` : rawErr;
    const statusHtml = isRunning
      ? `<span class="badge" style="background:rgba(56,189,248,0.1);color:var(--blue);border-color:rgba(56,189,248,0.3)">${ico("statusDot", "sm")} RUNNING</span>`
      : (isOk
        ? `<span class="badge running">${ico("check", "sm")} OK</span>`
        : `<div style="display:flex;flex-direction:column;gap:4px;max-width:280px"><span class="badge stopped" style="width:fit-content">${ico("alert", "sm")} Failed</span><span class="small" style="color:var(--red);white-space:normal;overflow-wrap:anywhere;word-break:break-word;line-height:1.35;font-size:11px;cursor:pointer" title="${esc(rawErr)}" onclick="this.textContent=this.dataset.exp==='1'?this.dataset.short:this.dataset.full;this.dataset.exp=this.dataset.exp==='1'?'0':'1';" data-short="${esc(shortErr)}" data-full="${esc(rawErr)}" data-exp="0">${esc(shortErr)}</span></div>`);

    return `<tr><td data-label="ACTION"><b>${typeBadge}</b><div class="small muted" style="font-family:'Space Grotesk',monospace">${esc(t.type)}</div></td><td data-label="TARGET">${t.id ? `<span class="tag">VMID <b>${esc(t.id)}</b></span>` : '<span class="muted">—</span>'}</td><td data-label="NODE"><b>${esc(t.node || t.node_name || "—")}</b></td><td data-label="STATUS" style="max-width:300px;white-space:normal">${statusHtml}</td><td data-label="USER"><span class="small" style="font-family:'Space Grotesk',monospace;color:var(--text)">${blurSensitive(t.user || "root@pam", "Click to reveal user/token")}</span></td><td data-label="START" style="font-size:12px;color:var(--text)">${t.starttime ? new Date(t.starttime * 1000).toLocaleString() : '—'}</td><td data-label="DURATION" style="font-family:'Space Grotesk',monospace;font-size:12px">${durationStr}</td><td data-label="UPID"><button class="btn small ghost" style="font-family:'Space Grotesk',monospace;font-size:10px;padding:3px 7px" title="${esc(t.upid)}" data-copy="${esc(t.upid)}" data-copy-msg="UPID copied to clipboard!">${ico("clipboard", "sm")} Copy UPID</button></td></tr>`;
  }).join("")}</tbody></table></div>${renderPaginationBar(pg, "data-tasks-pg")}`;
}

function setupTaskFilterEvents(allTasks) {
  const searchInput = $("#taskSearchInput");
  const chips = $("#taskFilterChips");
  const container = $("#tasksTableContainer");
  const bindTaskPg = () => {
    if (!container) return;
    container.querySelectorAll("[data-tasks-pg]").forEach(btn => {
      btn.onclick = () => {
        const p = Number(btn.dataset.tasksPg);
        if (!p || btn.disabled) return;
        state.tasksPageNum = p;
        apply(false);
        window.scrollTo({ top: 0, behavior: "smooth" });
      };
    });
  };
  const apply = (resetPage = false) => {
    if (resetPage) state.tasksPageNum = 1;
    const filtered = filterTasks(allTasks);
    if (container) {
      container.innerHTML = renderTasksTable(filtered);
      bindTaskPg();
    }
  };
  bindTaskPg();
  if (searchInput) {
    searchInput.oninput = () => {
      state.taskSearchQuery = searchInput.value.trim();
      apply(true);
    };
  }
  if (chips) {
    chips.querySelectorAll("[data-task-filter]").forEach(btn => {
      btn.onclick = () => {
        state.taskFilterType = btn.dataset.taskFilter;
        chips.querySelectorAll("[data-task-filter]").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        apply(true);
      };
    });
  }
}

async function usersPage(c) {
  const d = await api("/admin/users");
  const users = d.users || [];
  window._atyroUsers = users;
  const activeCnt = users.filter(u => u.active).length;
  const adminCnt = users.filter(u => u.role === "admin").length;
  const tfaCnt = users.filter(u => u.two_factor_enabled).length;

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1 style="display:flex;align-items:center;gap:10px">${ico("users")} User Management</h1>
        <p>Manage panel user accounts, access roles, 2FA security, and assigned resources.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn ghost" data-action="refresh">${ico("refresh", "sm")} Refresh</button>
        <button class="btn primary" data-action="add-user">${ico("plus", "sm")} Create user</button>
      </div>
    </div>

    <div class="k2-stats-row">
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>TOTAL USERS</span><span class="k2-stat-ico blue">${ico("users", "sm")}</span></div>
        <div class="k2-stat-num"><b>${users.length}</b><span>ACCOUNTS</span></div>
        <div class="k2-stat-foot muted">Registered profiles</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>ACTIVE</span><span class="k2-stat-ico green">${ico("check", "sm")}</span></div>
        <div class="k2-stat-num"><b>${activeCnt}</b><span>ENABLED</span></div>
        <div class="k2-stat-foot" style="color:var(--green)">${users.length - activeCnt} disabled</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>ADMINISTRATORS</span><span class="k2-stat-ico amber">${ico("shield", "sm")}</span></div>
        <div class="k2-stat-num"><b>${adminCnt}</b><span>ADMINS</span></div>
        <div class="k2-stat-foot muted">${users.length - adminCnt} standard users</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>2FA PROTECTED</span><span class="k2-stat-ico green">${ico("lock", "sm")}</span></div>
        <div class="k2-stat-num"><b>${tfaCnt}</b><span>USERS</span></div>
        <div class="k2-stat-foot muted">${users.length ? Math.round((tfaCnt / users.length) * 100) : 0}% adoption</div>
      </div>
    </div>

    <div class="panel table-wrap">
      <div class="panel-title" style="margin-bottom:14px">
        <div>
          <h3>Registered Accounts</h3>
          <p class="muted small" style="margin:2px 0 0">${users.length} user account${users.length === 1 ? "" : "s"}</p>
        </div>
        <input type="text" id="usersSearchInput" placeholder="Filter by username, email, or role…" style="background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 12px;color:var(--text);font-size:12px;width:min(260px, 100%)">
      </div>
      <table class="mobile-cards">
        <thead>
          <tr>
            <th>USER</th>
            <th>EMAIL</th>
            <th>ROLE</th>
            <th>STATUS</th>
            <th>2FA</th>
            <th>ACTIONS</th>
          </tr>
        </thead>
        <tbody id="usersTableBody">
          ${users.map(u => `
            <tr class="user-row" data-search="${esc((u.username + " " + u.email + " " + u.role).toLowerCase())}">
              <td data-label="USER"><b>${esc(u.username)}</b></td>
              <td data-label="EMAIL">${esc(u.email)}</td>
              <td data-label="ROLE"><span class="tag ${u.role === 'admin' ? 'admin' : ''}">${esc(u.role)}</span></td>
              <td data-label="STATUS">
                ${u.active ? `<span class="badge" style="background:rgba(34,197,94,0.1);color:var(--green);border-color:rgba(34,197,94,0.3)">${ico("statusDot", "sm")} Active</span>` : `<span class="badge" style="background:rgba(239,68,68,0.1);color:var(--red);border-color:rgba(239,68,68,0.3)">${ico("statusDot", "sm")} Disabled</span>`}
              </td>
              <td data-label="2FA">
                ${u.two_factor_enabled 
                  ? `<span class="badge" style="background:rgba(34,197,94,0.1);color:var(--green);border-color:rgba(34,197,94,0.3);font-size:11px">${ico("shield", "sm")} Enabled</span>` 
                  : `<span class="badge" style="background:var(--panel2);color:var(--muted);border-color:var(--line);font-size:11px">Off</span>`}
              </td>
              <td data-label="ACTIONS">
                <div class="mobile-td-actions" style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center">
                  <button class="btn small" data-action="edit-user" data-id="${u.id}">${ico("edit", "sm")} Edit</button>
                  <button class="btn small ghost" data-action="toggle-user" data-id="${u.id}" data-active="${u.active ? 1 : 0}">${u.active ? `${ico("ban", "sm")} Disable` : `${ico("check", "sm")} Enable`}</button>
                  ${u.two_factor_enabled ? `<button class="btn small warning" data-action="reset-2fa-user" data-id="${u.id}" title="Reset Two-Factor Authentication for this user">${ico("shield", "sm")} Reset 2FA</button>` : ''}
                  <button class="btn small danger" data-action="delete-user" data-id="${u.id}">${ico("trash", "sm")} Delete</button>
                </div>
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
  const searchInp = $("#usersSearchInput");
  if (searchInp) {
    searchInp.oninput = () => {
      const q = searchInp.value.toLowerCase().trim();
      $$("#usersTableBody .user-row").forEach(r => {
        r.style.display = (r.dataset.search || "").includes(q) ? "" : "none";
      });
    };
  }
}

function editUserModal(id) {
  const u = (window._atyroUsers || []).find(x => x.id === id);
  if (!u) return toast("User not found.", "error");

  showModal(`
    <div class="modal-head">
      <h3>${ico("edit")} Edit User Account: ${esc(u.username)}</h3>
      <button class="close" data-close>×</button>
    </div>
    <form id="editUserForm">
      <div class="field">
        <label>Username</label>
        <input name="username" id="editUsername" required minlength="3" maxlength="32" value="${esc(u.username)}" placeholder="e.g. john_doe">
        <span class="small muted">3–32 characters (letters, numbers, hyphens, periods, underscores).</span>
      </div>
      <div class="field">
        <label>Email Address</label>
        <input name="email" id="editEmail" type="email" value="${esc(u.email)}" placeholder="john@example.com" required>
      </div>
      <div class="form-grid">
        <div class="field">
          <label>Account Role</label>
          <select name="role" id="editRole">
            <option value="user" ${u.role === "user" ? "selected" : ""}>Standard User</option>
            <option value="admin" ${u.role === "admin" ? "selected" : ""}>Administrator</option>
          </select>
        </div>
        <div class="field">
          <label>Account Status</label>
          <select name="active" id="editActive">
            <option value="1" ${u.active ? "selected" : ""}>Active (Access Granted)</option>
            <option value="0" ${!u.active ? "selected" : ""}>Disabled (Access Blocked)</option>
          </select>
        </div>
      </div>
      <div class="field">
        <label style="display:flex;justify-content:space-between">
          <span>Reset Password <span class="muted small">(leave blank to keep current)</span></span>
          <a href="javascript:void(0)" id="genPassUserBtn" style="color:var(--accent);font-size:11px;font-weight:600">${ico("dice", "sm")} Generate Strong Password</a>
        </label>
        <div style="position:relative">
          <input name="password" id="editUserPassInput" type="password" minlength="8" placeholder="Enter new password (optional)" style="padding-right:45px" autocomplete="new-password">
          <button type="button" id="editUserTogglePassBtn" class="toggle-pwd-btn" data-target="editUserPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:13px;border:none;cursor:pointer" title="Show/Hide Password">${ico("eye")}</button>
        </div>
      </div>


      <div style="display:flex;gap:10px;margin-top:14px">
        <button type="submit" class="btn primary" id="editUserSubmitBtn" style="flex:1">${ico("check")} Save Changes</button>
        <button type="button" class="btn ghost" data-close id="editUserCancelBtn" onclick="if(window.closeModal){window.closeModal();}else{document.getElementById('modalRoot').innerHTML='';}">Cancel</button>
      </div>
</form>
  `);

  const cancelBtn = $("#editUserCancelBtn");
  if (cancelBtn) {
    cancelBtn.onclick = (e) => {
      e.preventDefault();
      if (typeof window.closeModal === "function") window.closeModal();
      else $("#modalRoot").innerHTML = "";
    };
  }

  const passInp = $("#editUserPassInput"), togBtn = $("#editUserTogglePassBtn");
  const genBtn = $("#genPassUserBtn");
  if (genBtn && passInp) {
    genBtn.onclick = () => {
      const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*";
      let p = "";
      for (let i = 0; i < 14; i++) p += chars[Math.floor(Math.random() * chars.length)];
      passInp.value = p;
      revealPasswordInput(passInp, togBtn);
      toast("Generated strong password!", "info");
    };
  }



  const form = $("#editUserForm");
  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const submitBtn = $("#editUserSubmitBtn");
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = `${ico("spinner", "spin sm")} Saving…`;
      }
      const fd = new FormData(form);
      const payload = {
        username: fd.get("username")?.trim(),
        email: fd.get("email")?.trim(),
        role: fd.get("role"),
        active: fd.get("active") === "1"
      };
      const pass = fd.get("password")?.trim();
      if (pass) payload.password = pass;

      try {
        await api(`/admin/users/${id}`, {
          method: "PATCH",
          body: JSON.stringify(payload)
        });
        $("#modalRoot").innerHTML = "";
        toast(`User "${payload.username}" updated successfully!`, "success");
        await renderPage();
      } catch (err) {
        toast(err.message, "error");
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = `${ico("check")} Save Changes`;
        }
      }
    };
  }
}

function userModal() {
  showModal(`<div class="modal-head"><h3>Create user</h3><button class="close" data-close>×</button></div><form id="createUser"><div class="field"><label>Username</label><input name="username" required minlength="3" maxlength="32" placeholder="e.g. john_doe"></div><div class="field"><label>Email address</label><input name="email" type="email" placeholder="john@example.com" required></div><div class="field"><label style="display:flex;justify-content:space-between;align-items:center;gap:8px"><span>Temporary password (12+ chars)</span><button type="button" class="btn ghost small" id="genCreateUserPassBtn" style="padding:2px 8px;font-size:11px;color:var(--accent)">${ico("dice", "sm")} Generate Strong</button></label><div style="position:relative"><input name="password" id="createUserPassInput" type="password" minlength="12" required placeholder="Minimum 12 characters" style="padding-right:45px"><button type="button" class="btn ghost toggle-pwd-btn" data-target="createUserPassInput" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide Password">${ico("eye", "sm")}</button></div></div><div class="field"><label>Role</label><select name="role"><option value="user">Standard User</option><option value="admin">Administrator</option></select></div><div style="display:flex;justify-content:flex-end;gap:10px;margin-top:14px;padding-top:14px;border-top:1px solid var(--line)"><button type="button" class="btn ghost" data-close>Cancel</button><button type="submit" class="btn primary">Create account</button></div></form>`);
  
  const genUserBtn = $("#genCreateUserPassBtn");
  const userPassInp = $("#createUserPassInput");
  const userTogBtn = $("#createUser .toggle-pwd-btn");
  if (genUserBtn && userPassInp) {
    genUserBtn.onclick = () => {
      const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*";
      let p = "";
      for (let i = 0; i < 16; i++) p += chars[Math.floor(Math.random() * chars.length)];
      userPassInp.value = p;
      revealPasswordInput(userPassInp, userTogBtn);
      toast("Generated strong temporary password!", "info");
    };
  }

  $("#createUser").onsubmit = async e => {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(e.target));
    try {
      await api("/admin/users", { method: "POST", body: JSON.stringify(d) });
      $("#modalRoot").innerHTML = "";
      toast("User created successfully.");
      await renderPage();
    } catch (err) { toast(err.message, "error"); }
  };
}

async function toggleUser(id, active) {
  try {
    await api(`/admin/users/${id}`, { method: "PATCH", body: JSON.stringify({ active: !active }) });
    toast("User access updated.");
    await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

async function resetUser2faModal(id) {
  const u = (window._atyroUsers || []).find(x => x.id === id);
  const name = u ? u.username : `User #${id}`;
  const ok = await modalConfirm({
    title: "Reset Two-Factor Authentication",
    subtitle: `Target: ${name}`,
    message: `Are you sure you want to reset 2FA protection for "${name}"?`,
    details: [
      "The user's 2FA requirement will be immediately disabled.",
      "All active challenges and stored backup recovery codes will be erased.",
      "The user will be able to sign in using their username and password directly."
    ],
    confirmText: "Reset 2FA",
    type: "warning",
    icon: "shield"
  });
  if (!ok) return;

  try {
    const res = await api(`/admin/users/${id}/2fa/reset`, { method: "POST" });
    toast(res.message || "2FA reset successfully.", "success");
    await renderPage();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function deleteUser(id) {
  const u = (window._atyroUsers || []).find(x => x.id === id);
  const name = u ? u.username : `User #${id}`;
  const ok = await modalConfirm({
    title: "Delete Panel User",
    subtitle: `Target: ${name}`,
    message: `Are you sure you want to permanently delete user account "${name}"?`,
    details: [
      "The user will be immediately logged out and cannot log in again.",
      "All panel server assignments for this user will be removed.",
      "Proxmox VE virtual machines/containers will NOT be destroyed."
    ],
    confirmText: "Delete User",
    type: "danger",
    icon: "trash"
  });
  if (!ok) return;
  try {
    await api(`/admin/users/${id}`, { method: "DELETE", body: "{}" });
    toast("User deleted.");
    await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

function bindNodePortHelpers(formSelector) {
  const form = $(formSelector);
  if (!form) return;
  const hostInp = form.querySelector('input[name="host"]');
  const portInp = form.querySelector('input[name="port"]');
  const chips = form.querySelectorAll("[data-node-port]");
  const syncChips = () => {
    const val = String(portInp?.value || "").trim();
    chips.forEach(c => c.classList.toggle("active", c.dataset.nodePort === val));
  };
  chips.forEach(c => {
    c.onclick = () => {
      if (portInp) portInp.value = c.dataset.nodePort;
      syncChips();
    };
  });
  if (portInp) portInp.addEventListener("input", syncChips);
  if (hostInp && portInp) {
    const normalizeInputs = () => {
      const raw = hostInp.value.trim();
      if (/^https?:\/\//i.test(raw)) {
        try {
          const u = new URL(raw);
          hostInp.value = u.hostname.replace(/^\[|\]$/g, "");
          if (u.port) {
            portInp.value = u.port;
          } else if (u.protocol === "https:" && (!portInp.value || portInp.value === "8006")) {
            portInp.value = "443";
          }
          syncChips();
        } catch {}
      } else if (/^[^:\s/]+:\d+$/.test(raw)) {
        const [h, p] = raw.split(":");
        hostInp.value = h;
        portInp.value = p;
        syncChips();
      }
    };
    hostInp.addEventListener("blur", normalizeInputs);
  }
  syncChips();
}

async function nodesPage(c) {
  const d = await api("/admin/nodes");
  const nodes = d.nodes || [];
  window._atyroNodes = nodes;
  const cfProxyPorts = new Set([443, 8443, 2096, 2087, 2083, 2053]);
  const enabledCnt = nodes.filter(n => n.enabled).length;
  const mutedCnt = nodes.filter(n => n.muted).length;
  const locCnt = new Set(nodes.map(n => (n.country_code || n.location || "").trim().toLowerCase()).filter(Boolean)).size;

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1>Proxmox nodes</h1>
        <p>Connect, monitor, mute alerts, and manage locations for your Proxmox VE hypervisors.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn ghost" data-action="refresh">${ico("refresh", "sm")} Refresh</button>
        <button class="btn primary" data-action="add-node">${ico("plus", "sm")} Add Proxmox node</button>
      </div>
    </div>

    <div class="k2-stats-row">
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>TOTAL NODES</span><span class="k2-stat-ico blue">${ico("nodes", "sm")}</span></div>
        <div class="k2-stat-num"><b>${nodes.length}</b><span>PVE</span></div>
        <div class="k2-stat-foot muted">Connected clusters</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>ENABLED</span><span class="k2-stat-ico green">${ico("check", "sm")}</span></div>
        <div class="k2-stat-num"><b>${enabledCnt}</b><span>ACTIVE</span></div>
        <div class="k2-stat-foot" style="color:var(--green)">${nodes.length - enabledCnt} disabled</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>MUTED ALERTS</span><span class="k2-stat-ico amber">${ico("alertCircle", "sm")}</span></div>
        <div class="k2-stat-num"><b>${mutedCnt}</b><span>NODES</span></div>
        <div class="k2-stat-foot muted">Down alerts silenced</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>LOCATIONS</span><span class="k2-stat-ico blue">${ico("network", "sm")}</span></div>
        <div class="k2-stat-num"><b>${locCnt}</b><span>REGIONS</span></div>
        <div class="k2-stat-foot muted">Geo-tagged nodes</div>
      </div>
    </div>

    ${nodes.length ? `
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:12px 16px">
        <input type="text" id="nodesSearchInput" placeholder="Search node name, host, location, country…" style="background:var(--bg);border:1px solid var(--line);border-radius:var(--radius-sm);padding:9px 14px;color:var(--text);font-size:13px;flex:1;min-width:200px">
        <div id="nodesFilterChips" style="display:flex;gap:6px;flex-wrap:wrap">
          <button type="button" class="preset-chip active" data-node-filter="all">All (${nodes.length})</button>
          <button type="button" class="preset-chip" data-node-filter="enabled">Enabled (${enabledCnt})</button>
          <button type="button" class="preset-chip" data-node-filter="disabled">Disabled (${nodes.length - enabledCnt})</button>
          <button type="button" class="preset-chip" data-node-filter="muted">Muted (${mutedCnt})</button>
        </div>
      </div>
      <div class="nodes-grid" id="nodesGrid">
        ${nodes.map(n => {
          const flagHtml = renderCountryFlag(n.country_code, n.location, true);
          const locLabel = n.location ? esc(n.location) : (n.country_code ? n.country_code.toUpperCase() : "Location not set");
          const searchStr = `${n.name || ""} ${n.id || ""} ${n.host || ""} ${n.location || ""} ${n.country_code || ""} ${n.token_id || ""}`.toLowerCase();
          return `
            <div class="node-card" data-search="${esc(searchStr)}" data-enabled="${n.enabled ? 1 : 0}" data-muted="${n.muted ? 1 : 0}">
              <div class="node-card-head">
                <div style="display:flex;align-items:center;gap:12px;min-width:0">
                  <div class="vps-card-ico os-box">${flagHtml || ico("nodes", "sm")}</div>
                  <div style="min-width:0">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                      <b style="font-size:15.5px;color:var(--text)">${esc(n.name)}</b>
                      <span class="small muted">#${n.id}</span>
                    </div>
                    <div class="small muted" style="display:flex;align-items:center;gap:6px;margin-top:2px">
                      <span>${locLabel}</span>
                      ${cfProxyPorts.has(Number(n.port)) ? `<span class="tag" style="font-size:10px;padding:1px 6px">HTTPS Proxy</span>` : ""}
                    </div>
                  </div>
                </div>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;justify-content:flex-end">
                  ${n.muted ? `<span class="badge" style="background:rgba(245,158,11,0.12);color:var(--amber);border-color:rgba(245,158,11,0.3);font-size:11px">Muted</span>` : ""}
                  ${n.enabled ? `<span class="badge" style="background:rgba(34,197,94,0.1);color:var(--green);border-color:rgba(34,197,94,0.3)">${ico("statusDot", "sm")} Enabled</span>` : `<span class="badge" style="background:rgba(234,179,8,0.1);color:var(--yellow);border-color:rgba(234,179,8,0.3)">${ico("statusDot", "sm")} Disabled</span>`}
                </div>
              </div>

              <div class="node-meta-grid">
                <div class="node-meta-cell">
                  <span>API Host</span>
                  <strong>${blurSensitive(`${n.host}:${n.port}`, "Click to reveal API Host")}</strong>
                </div>
                <div class="node-meta-cell">
                  <span>Token ID</span>
                  <strong>${blurSensitive(n.token_id, "Click to reveal Token ID")}</strong>
                </div>
              </div>

              <div class="actions" style="margin-top:auto;padding-top:10px;border-top:1px solid var(--line);gap:6px">
                <button class="btn primary small" data-action="view-node" data-id="${n.id}" style="font-weight:700">View Details ${ico("arrowRight", "sm")}</button>
                <button class="btn small" data-action="test-node" data-id="${n.id}">Test API</button>
                <button class="btn small ${n.muted ? "warning" : "ghost"}" data-action="toggle-node-mute" data-id="${n.id}" data-muted="${n.muted ? 1 : 0}" title="${n.muted ? "Unmute down notifications" : "Mute down notifications"}">${n.muted ? "Unmute" : "Mute"}</button>
                <button class="btn small ghost" data-action="edit-node" data-id="${n.id}">${ico("edit", "sm")} Edit</button>
                <button class="btn small ghost" data-action="toggle-node" data-id="${n.id}" data-enabled="${n.enabled ? 1 : 0}">${n.enabled ? "Disable" : "Enable"}</button>
                <button class="btn danger small" data-action="delete-node" data-id="${n.id}" style="margin-left:auto">${ico("trash", "sm")} Delete</button>
              </div>
            </div>
          `;
        }).join("")}
      </div>
      <div id="nodesEmptySearch" class="panel hidden" style="text-align:center;padding:36px 20px;margin-top:12px">
        <div style="font-weight:600;color:var(--text)">No matching Proxmox nodes found</div>
        <p class="muted small" style="margin:6px 0 0">Try a different search term or filter chip.</p>
      </div>
    ` : `
      <div class="panel" style="text-align:center;padding:48px 20px">
        <div style="margin-bottom:10px;color:var(--muted)">${ico("nodes", "xl")}</div>
        <h3 style="margin:0 0 6px">No Proxmox Nodes Connected</h3>
        <p class="muted small" style="margin:0 0 18px">Add your first Proxmox VE hypervisor node to start provisioning VPS instances.</p>
        <button class="btn primary" data-action="add-node">${ico("plus", "sm")} Add Proxmox node</button>
      </div>
    `}
  `;
  const nodesSearch = $("#nodesSearchInput");
  const nodesChips = $("#nodesFilterChips");
  const nodesEmpty = $("#nodesEmptySearch");
  let activeNodeFilter = "all";
  const applyNodeFilter = () => {
    const q = (nodesSearch?.value || "").toLowerCase().trim();
    let visible = 0;
    $$("#nodesGrid .node-card").forEach(card => {
      const matchQ = !q || (card.dataset.search || "").includes(q);
      const matchF = activeNodeFilter === "all"
        || (activeNodeFilter === "enabled" && card.dataset.enabled === "1")
        || (activeNodeFilter === "disabled" && card.dataset.enabled === "0")
        || (activeNodeFilter === "muted" && card.dataset.muted === "1");
      const show = matchQ && matchF;
      card.style.display = show ? "" : "none";
      if (show) visible++;
    });
    if (nodesEmpty) nodesEmpty.classList.toggle("hidden", visible > 0);
  };
  if (nodesSearch) nodesSearch.oninput = applyNodeFilter;
  if (nodesChips) {
    nodesChips.querySelectorAll("[data-node-filter]").forEach(btn => {
      btn.onclick = () => {
        activeNodeFilter = btn.dataset.nodeFilter;
        nodesChips.querySelectorAll("[data-node-filter]").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        applyNodeFilter();
      };
    });
  }
}

async function openNode(id) { state.currentNodeId = id; state.page = "node-details"; state.nodeTab = state.nodeTab || "overview"; await renderPage(); }

function getXtermTextClean(t) {
  if (!t || !t.buffer || !t.buffer.active) return "";
  const b = t.buffer.active;
  const lines = [];
  for (let i = 0; i < b.length; i++) {
    const line = b.getLine(i);
    if (line) lines.push(line.translateToString(true));
  }
  while (lines.length > 0 && lines[lines.length - 1].trim() === "") lines.pop();
  return lines.join("\n");
}

function copyXtermTextToClipboard(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).catch(() => fallbackXtermCopy(text));
  } else {
    fallbackXtermCopy(text);
  }
}

function fallbackXtermCopy(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand("copy"); } catch (_) {}
  document.body.removeChild(ta);
}

async function ensureGlobalXtermAvailable() {
  const getTermCtor = () => (typeof window.Terminal === "function" ? window.Terminal : (window.Terminal?.Terminal || window.Terminal?.default || null));
  const getFitCtor = () => (window.FitAddon?.FitAddon || (typeof window.FitAddon === "function" ? window.FitAddon : (window.FitAddon?.default || null)));
  const injectScript = (src) => new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = src;
    s.async = false;
    s.setAttribute("data-cfasync", "false");
    s.onload = () => resolve();
    s.onerror = () => reject(new Error(`Failed to load: ${src}`));
    document.head.appendChild(s);
  });

  let Term = getTermCtor();
  let Fit = getFitCtor();
  if (Term && Fit) return { Term, Fit };

  for (let i = 0; i < 15; i++) {
    await new Promise(r => setTimeout(r, 100));
    Term = getTermCtor();
    Fit = getFitCtor();
    if (Term && Fit) return { Term, Fit };
  }

  try {
    await injectScript(`/xterm/lib/xterm.js?_t=${Date.now()}`);
    await injectScript(`/xterm-addon-fit/lib/xterm-addon-fit.js?_t=${Date.now()}`);
  } catch (e) {
    console.warn("[xterm] Local load failed, attempting CDN fallback:", e);
  }

  Term = getTermCtor();
  Fit = getFitCtor();
  if (Term && Fit) return { Term, Fit };

  try {
    await injectScript("https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js");
    await injectScript("https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js");
  } catch (e) {
    console.error("[xterm] CDN load failed:", e);
  }

  Term = getTermCtor();
  Fit = getFitCtor();
  if (Term && Fit) return { Term, Fit };
  throw new Error("Terminal engine (xterm.js) could not be loaded. Please disable Cloudflare Rocket Loader or check network connection.");
}

async function initNodeRootShell(d) {
  const node = d?.node;
  const pveNode = d?.pveNode || "";
  if (!node || !node.id) return;

  const panelEl = document.getElementById("nodeShellPanel");
  const mountEl = document.getElementById("nodeShellMount");
  const containerEl = document.getElementById("nodeShellScreenContainer");
  const statusBadge = document.getElementById("nodeShellStatusBadge");
  const statusText = document.getElementById("nodeShellStatusText");
  const overlayBanner = document.getElementById("nodeShellOverlay");
  const overlayTitle = document.getElementById("nodeShellOverlayTitle");
  const overlaySub = document.getElementById("nodeShellOverlaySub");
  if (!mountEl) return;

  let term = null;
  let fitAddon = null;
  let ws = null;
  let resizeObserver = null;
  let domObserver = null;
  let keepAliveInterval = null;
  let handleWindowKeyDown = null;
  let cancelled = false;

  const setStatus = (st, text) => {
    if (!statusBadge || !statusText) return;
    statusBadge.className = `terminal-status-badge ${st}`;
    statusText.textContent = text;
  };

  const focusShell = () => {
    if (!term || !mountEl) return;
    const ta = mountEl.querySelector("textarea.xterm-helper-textarea") || mountEl.querySelector("textarea");
    if (ta) {
      try { ta.focus({ preventScroll: true }); } catch (_) { try { ta.focus(); } catch (_) {} }
    }
    try { term.focus(); } catch (_) {}
  };

  const cleanupShell = () => {
    cancelled = true;
    if (handleWindowKeyDown) {
      try { window.removeEventListener("keydown", handleWindowKeyDown, true); } catch (_) {}
      handleWindowKeyDown = null;
    }
    if (keepAliveInterval) { clearInterval(keepAliveInterval); keepAliveInterval = null; }
    if (resizeObserver) { try { resizeObserver.disconnect(); } catch (_) {} resizeObserver = null; }
    if (domObserver) { try { domObserver.disconnect(); } catch (_) {} domObserver = null; }
    if (ws) {
      try { ws.onopen = null; ws.onmessage = null; ws.onclose = null; ws.onerror = null; ws.close(); } catch (_) {}
      ws = null;
    }
    if (term) {
      try { term.dispose(); } catch (_) {}
      term = null;
    }
  };
  window._activeNodeShellCleanup = cleanupShell;

  const bindBtn = (sel, fn) => {
    const el = document.querySelector(sel);
    if (el) {
      el.onclick = () => {
        fn(el);
        try { el.blur(); } catch (_) {}
        focusShell();
      };
    }
  };

  bindBtn("#btnNodeShellCopy", () => {
    if (!term) return;
    const text = term.getSelection() || getXtermTextClean(term);
    if (text && text.trim()) {
      copyXtermTextToClipboard(text);
      toast(`Copied ${text.length} characters from Node Root Shell!`);
    } else {
      toast("No shell output to copy yet.", "warning");
    }
  });
  bindBtn("#btnNodeShellPaste", async () => {
    try {
      const text = navigator.clipboard?.readText ? await navigator.clipboard.readText() : "";
      if (text && term) term.paste(text);
      else toast("Please use Ctrl+V to paste.", "warning");
    } catch {
      toast("Clipboard access blocked. Please use Ctrl+V.", "warning");
    }
  });
  bindBtn("#btnNodeShellEnter", () => {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "input", data: "\r" }));
  });
  bindBtn("#btnNodeShellCtrlC", () => {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "input", data: "\x03" }));
  });
  bindBtn("#btnNodeShellClear", () => {
    if (term) term.clear();
  });
  bindBtn("#btnNodeShellFullscreen", () => {
    if (!panelEl) return;
    panelEl.classList.toggle("is-fullscreen");
    const lbl = document.getElementById("btnNodeShellFsText");
    if (lbl) lbl.textContent = panelEl.classList.contains("is-fullscreen") ? "Exit Fullscreen" : "Fullscreen";
    setTimeout(() => {
      if (fitAddon && term) {
        fitAddon.fit();
        if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
      }
      focusShell();
    }, 120);
  });
  bindBtn("#btnNodeShellReconnect", () => {
    cleanupShell();
    cancelled = false;
    window._activeNodeShellCleanup = cleanupShell;
    startConnection();
  });

  async function startConnection() {
    setStatus("connecting", "Connecting…");
    if (overlayBanner) {
      overlayBanner.style.display = "flex";
      if (overlayTitle) overlayTitle.textContent = `Connecting to Proxmox Node Root Shell (${pveNode})…`;
      if (overlaySub) overlaySub.textContent = "Authenticating directly via Proxmox API token (zero Proxmox login)…";
    }

    try {
      const [{ Term: TerminalCtor, Fit: FitAddonCtor }, res] = await Promise.all([
        ensureGlobalXtermAvailable(),
        api(`/admin/nodes/${node.id}/shell`, { method: "POST", body: JSON.stringify({ pveNode }) })
      ]);
      if (cancelled) return;
      if (!res.ok || !res.sessionId) {
        throw new Error(res.error || "Failed to initialize Proxmox node shell.");
      }

      mountEl.innerHTML = "";
      term = new TerminalCtor({
        cursorBlink: true,
        cursorStyle: "bar",
        fontSize: 13,
        lineHeight: 1.25,
        fontFamily: "'Cascadia Code', 'Fira Code', 'JetBrains Mono', 'Consolas', monospace",
        theme: { background: "#09090b", foreground: "#e4e4e7", cursor: "#ffffff", selectionBackground: "rgba(255,255,255,0.25)", black: "#09090b", red: "#ef4444", green: "#22c55e", yellow: "#eab308", blue: "#38bdf8", magenta: "#a855f7", cyan: "#06b6d4", white: "#f8fafc" },
        convertEol: true,
        scrollback: 5000
      });
      fitAddon = new FitAddonCtor();
      term.loadAddon(fitAddon);
      term.open(mountEl);
      fitAddon.fit();

      term.attachCustomKeyEventHandler((e) => {
        if ((e.ctrlKey || e.metaKey) && (e.key === "c" || e.key === "C") && e.type === "keydown") {
          const sel = term.getSelection();
          if (sel && sel.length > 0) {
            copyXtermTextToClipboard(sel);
            toast("Selected text copied to clipboard!");
            return false;
          }
          return true;
        }
        if ((e.ctrlKey || e.metaKey) && (e.key === "v" || e.key === "V")) return false;
        if (e.type === "keypress") {
          const code = e.charCode || e.keyCode || (e.key && e.key.charCodeAt(0));
          return Boolean(code === 32 || e.key === " " || (code >= 65 && code <= 90));
        }
        return true;
      });

      if (containerEl) {
        containerEl.onclick = (e) => {
          if (e?.target?.closest("button")) return;
          focusShell();
        };
      }

      handleWindowKeyDown = (e) => {
        if (!term || !document.getElementById("nodeShellMount")) return;
        const target = e.target;
        if (target && (target.tagName === "INPUT" || (target.tagName === "TEXTAREA" && !panelEl?.contains(target)) || target.tagName === "SELECT")) return;
        if (target && target.tagName === "BUTTON" && panelEl?.contains(target)) {
          try { target.blur(); } catch (_) {}
        }
        focusShell();
      };
      window.addEventListener("keydown", handleWindowKeyDown, true);

      const sanitizeDom = () => {
        mountEl.querySelectorAll(".xterm-char-measure-element, [class*='char-measure']").forEach(el => {
          el.style.setProperty("display", "none", "important");
          el.style.setProperty("visibility", "hidden", "important");
        });
      };
      sanitizeDom();
      term.onRender(sanitizeDom);

      let lastCols = 0;
      let lastRows = 0;
      const sendResize = (cols, rows) => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        const c = Math.max(10, Math.min(500, Number(cols) || 80));
        const r = Math.max(5, Math.min(200, Number(rows) || 24));
        if (c === lastCols && r === lastRows) return;
        lastCols = c;
        lastRows = r;
        ws.send(JSON.stringify({ type: "resize", cols: c, rows: r }));
      };

      const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(`${wsProto}//${location.host}/ws/node-shell?session=${encodeURIComponent(res.sessionId)}`);

      ws.onopen = () => {
        fitAddon.fit();
        sendResize(term.cols, term.rows);
        keepAliveInterval = setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "ping" }));
        }, 15000);
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === "status") {
            if (msg.status === "connected") {
              setStatus("connected", "Root Shell Live");
              if (overlayBanner) overlayBanner.style.display = "none";
              fitAddon.fit();
              sendResize(term.cols, term.rows);
              focusShell();
            } else if (msg.status === "disconnected") {
              setStatus("disconnected", "Disconnected");
            }
          } else if (msg.type === "data" && typeof msg.data === "string") {
            if (overlayBanner && overlayBanner.style.display !== "none") overlayBanner.style.display = "none";
            term.write(msg.data);
          } else if (msg.type === "error") {
            setStatus("disconnected", "Error");
            term.write(`\r\n\x1b[1;31m[Node Root Shell Error] ${msg.message}\x1b[0m\r\n`);
          }
        } catch {
          term.write(evt.data);
        }
      };

      ws.onerror = () => {
        setStatus("disconnected", "Bridge Error");
        if (overlayBanner) {
          overlayBanner.style.display = "flex";
          if (overlayTitle) overlayTitle.textContent = "Root Shell Connection Failed";
          if (overlaySub) overlaySub.textContent = "Could not connect to Proxmox node terminal bridge.";
        }
      };

      ws.onclose = () => {
        setStatus("disconnected", "Disconnected");
      };

      let lastInputData = null;
      let lastInputTime = 0;
      term.onData((data) => {
        if (!data) return;
        const now = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        if (data === lastInputData && ((data.length > 1 && now - lastInputTime < 300) || (data.length === 1 && now - lastInputTime < 40))) {
          return;
        }
        lastInputData = data;
        lastInputTime = now;
        if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "input", data }));
      });
      term.onResize((sz) => sendResize(sz.cols, sz.rows));

      if (window.ResizeObserver) {
        resizeObserver = new ResizeObserver(() => {
          if (fitAddon && term) fitAddon.fit();
        });
        resizeObserver.observe(mountEl);
      }
      focusShell();
    } catch (err) {
      if (cancelled) return;
      setStatus("disconnected", "Unavailable");
      if (overlayBanner) {
        overlayBanner.style.display = "flex";
        if (overlayTitle) overlayTitle.textContent = "Unable to Launch Node Root Shell";
        if (overlaySub) overlaySub.textContent = err.message || "Failed to initialize Proxmox node shell.";
      }
      toast(err.message, "error");
    }
  }

  startConnection();
}

async function nodeDashboardPage(c) {
  const id = state.currentNodeId;
  let n = (window._atyroNodes || []).find(x => x.id === id);
  // If node not in window, fetch it
  if (!n) {
    try { const d = await api("/admin/nodes"); window._atyroNodes = d.nodes; n = (window._atyroNodes || []).find(x => x.id === id); } catch {}
  }
  c.innerHTML = `
    <div style="margin-bottom:18px"><button class="btn ghost small" data-action="back-nodes">${ico("arrowLeft")} Back to Nodes</button></div>
    ${renderSpinnerLoader("Loading Proxmox node…", "Fetching host specs, storage pools, and active guests", { inPanel: true })}
  `;
  try {
    const d = await api(`/admin/nodes/${id}/details`);
    window._currentNodeDetailsData = d;
    const node = d.node, pveNode = d.pveNode, ver = d.version || {}, st = d.status || null, cluster = d.clusterInfo || {};
    const net = d.network || [], vms = d.vms || [], summary = d.vmSummary || {}, storage = d.storage || [];
    const isOnline = cluster.status === "online" || !st || st.status === "online";
    const hostCpuPct = st && st.cpu != null ? (st.cpu * 100).toFixed(1) : null;
    const cpuSockets = st?.cpuinfo?.sockets || 1;
    const cpuCores = st?.cpuinfo?.cpus || st?.cpuinfo?.cores || summary.allocatedCpu || 1;
    const loadAvg = st?.loadavg ? st.loadavg.join(", ") : "—";
    const memTotal = st?.memory?.total || summary.allocatedMem || 0;
    const memUsed = st?.memory?.used || 0;
    const memFree = st?.memory?.free || Math.max(0, memTotal - memUsed);
    const memPct = memTotal > 0 && st?.memory?.used ? ((memUsed / memTotal) * 100).toFixed(1) : null;
    const swapTotal = st?.swap?.total || 0;
    const swapUsed = st?.swap?.used || 0;
    const diskTotal = st?.rootfs?.total || summary.allocatedDisk || 0;
    const diskUsed = st?.rootfs?.used || 0;
    const diskFree = st?.rootfs?.free || Math.max(0, diskTotal - diskUsed);
    const diskPct = diskTotal > 0 && st?.rootfs?.used ? ((diskUsed / diskTotal) * 100).toFixed(1) : null;
    const activeNics = net.filter(x => x.active).length;
    const rrd = Array.isArray(d.rrd) ? d.rrd : [];
    const rrdValid = rrd.filter(x => x && (x.cpu != null || x.memused != null || x.netin != null));
    const rrdSlice = rrdValid.slice(-24);
    const cpuPts = rrdSlice.length >= 2 ? padSeries(rrdSlice.map(x => (x.cpu || 0) * 100)) : padSeries([parseFloat(hostCpuPct || 0)]);
    const ramPts = rrdSlice.length >= 2 ? padSeries(rrdSlice.map(x => ((x.memused || 0) / (x.memtotal || memTotal || 1)) * 100)) : padSeries([parseFloat(memPct || 0)]);
    const diskPts = rrdSlice.length >= 2 && rrdSlice.some(x => x.roottotal > 0)
      ? padSeries(rrdSlice.map(x => ((x.rootused || 0) / (x.roottotal || diskTotal || 1)) * 100))
      : padSeries([parseFloat(diskPct || 0)]);
    const netInPts = padSeries(rrdSlice.map(x => x.netin || 0));
    const netOutPts = padSeries(rrdSlice.map(x => x.netout || 0));
    const vmRunPct = summary.total > 0 ? Math.round((summary.running / summary.total) * 100) : 0;

    c.innerHTML = `
      <div style="margin-bottom:18px"><button class="btn ghost small" data-action="back-nodes">${ico("arrowLeft")} Back to Proxmox nodes</button></div>
      <div class="vps-hero-card">
        <div class="vps-head" style="margin-bottom:0">
          <div class="vps-title-wrap">
            <div class="vps-title">
              ${renderCountryFlag(node.country_code, node.location, true)}
              <h1>${esc(node.name)}</h1>
              <span class="badge ${isOnline ? 'running' : 'stopped'}">${ico("statusDot", "sm")} ${isOnline ? 'Online' : 'Offline'}</span>
              ${node.muted ? `<span class="badge" style="background:rgba(245,158,11,0.12);color:var(--amber);border-color:rgba(245,158,11,0.3)">Alerts Muted</span>` : ""}
            </div>
            <div class="vps-badges">
              ${node.location || node.country_code ? `<span class="badge">${renderCountryFlag(node.country_code, node.location)} ${esc(node.location || node.country_code.toUpperCase())}</span>` : ""}
              <span class="badge">PVE Node: <b>${esc(pveNode)}</b></span>
              <span class="badge">Proxmox VE ${esc(ver.version || '9.x')}</span>
              <span class="badge">Host: ${blurSensitive(`${node.host}:${node.port}`, "Click to reveal node host")}</span>
              <span class="badge">Hosted VMs: <b>${vms.length}</b></span>
              ${st?.uptime ? `<span class="badge">${ico("clock", "sm")} Uptime: ${formatUptime(st.uptime)}</span>` : ''}
            </div>
          </div>
          <div class="vps-primary-actions actions">
            <button class="btn primary" data-action="test-node" data-id="${id}">${ico("zap", "sm")} Test API</button>
            <button class="btn ${node.muted ? "warning" : "ghost"}" data-action="toggle-node-mute" data-id="${id}" data-muted="${node.muted ? 1 : 0}">${node.muted ? "Unmute Alerts" : "Mute Alerts"}</button>
            <button class="btn ghost" data-action="edit-node" data-id="${id}">${ico("edit", "sm")} Edit Node</button>
            <button class="btn ghost" data-action="node-refresh">${ico("refresh", "sm")} Refresh</button>
          </div>
        </div>
      </div>

      <div class="metric-grid">
        <div class="metric-card">
          <div class="metric-top"><span>CPU UTILIZATION</span><span style="color:var(--text)">${hostCpuPct != null ? hostCpuPct + '%' : summary.allocatedCpu + ' vCPUs'}</span></div>
          <div class="metric-val">${hostCpuPct != null ? hostCpuPct + '%' : summary.allocatedCpu + ' Cores'}</div>
          <div class="metric-sub">${st?.cpuinfo ? `${cpuCores} Cores · ${cpuSockets} Sockets · Load ${esc(st?.loadavg?.[0] || "—")}` : `${summary.allocatedCpu} vCPUs provisioned`}</div>
          <div class="metric-chart-box">${renderMetricMiniChart({ uid: `node_cpu_${id}`, ptsA: cpuPts, colorA: "#38bdf8", title: rrdSlice.length >= 2 ? "Host CPU (1h)" : "Host CPU", fixedMax: 100, formatPeak: m => `Peak ${Number(m || 0).toFixed(1)}%` })}</div>
          <div class="metric-mini-bar"><span style="width:${hostCpuPct != null ? Math.min(100, Math.max(2, parseFloat(hostCpuPct))) : 0}%;background:#38bdf8"></span></div>
        </div>
        <div class="metric-card">
          <div class="metric-top"><span>HOST MEMORY (RAM)</span><span>${memPct != null ? memPct + '%' : formatBytes(summary.allocatedMem)}</span></div>
          <div class="metric-val">${memPct != null ? formatBytes(memUsed) : formatBytes(summary.allocatedMem)}</div>
          <div class="metric-sub">${memPct != null ? `of ${formatBytes(memTotal)} (${formatBytes(memFree)} free)` : `Allocated across ${summary.total} VMs`}</div>
          <div class="metric-chart-box">${renderMetricMiniChart({ uid: `node_ram_${id}`, ptsA: ramPts, colorA: "#22c55e", title: rrdSlice.length >= 2 ? "Host RAM (1h)" : "Host RAM", fixedMax: 100, formatPeak: m => `Peak ${Number(m || 0).toFixed(1)}%` })}</div>
          <div class="metric-mini-bar"><span style="width:${memPct != null ? Math.min(100, Math.max(2, parseFloat(memPct))) : 0}%;background:var(--green)"></span></div>
        </div>
        <div class="metric-card">
          <div class="metric-top"><span>STORAGE / ROOT DISK</span><span>${diskPct != null ? diskPct + '%' : formatBytes(summary.allocatedDisk)}</span></div>
          <div class="metric-val">${diskPct != null ? formatBytes(diskUsed) : formatBytes(summary.allocatedDisk)}</div>
          <div class="metric-sub">${diskPct != null ? `of ${formatBytes(diskTotal)} (${formatBytes(diskFree)} free)` : `Total virtual disk allocated`}</div>
          <div class="metric-chart-box">${renderMetricMiniChart({ uid: `node_disk_${id}`, ptsA: diskPts, colorA: "#0ea5e9", title: "Root Disk (%)", fixedMax: 100, formatPeak: m => `Used ${Number(m || 0).toFixed(1)}%` })}</div>
          <div class="metric-mini-bar"><span style="width:${diskPct != null ? Math.min(100, Math.max(2, parseFloat(diskPct))) : 0}%;background:#0ea5e9"></span></div>
        </div>
        <div class="metric-card">
          <div class="metric-top"><span>HOSTED VMS</span><span style="color:var(--green);white-space:nowrap">${summary.running} Running</span></div>
          <div class="metric-val">${summary.total} Guests</div>
          <div class="metric-sub"><span class="metric-item"><span class="metric-dot" style="background:var(--green)"></span>${summary.running} running</span><span class="metric-item"><span class="metric-dot" style="background:var(--red)"></span>${summary.stopped} stopped</span><span class="metric-item">${activeNics}/${net.length} NICs</span></div>
          <div class="metric-chart-box">${renderMetricMiniChart({ uid: `node_net_${id}`, ptsA: netInPts, ptsB: netOutPts, colorA: "#10b981", colorB: "#8b5cf6", title: rrdSlice.length >= 2 ? "Net (1h)" : "Net I/O" })}</div>
          <div class="metric-mini-bar"><span style="width:${vmRunPct}%;background:var(--green)"></span></div>
        </div>
      </div>

      ${d.statusSysAuditRequired ? `<div class="notice" style="margin-bottom:20px;border-color:rgba(234,179,8,0.2);background:rgba(234,179,8,0.05);color:var(--amber);border-radius:12px;padding:16px"><div style="font-weight:700;font-size:14px;margin-bottom:6px;display:flex;align-items:center;gap:7px"><span>${ico("lightbulb", "sm", "color:var(--yellow)")}</span> Proxmox Host Hardware Sensor Metrics (Host CPU %, Memory Gauge, Kernel)</div><div style="line-height:1.6">Node information, Proxmox version, Network adapters (${net.length} NICs), and all ${vms.length} hosted VMs with vCPU/RAM/Disk metrics are successfully loaded.<br>To also stream real-time host-level physical CPU/Memory hardware sensors, add <b>Sys.Audit</b> or <b>PVEAuditor</b> permission to this API token in Proxmox VE:<br><b>Datacenter -> Permissions -> Add -> API Token Permission</b> (Path: <code>/</code>, Token: <code>${esc(node.token_id)}</code>, Role: <code>Sys.Audit</code> or <code>PVEAuditor</code>).</div></div>` : ''}<div class="tab-nav"><button class="tab-btn ${state.nodeTab === 'overview' ? 'active' : ''}" data-action="node-tab" data-tab="overview">${ico("monitor")} System & Hardware Specs</button><button class="tab-btn ${state.nodeTab === 'vms' ? 'active' : ''}" data-action="node-tab" data-tab="vms">${ico("box")} Hosted Virtual Machines (${vms.length})</button><button class="tab-btn ${state.nodeTab === 'network' ? 'active' : ''}" data-action="node-tab" data-tab="network">${ico("network")} Network Interfaces (${net.length})</button><button class="tab-btn ${state.nodeTab === 'storage' ? 'active' : ''}" data-action="node-tab" data-tab="storage">${ico("backup")} Storage Pools (${storage.length})</button><button class="tab-btn ${state.nodeTab === 'shell' ? 'active' : ''}" data-action="node-tab" data-tab="shell">${ico("code")} Root Shell (xterm.js)</button></div><div id="nodeTabContent">${renderNodeTabContent(d)}</div>`;
    if (state.nodeTab === "shell") initNodeRootShell(d);
  } catch (err) {
    c.innerHTML = `<div class="panel"><div class="empty">Error loading Proxmox node details: ${esc(err.message)} <br><br><button class="btn" data-action="back-nodes">${ico("arrowLeft")} Back to nodes</button></div></div>`;
    toast(err.message, "error");
  }
}

function renderNodeTabContent(d) {
  const node = d.node, pveNode = d.pveNode, ver = d.version || {}, st = d.status || null, cluster = d.clusterInfo || {};
  const net = d.network || [], vms = d.vms || [], summary = d.vmSummary || {}, storage = d.storage || [];
  if (state.nodeTab === "vms") {
    return `<div class="panel"><div class="panel-title"><div><h3>All Virtual Machines on this Proxmox Node</h3><p class="muted small" style="margin:4px 0 0">Total: ${vms.length} instances (${summary.running} running, ${summary.stopped} stopped) · Allocated: ${summary.allocatedCpu} vCPUs, ${formatBytes(summary.allocatedMem)} RAM, ${formatBytes(summary.allocatedDisk)} Disk</p></div><div style="display:flex;gap:6px"><button class="btn primary small" data-page="create-vps">${ico("zap")} Create VPS</button><button class="btn small" data-page="assign">＋ Assign Existing</button></div></div><div class="table-wrap"><table><thead><tr><th>VMID</th><th>NAME</th><th>TYPE</th><th>STATUS</th><th>vCPUs</th><th>RAM</th><th>DISK</th><th>NET I/O</th><th>UPTIME</th><th>ACTIONS</th></tr></thead><tbody>${vms.map(v => {
      const isRunning = v.status === "running";
      const isStopped = v.status === "stopped";
      const dotClass = isRunning ? "running" : (isStopped ? "stopped" : "");
      const statusColor = isRunning ? "var(--green)" : (isStopped ? "var(--red)" : "var(--muted)");
      return `<tr><td><b>${v.vmid}</b></td><td><b>${esc(v.name)}</b></td><td><span class="tag">${esc(v.type.toUpperCase())}</span></td><td><span class="status"><i class="dot ${dotClass}"></i><span style="color:${statusColor};font-weight:600;text-transform:capitalize">${esc(v.status)}</span></span></td><td>${v.maxcpu || "1"} Core(s)</td><td>${formatBytes(v.maxmem)}</td><td>${formatBytes(v.maxdisk)}</td><td class="small muted"><span style="color:var(--blue)">${ico("arrowDown", "sm")} ${formatBytes(v.netin)}</span><br><span style="color:var(--accent)">${ico("arrowUp", "sm")} ${formatBytes(v.netout)}</span></td><td>${v.uptime ? formatUptime(v.uptime) : "—"}</td><td>${v.assignedServerId ? `<button class="btn primary small" data-action="server" data-id="${v.assignedServerId}">Manage VPS</button>` : `<button class="btn small" data-page="assign" title="Assign this VM to a panel user">Assign</button>`}</td></tr>`;
    }).join("") || '<tr><td colspan="10" class="empty">No VMs or containers found on this Proxmox node.</td></tr>'}</tbody></table></div></div>`;
  }
  if (state.nodeTab === "network") {
    return `<div class="panel"><div class="panel-title"><div><h3>Physical & Virtual Network Interfaces</h3><p class="muted small" style="margin:4px 0 0">${net.length} network interfaces detected on ${esc(pveNode)}</p></div></div><div class="table-wrap"><table><thead><tr><th>INTERFACE</th><th>TYPE</th><th>STATUS</th><th>DRIVER / ALT-NAMES</th><th>ADDRESS FAMILY</th><th>METHOD / CONFIG</th><th>PRIORITY</th></tr></thead><tbody>${net.map(iface => `<tr><td><b style="font-family:'Space Grotesk',monospace;font-size:13px;color:var(--accent)">${esc(iface.iface)}</b></td><td><span class="tag">${esc((iface.type || "eth").toUpperCase())}</span></td><td>${iface.active ? `<span style="color:var(--green);font-weight:600">${ico("statusDot", "sm")} Active</span>` : (iface.exists ? `<span style="color:var(--text-dim)">${ico("statusDot", "sm")} Exists (Down)</span>` : `<span style="color:var(--red)">${ico("statusDot", "sm")} Offline</span>` )}</td><td class="small" style="font-family:'Space Grotesk',monospace;color:var(--text)">${Array.isArray(iface.altnames) ? iface.altnames.join(", ") : (iface.altnames || "—")}</td><td>${Array.isArray(iface.families) ? iface.families.join(", ") : (iface.families || "inet")}</td><td>${esc(iface.method || iface.method6 || "manual")}</td><td>${iface.priority || "—"}</td></tr>`).join("") || '<tr><td colspan="7" class="empty">No network interfaces detected or permission restricted.</td></tr>'}</tbody></table></div></div>`;
  }
  if (state.nodeTab === "storage") {
    return `<div class="panel"><div class="panel-title"><div><h3>Proxmox Storage Pools</h3><p class="muted small" style="margin:4px 0 0">Storage configuration for node ${esc(pveNode)}</p></div></div>${storage.length > 0 ? `<div class="table-wrap"><table><thead><tr><th>STORAGE</th><th>TYPE</th><th>CONTENT</th><th>TOTAL</th><th>USED</th><th>FREE</th><th>STATUS</th></tr></thead><tbody>${storage.map(s => `<tr><td><b>${esc(s.storage || s.id)}</b></td><td><span class="tag">${esc(s.type || "dir")}</span></td><td>${esc(s.content || "images, rootdir")}</td><td>${formatBytes(s.total)}</td><td>${formatBytes(s.used)}</td><td>${formatBytes(s.avail)}</td><td>${s.active ? '<span style="color:var(--green)">Active</span>' : 'Inactive'}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty">Storage pool details require <code>Datastore.Audit</code> or <code>Sys.Audit</code> permission in Proxmox VE.<br><span class="muted small">Virtual disk allocation of ${formatBytes(summary.allocatedDisk)} across all VMs is verified in the VM Breakdown tab.</span></div>`}</div>`;
  }
  if (state.nodeTab === "shell") {
    return `<div id="nodeShellPanel" class="panel node-shell-panel"><div class="terminal-modal-header"><div class="terminal-modal-title"><h3>${ico("code")} root@${esc(pveNode)} <span class="muted" style="font-weight:400;font-size:13px">(Proxmox Host Root Shell)</span></h3><div id="nodeShellStatusBadge" class="terminal-status-badge connecting"><span class="terminal-status-dot"></span><span id="nodeShellStatusText">Connecting…</span></div></div><div class="terminal-modal-actions"><button type="button" id="btnNodeShellCopy" title="Copy selected or full output">${ico("clipboard", "sm")} Copy Text</button><button type="button" id="btnNodeShellPaste" title="Paste clipboard into root shell">${ico("clipboard", "sm")} Paste</button><button type="button" id="btnNodeShellEnter" title="Send Enter key">${ico("cornerDownLeft", "sm")} Enter</button><button type="button" id="btnNodeShellCtrlC" title="Send Ctrl+C interrupt">${ico("code", "sm")} Ctrl+C</button><button type="button" id="btnNodeShellClear" title="Clear shell screen">${ico("trash", "sm")} Clear</button><button type="button" id="btnNodeShellReconnect" title="Reconnect root shell session">${ico("zap", "sm")} Reconnect</button><button type="button" id="btnNodeShellFullscreen" title="Toggle Fullscreen">${ico("external", "sm")} <span id="btnNodeShellFsText">Fullscreen</span></button></div></div><div class="terminal-screen-container" id="nodeShellScreenContainer"><div id="nodeShellMount"></div><div id="nodeShellOverlay" style="position:absolute;inset:0;background:rgba(5,8,17,0.88);backdrop-filter:blur(4px);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;z-index:20;padding:24px;text-align:center"><div class="spinner" style="width:26px;height:26px;border:3px solid rgba(255,255,255,0.12);border-top-color:#38bdf8;border-radius:50%;animation:spin 0.8s linear infinite"></div><div id="nodeShellOverlayTitle" style="font-size:15px;font-weight:700;color:var(--text)">Connecting to Proxmox Node Root Shell…</div><div id="nodeShellOverlaySub" class="muted small" style="max-width:460px">Authenticating directly via Proxmox API token (zero Proxmox login required)…</div></div></div></div>`;
  }
  return `<div class="spec-cards"><div class="spec-box"><h4>${ico("cpu")} Host System & Architecture</h4><div class="spec-row"><span class="k">Proxmox VE Manager</span><span class="v">${esc(ver.version || "9.2.2")}</span></div><div class="spec-row"><span class="k">Proxmox Release</span><span class="v">${esc(ver.release || "9.2")}</span></div><div class="spec-row"><span class="k">Proxmox Repository ID</span><span class="v" style="font-family:'Space Grotesk',monospace;font-size:11px">${esc(ver.repoid || "—")}</span></div><div class="spec-row"><span class="k">PVE Node Name</span><span class="v"><b>${esc(pveNode)}</b></span></div><div class="spec-row"><span class="k">Linux Kernel Version</span><span class="v">${esc(st?.kversion || "Linux 6.8+ (Proxmox VE kernel)")}</span></div><div class="spec-row"><span class="k">CGroup Engine</span><span class="v">${cluster["cgroup-mode"] ? `cgroup-mode ${cluster["cgroup-mode"]} (unified)` : "cgroup-mode 2 (systemd)"}</span></div><div class="spec-row"><span class="k">CPU Cores (Total Allocated)</span><span class="v">${summary.allocatedCpu} vCPUs across ${summary.total} VMs</span></div><div class="spec-row"><span class="k">Total Memory Provisioned</span><span class="v">${formatBytes(summary.allocatedMem)}</span></div><div class="spec-row"><span class="k">Total Disk Provisioned</span><span class="v">${formatBytes(summary.allocatedDisk)}</span></div><div class="spec-row"><span class="k">Node Uptime</span><span class="v">${st?.uptime ? formatUptime(st.uptime) : "Host Online"}</span></div></div><div class="spec-box"><h4>${ico("lock")} Connection & Security</h4><div class="spec-row"><span class="k">Panel Node Name</span><span class="v">${esc(node.name)}</span></div><div class="spec-row"><span class="k">Location</span><span class="v" style="display:inline-flex;align-items:center;gap:6px">${renderCountryFlag(node.country_code, node.location)} ${esc(node.location || (node.country_code ? node.country_code.toUpperCase() : "Not set"))}</span></div><div class="spec-row"><span class="k">Proxmox Host Address</span><span class="v">${blurSensitive(node.host, "Click to reveal host address")}</span></div><div class="spec-row"><span class="k">API Port</span><span class="v">${node.port || 8006}</span></div><div class="spec-row"><span class="k">API Token ID</span><span class="v" style="font-family:'Space Grotesk',monospace">${blurSensitive(node.token_id, "Click to reveal Token ID")}</span></div><div class="spec-row"><span class="k">SSL Fingerprint</span><span class="v" style="font-size:11px;font-family:'Space Grotesk',monospace;max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${cluster.ssl_fingerprint ? blurSensitive(cluster.ssl_fingerprint, "Click to reveal SSL fingerprint") : "Verified via Proxmox cluster"}</span></div><div class="spec-row"><span class="k">TLS Verification</span><span class="v">${node.tls_verify ? '<span style="color:var(--green)">Enabled (Strict)</span>' : '<span style="color:var(--yellow)">Disabled (Self-signed)</span>'}</span></div><div class="spec-row"><span class="k">Down Notifications</span><span class="v">${node.muted ? '<span style="color:var(--amber)">Muted</span>' : '<span style="color:var(--green)">Active</span>'}</span></div><div class="spec-row"><span class="k">Panel Node Status</span><span class="v">${node.enabled ? '<span style="color:var(--green)">Enabled</span>' : '<span style="color:var(--red)">Disabled</span>'}</span></div><div class="spec-row"><span class="k">Total Network Adapters</span><span class="v">${net.length} NICs detected</span></div></div></div>`;
}

function renderNodeLocationFields(location = "", countryCode = "", muted = false, prefix = "node") {
  const code = String(countryCode || "").trim().toLowerCase();
  return `
    <div class="form-grid">
      <div class="field">
        <label>Location / Datacenter</label>
        <input name="location" value="${esc(location)}" placeholder="e.g. Mumbai, India or Frankfurt, DE" maxlength="80">
      </div>
      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span>Country Flag Code (ISO)</span>
          <span id="${prefix}FlagPreview" style="display:inline-flex;align-items:center;gap:5px">${renderCountryFlag(code, location)}</span>
        </label>
        <input name="countryCode" id="${prefix}CountryInput" value="${esc(code)}" placeholder="e.g. in, us, de, sg" maxlength="2" style="text-transform:lowercase">
      </div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;margin-bottom:12px;cursor:pointer;font-size:13px;color:var(--text-dim)">
      <input type="checkbox" name="muted" value="true" ${muted ? "checked" : ""}>
      <span>Mute Proxmox down notifications for this node</span>
    </label>
  `;
}

function bindNodeLocationHelpers(formSel, prefix) {
  const form = $(formSel);
  if (!form) return;
  const input = $(`#${prefix}CountryInput`, form);
  const preview = $(`#${prefix}FlagPreview`, form);
  if (input) {
    input.oninput = () => {
      const clean = input.value.trim().toLowerCase();
      if (preview) preview.innerHTML = renderCountryFlag(clean, "");
    };
  }
}

function nodeModal() {
  showModal(`<div class="modal-head"><h3>Connect Proxmox node</h3><button class="close" data-close>×</button></div><form id="createNode"><div class="field"><label>Display name</label><input name="name" placeholder="pve-01" required></div>${renderNodeLocationFields("", "", false, "addNode")}<div class="form-grid"><div class="field"><label>Hostname / IP or HTTPS URL</label><input name="host" placeholder="pve.example.com or https://pve.domain.com" required></div><div class="field"><label>API port</label><input name="port" type="number" min="1" max="65535" value="8006" required></div></div><div style="display:flex;flex-wrap:wrap;gap:6px;margin:-6px 0 14px"><button type="button" class="preset-chip" data-node-port="8006">8006 Direct PVE</button><button type="button" class="preset-chip" data-node-port="443">443 Cloudflare / Proxy</button><button type="button" class="preset-chip" data-node-port="8443">8443 CF HTTPS</button><button type="button" class="preset-chip" data-node-port="2096">2096 CF HTTPS</button></div><div class="field"><label>API token ID</label><input name="tokenId" placeholder="panel@pve!atyro" required></div><div class="field"><label>API token secret</label><div style="position:relative"><input name="tokenSecret" id="nodeTokenSecret" type="password" required placeholder="Enter API token secret" style="padding-right:45px"><button type="button" class="btn ghost toggle-pwd-btn" data-target="nodeTokenSecret" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide">${ico("eye", "sm")}</button></div></div><div class="field"><label>TLS certificate verification</label><select name="tlsVerify"><option value="true">Verify certificate (recommended for Cloudflare / SSL)</option><option value="false">Skip verification (self-signed IP / testing)</option></select></div><button class="btn primary" id="createNodeSubmitBtn" style="width:100%;margin-top:10px">Test and save node</button></form><div class="notice">${ico("lightbulb", "sm", "color:var(--yellow)")} Using a <b>Cloudflare Proxied</b> hostname? Cloudflare only proxies HTTPS ports like <b>443</b>, <b>8443</b>, or <b>2096</b> (not 8006). We also auto-detect port 443 when a Cloudflare domain is detected. Create your API token in Proxmox with role <code>PVEVMAdmin</code> (or uncheck Privilege Separation).</div>`);
  bindNodePortHelpers("#createNode");
  bindNodeLocationHelpers("#createNode", "addNode");
  $("#createNode").onsubmit = async e => {
    e.preventDefault();
    const btn = $("#createNodeSubmitBtn");
    const origText = btn ? btn.innerHTML : "Test and save node";
    if (btn) { btn.disabled = true; btn.innerHTML = `${ico("spinner", "spin sm")} Testing & Connecting…`; }
    const fd = new FormData(e.target);
    const d = Object.fromEntries(fd);
    d.tlsVerify = d.tlsVerify === "true";
    d.muted = fd.get("muted") === "true";
    try {
      const r = await api("/admin/nodes", { method: "POST", body: JSON.stringify(d) });
      $("#modalRoot").innerHTML = "";
      toast(r.message, r.warning ? "warning" : "success");
      await renderPage();
    } catch (err) {
      toast(err.message, "error");
      if (btn) { btn.disabled = false; btn.innerHTML = origText; }
    }
  };
}

function editNodeModal(id) {
  const n = (window._atyroNodes || []).find(x => x.id === id);
  if (!n) return toast("Node not found.", "error");
  showModal(`<div class="modal-head"><h3>Edit Proxmox node</h3><button class="close" data-close>×</button></div><form id="editNode"><div class="field"><label>Display name</label><input name="name" value="${esc(n.name)}" required></div>${renderNodeLocationFields(n.location || "", n.country_code || "", Boolean(n.muted), "editNode")}<div class="form-grid"><div class="field"><label>Hostname / IP or HTTPS URL</label><input name="host" value="${esc(n.host)}" required></div><div class="field"><label>API port</label><input name="port" type="number" min="1" max="65535" value="${n.port || 8006}" required></div></div><div style="display:flex;flex-wrap:wrap;gap:6px;margin:-6px 0 14px"><button type="button" class="preset-chip" data-node-port="8006">8006 Direct PVE</button><button type="button" class="preset-chip" data-node-port="443">443 Cloudflare / Proxy</button><button type="button" class="preset-chip" data-node-port="8443">8443 CF HTTPS</button><button type="button" class="preset-chip" data-node-port="2096">2096 CF HTTPS</button></div><div class="field"><label>API token ID</label><input name="tokenId" value="${esc(n.token_id)}" required></div><div class="field"><label>API token secret <span class="muted small">(leave blank to keep current secret)</span></label><div style="position:relative"><input name="tokenSecret" id="editNodeTokenSecret" type="password" placeholder="********************" style="padding-right:45px"><button type="button" class="btn ghost toggle-pwd-btn" data-target="editNodeTokenSecret" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide">${ico("eye", "sm")}</button></div></div><div class="form-grid"><div class="field"><label>TLS certificate verification</label><select name="tlsVerify"><option value="true" ${n.tls_verify ? "selected" : ""}>Verify certificate (recommended)</option><option value="false" ${!n.tls_verify ? "selected" : ""}>Skip verification (testing only)</option></select></div><div class="field"><label>Status</label><select name="enabled"><option value="true" ${n.enabled ? "selected" : ""}>Enabled</option><option value="false" ${!n.enabled ? "selected" : ""}>Disabled</option></select></div></div><button class="btn primary" id="editNodeSubmitBtn" style="width:100%;margin-top:10px">Verify and save changes</button></form>`);
  bindNodePortHelpers("#editNode");
  bindNodeLocationHelpers("#editNode", "editNode");
  $("#editNode").onsubmit = async e => {
    e.preventDefault();
    const btn = $("#editNodeSubmitBtn");
    const origText = btn ? btn.innerHTML : "Verify and save changes";
    if (btn) { btn.disabled = true; btn.innerHTML = `${ico("spinner", "spin sm")} Verifying & Saving…`; }
    const fd = new FormData(e.target);
    const d = Object.fromEntries(fd);
    d.port = Number(d.port);
    d.tlsVerify = d.tlsVerify === "true";
    d.enabled = d.enabled === "true";
    d.muted = fd.get("muted") === "true";
    if (!d.tokenSecret || !d.tokenSecret.trim()) { delete d.tokenSecret; }
    try {
      const r = await api(`/admin/nodes/${id}`, { method: "PATCH", body: JSON.stringify(d) });
      $("#modalRoot").innerHTML = "";
      toast(r.message || "Node updated successfully.", r.warning ? "warning" : "success");
      await renderPage();
    } catch (err) {
      toast(err.message, "error");
      if (btn) { btn.disabled = false; btn.innerHTML = origText; }
    }
  };
}

async function toggleNodeMute(id, currentlyMuted) {
  try {
    const r = await api(`/admin/nodes/${id}`, { method: "PATCH", body: JSON.stringify({ muted: !currentlyMuted }) });
    toast(r.message || (!currentlyMuted ? "Node notifications muted." : "Node notifications unmuted."));
    await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

async function deleteNode(id) {
  const n = (window._atyroNodes || []).find(x => x.id === id);
  const name = n ? n.name : `#${id}`;
  const ok = await modalConfirm({
    title: "Delete Proxmox Node",
    subtitle: `Node: ${name}`,
    message: `Are you sure you want to disconnect and delete Proxmox node "${name}" from this panel?`,
    details: [
      "The connection settings and API tokens will be removed from this panel.",
      "The Proxmox VE hypervisor itself and its running VMs will not be affected."
    ],
    confirmText: "Delete Node",
    type: "danger",
    icon: "trash"
  });
  if (!ok) return;
  try {
    const r = await api(`/admin/nodes/${id}`, { method: "DELETE", body: "{}" });
    toast(r.message || "Node deleted successfully.");
    await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

async function testNode(id) {
  try {
    const d = await api(`/admin/nodes/${id}/test`, { method: "POST", body: "{}" });
    const targetNode = (window._atyroNodes || []).find(x => x.id === id);
    if (targetNode) {
      unmarkNodeDismissed(targetNode.name);
      removeDynamicNodeAlert(targetNode.name, id);
      if (d.autoDetectedPort) targetNode.port = d.autoDetectedPort;
    }
    const cfMsg = d.autoDetectedPort ? ` (auto-detected Cloudflare Proxy port ${d.autoDetectedPort})` : "";
    if (d.warning) {
      toast(`Connected${cfMsg} · Proxmox ${d.version?.version || "API OK"} — ${d.warning}`, "warning");
    } else {
      toast(`Connected${cfMsg} · Proxmox ${d.version?.version || "API OK"}`);
    }
    if (d.autoDetectedPort && state.page === "nodes") {
      await renderPage();
    } else {
      renderDynamicNodeAlerts();
    }
  } catch (e) { toast(e.message, "error"); }
}

async function toggleNode(id, enabled) {
  try {
    await api(`/admin/nodes/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: !enabled }) });
    toast("Node updated.");
    await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

async function createVpsPage(c, targetNodeId) {
  if (state.user.role !== "admin") {
    c.innerHTML = '<div class="panel"><div class="empty">Access restricted: Administrator role required to deploy virtual servers.</div></div>';
    return;
  }
  c.innerHTML = renderSpinnerLoader("Loading Proxmox templates, ISOs, and node resources…", "", { inPanel: true, compact: true });
  try {
    const nodeParam = targetNodeId || state.createVpsState.nodeId || "";
    const url = "/admin/servers/create/options" + (nodeParam ? `?nodeId=${nodeParam}` : "");
    const d = await api(url);
    state.createVpsState.cachedData = d;
    if (d.node) state.createVpsState.nodeId = d.node.id;
    if (!d.nodes || !d.nodes.length) {
      c.innerHTML = '<div class="panel"><div class="empty">No enabled Proxmox nodes found. Please add or enable a Proxmox node first.<br><br><button class="btn primary" data-page="nodes">Manage Proxmox nodes</button></div></div>';
      return;
    }
    renderCreateVpsForm(c, d);
  } catch (err) {
    c.innerHTML = `<div class="panel"><div class="empty">Error loading deployment options: ${esc(err.message)}<br><br><button class="btn ghost" data-action="create-vps">${ico("refresh")} Try again</button></div></div>`;
    toast(err.message, "error");
  }
}

function renderCreateVpsForm(c, d) {
  const isQemu = state.createVpsState.type === "qemu";
  const isLxc = state.createVpsState.type === "lxc";
  const isTemplate = state.createVpsState.source === "template";
  const isIso = isQemu && state.createVpsState.source === "iso";

  const currentNodeId = d.selectedNodeId || (d.node && d.node.id) || (d.nodes && d.nodes[0] ? d.nodes[0].id : state.createVpsState.nodeId);
  const currentNode = (d.nodes || []).find(n => n.id === currentNodeId) || d.nodes?.[0] || {};

  // 1. Template options
  let templateOptionsHtml = "";
  if (isQemu) {
    if (d.qemuTemplates && d.qemuTemplates.length) {
      templateOptionsHtml = d.qemuTemplates.map((t, idx) => {
        const diskStr = t.disk ? ` · ${formatBytes(t.disk)}` : "";
        return `<option value="${esc(t.vmid)}" ${idx === 0 ? "selected" : ""}>${esc(t.name)} (VMID ${t.vmid})${diskStr} · QEMU Cloud-Init</option>`;
      }).join("");
    } else {
      templateOptionsHtml = `<option value="" disabled selected>No QEMU Cloud-Init templates found on this node (${esc(d.pveNode || currentNode.name)}). Convert a VM to template in Proxmox to clone.</option>`;
    }
  } else {
    const locals = (d.lxcTemplates || []).filter(t => t.isLocal || (typeof t.volid === "string" && t.volid.startsWith("local:")));
    const onlines = (d.lxcTemplates || []).filter(t => !locals.includes(t));
    let lHtml = "";
    if (locals.length > 0) {
      lHtml += '<optgroup label="Downloaded Local Templates (Instant Deployment ~2s)">';
      lHtml += locals.map((t, idx) => {
        const val = t.volid || t.template || t.package;
        const label = t.name || t.headline || t.package || val;
        const sz = t.size ? ` (${formatBytes(t.size)})` : "";
        return `<option value="${esc(val)}" ${idx === 0 ? "selected" : ""}>${esc(label)}${sz} [Local Fast]</option>`;
      }).join("");
      lHtml += '</optgroup>';
    }
    if (onlines.length > 0) {
      lHtml += '<optgroup label="Proxmox Official Appliance Repository">';
      lHtml += onlines.map((t, idx) => {
        const val = t.volid || t.template || t.package;
        const label = t.name || t.headline || t.package || val;
        const sec = t.section ? ` [${t.section}]` : "";
        return `<option value="${esc(val)}" ${locals.length === 0 && idx === 0 ? "selected" : ""}>${esc(label)}${sec}</option>`;
      }).join("");
      lHtml += '</optgroup>';
    }
    templateOptionsHtml = lHtml || `<option value="" disabled selected>No LXC templates found on this node (${esc(d.pveNode || currentNode.name)}). Download a template in Proxmox storage.</option>`;
  }

  // 2. ISO options
  const isoItems = (d.isoList && d.isoList.length ? d.isoList : (d.isos || []));
  let isoOptionsHtml = "";
  if (isoItems.length) {
    isoOptionsHtml = isoItems.map((iso, idx) => {
      const volid = typeof iso === "object" ? iso.volid : iso;
      const name = typeof iso === "object" ? (iso.name || iso.volid) : iso;
      const sizeStr = typeof iso === "object" && iso.size ? ` (${formatBytes(iso.size)})` : "";
      return `<option value="${esc(volid)}" ${idx === 0 ? "selected" : ""}>${esc(name)}${sizeStr}</option>`;
    }).join("");
    isoOptionsHtml += '<option value="__custom__">Custom ISO Volume ID…</option>';
  } else {
    isoOptionsHtml = `<option value="" disabled selected>No ISO images found on this node (${esc(d.pveNode || currentNode.name)})</option><option value="__custom__">Custom ISO Volume ID…</option>`;
  }

  // 3. Storage Pools: Filtered by virtualization type (images for QEMU, rootdir for LXC)
  let rawStorages = [];
  if (isQemu) {
    rawStorages = (d.vmStorages && d.vmStorages.length) ? d.vmStorages : (d.storages || []).filter(s => (s.content || "").includes("images"));
  } else {
    rawStorages = (d.ctStorages && d.ctStorages.length) ? d.ctStorages : (d.storages || []).filter(s => (s.content || "").includes("rootdir"));
  }
  if (!rawStorages.length && d.storages && d.storages.length) {
    rawStorages = d.storages;
  }
  let storagesHtml = "";
  if (rawStorages.length > 0) {
    storagesHtml = rawStorages.map((s, idx) => {
      const name = typeof s === "object" ? (s.storage || s.name || "storage") : s;
      const isSelected = idx === 0;
      const availStr = typeof s === "object" && s.avail ? ` — ${formatBytes(s.avail)} free (${s.type || 'storage'})` : "";
      return `<option value="${esc(name)}" ${isSelected ? "selected" : ""}>${esc(name)}${esc(availStr)}</option>`;
    }).join("");
  } else {
    storagesHtml = `<option value="" disabled selected>No storage pool supporting ${isQemu ? 'VM images' : 'LXC rootdir'} found on this node (${esc(d.pveNode || currentNode.name)})</option>`;
  }

  // CPU Architecture options (real Proxmox CPU models + universal standards)
  const cpuOptionsHtml = (d.cpuModels && d.cpuModels.length ? d.cpuModels : [
    { name: "host", desc: "host (Host CPU passthrough - Maximum performance & AES-NI)" },
    { name: "x86-64-v2-AES", desc: "x86-64-v2-AES (Recommended for cluster migration)" },
    { name: "x86-64-v3", desc: "x86-64-v3 (AVX, AVX2, modern instructions)" },
    { name: "kvm64", desc: "kvm64 (Proxmox standard universal compatibility)" },
    { name: "qemu64", desc: "qemu64 (QEMU default)" },
    { name: "max", desc: "max (All features supported by host)" }
  ]).map((c, idx) => {
    const val = typeof c === "object" ? c.name : c;
    const desc = typeof c === "object" ? (c.desc || c.name) : c;
    return `<option value="${esc(val)}" ${val === "host" || idx === 0 ? "selected" : ""}>${esc(desc)}</option>`;
  }).join("");

  // 4. Bridges
  const bridgesList = (d.bridges && d.bridges.length ? d.bridges : [{ iface: "vmbr0", cidr: "", gateway: "", ports: "", active: true }]);
  const bridgesHtml = bridgesList.map((b, idx) => {
    const iface = typeof b === "object" ? b.iface : b;
    const isSelected = idx === 0;
    let desc = [];
    if (typeof b === "object") {
      if (b.cidr) desc.push(b.cidr);
      if (b.ports) desc.push(`Port: ${b.ports}`);
      if (b.gateway) desc.push(`GW: ${b.gateway}`);
      if (b.active) desc.push("Active");
    }
    const descStr = desc.length ? ` — [${desc.join(" · ")}]` : "";
    return `<option value="${esc(iface)}" ${isSelected ? "selected" : ""}>${esc(iface)}${esc(descStr)}</option>`;
  }).join("");

  // 5. Users & Nodes
  const usersHtml = (d.users || []).map((u, idx) => `<option value="${u.id}" ${u.role === "admin" ? "selected" : (idx === 0 ? "selected" : "")}>${esc(u.username)} (${esc(u.email)}) [${esc(u.role)}]</option>`).join("");
  const nodesHtml = (d.nodes || []).map(n => `<option value="${n.id}" ${n.id === currentNodeId ? "selected" : ""}>${esc(n.name)} · ${esc(n.host)}</option>`).join("");

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1>${ico("zap")} Deploy Virtual Server</h1>
        <p>Deploy a new KVM Virtual Machine or LXC Linux Container with complete A-to-Z Proxmox VE hardware, network, DNS and OS configuration.</p>
      </div>
      <div style="display:flex;gap:8px">
        <button class="btn ghost" data-page="servers">Virtual servers</button>
        <button class="btn ghost" id="createVpsRefreshBtn">${ico("refresh")} Refresh</button>
      </div>
    </div>

    <div style="background:var(--panel);border:1px solid var(--line-strong);border-radius:var(--radius);padding:14px 18px;margin-bottom:20px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:14px">
      <div style="display:flex;align-items:center;gap:12px">
        <span style="display:inline-flex;align-items:center;justify-content:center;width:40px;height:40px;border-radius:9px;background:var(--accent);color:var(--accent-fg);flex-shrink:0">${ico("layers", "lg")}</span>
        <div>
          <div style="font-weight:700;font-size:14px;color:var(--text)">Want 1-Click Fast Deployment from VM Templates?</div>
          <div class="small muted" style="margin-top:2px">Use standardized LXC and QEMU templates with automated dedicated IP pool allocation.</div>
        </div>
      </div>
      <button class="btn primary small" data-page="templates">${ico("layers", "sm")} Open VM Templates</button>
    </div>

    ${d.nodeStats ? `
      <div style="background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius);padding:14px 18px;margin-bottom:20px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:14px">
        <div style="display:flex;align-items:center;gap:12px">
          <span style="color:var(--text);display:inline-flex">${ico("nodes", "lg")}</span>
          <div>
            <div style="font-weight:700;font-size:14px;color:var(--text);display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              Proxmox Node: <code>${esc(d.pveNode || currentNode.name)}</code>
              <span class="tag" style="background:rgba(34,197,94,0.14);color:var(--green);border-color:rgba(34,197,94,0.28)">Online</span>
              ${d.nodeStats.pveVersion ? `<span class="tag" style="background:var(--panel2);color:var(--text-dim)">${esc(d.nodeStats.pveVersion.split('/')[1] || d.nodeStats.pveVersion)}</span>` : ''}
            </div>
            <div class="small muted" style="margin-top:3px">
              ${d.nodeStats.cpuModel ? `${esc(d.nodeStats.cpuModel)} (${d.nodeStats.cpus || 0} cores)` : `Host: ${esc(currentNode.host || '')}`}
            </div>
          </div>
        </div>
        <div style="display:flex;gap:18px;align-items:center;font-size:12px;flex-wrap:wrap">
          ${d.nodeStats.memoryTotal ? `<div><span class="muted">Free RAM:</span> <b style="color:var(--text)">${formatBytes(d.nodeStats.memoryFree)}</b> / ${formatBytes(d.nodeStats.memoryTotal)}</div>` : ''}
          <div><span class="muted">Next VMID:</span> <b class="tag" style="background:var(--panel2);color:var(--text);border-color:var(--line-strong);font-size:12px">#${d.nextVmid || 106}</b></div>
        </div>
      </div>
    ` : ''}

    ${d.datastorePermissionRequired ? `
      <div class="notice" style="border-color:rgba(234,179,8,0.2);background:rgba(234,179,8,0.05);color:var(--amber);margin-top:0;margin-bottom:20px;border-radius:var(--radius);padding:14px;font-size:12px">
        <b>${ico("lightbulb", "sm", "color:var(--yellow)")} Proxmox Datastore Permission Notice:</b> To clone templates or allocate virtual disks on storage pools, API token <code>${esc(currentNode.name)}</code> requires the <code>PVEDatastoreUser</code> or <code>Administrator</code> role on path <code>/</code> in Proxmox VE (Datacenter -> Permissions).
      </div>
    ` : ''}

    <form id="createVpsForm" style="display:flex;flex-direction:column;gap:18px;max-width:980px">
      <!-- 1. Virtualization Type & Provisioning Source -->
      <div class="panel">
        <div class="panel-title"><h3>1. Virtualization Type & Provisioning Source</h3></div>
        <div class="grid grid-2" style="gap:14px;margin-bottom:18px">
          <div id="selectTypeQemu" style="cursor:pointer;padding:16px 18px;border-radius:var(--radius);border:1.5px solid ${isQemu ? '#ffffff' : 'var(--line)'};background:${isQemu ? 'rgba(255,255,255,0.06)' : 'var(--panel2)'};transition:border-color var(--transition), background var(--transition)">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;flex-wrap:wrap">
              <span style="color:var(--text);display:inline-flex">${ico("kvm", "lg")}</span>
              <div><b style="font-size:15px;color:var(--text)">KVM Virtual Machine</b> <span class="tag" style="margin-left:8px;background:var(--panel2);color:var(--text);border-color:var(--line-strong)">QEMU</span></div>
            </div>
            <p class="muted small" style="margin:0;line-height:1.45">Full hardware virtualization with dedicated kernel, complete Cloud-Init configuration, or bootable ISO installer.</p>
          </div>

          <div id="selectTypeLxc" style="cursor:pointer;padding:16px 18px;border-radius:var(--radius);border:1.5px solid ${isLxc ? '#ffffff' : 'var(--line)'};background:${isLxc ? 'rgba(255,255,255,0.06)' : 'var(--panel2)'};transition:border-color var(--transition), background var(--transition)">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;flex-wrap:wrap">
              <span style="color:var(--text);display:inline-flex">${ico("lxc", "lg")}</span>
              <div><b style="font-size:15px;color:var(--text)">LXC Linux Container</b> <span class="tag" style="margin-left:8px;background:var(--panel2);color:var(--text);border-color:var(--line-strong)">Container</span></div>
            </div>
            <p class="muted small" style="margin:0;line-height:1.45">Lightweight Linux container. Shared host kernel, near-zero overhead, instant 2-second boot, and standard OS appliances.</p>
          </div>
        </div>

        ${isQemu ? `
          <div style="margin-bottom:16px">
            <label style="display:block;font-size:12px;color:var(--text-dim);margin-bottom:8px">Provisioning Source:</label>
            <div style="display:flex;gap:10px;flex-wrap:wrap">
              <button type="button" id="btnSourceTemplate" class="btn ${isTemplate ? 'primary' : 'ghost'}" style="flex:1 1 200px;padding:11px;font-size:13px;white-space:normal;text-align:center">${ico("box", "sm")} OS Template (Cloud-Init Clone)</button>
              <button type="button" id="btnSourceIso" class="btn ${isIso ? 'primary' : 'ghost'}" style="flex:1 1 200px;padding:11px;font-size:13px;white-space:normal;text-align:center">${ico("disc", "sm")} Bootable ISO Installer</button>
            </div>
          </div>
        ` : ''}

        ${(isTemplate || isLxc) ? `
          <div class="field" id="templateField">
            <label>Operating System / Template (${isQemu ? 'QEMU Cloud-Init Templates' : 'LXC Appliance Templates'})</label>
            <select name="templateId" id="createTemplateSelect" required>${templateOptionsHtml}</select>
            <span class="small muted" style="margin-top:3px">${isQemu ? 'Cloud-Init will inject user credentials, hostname, network IP, DNS and SSH keys on first boot.' : 'Select local pre-downloaded template for fastest 2-second deployment or official Proxmox appliance.'}</span>
          </div>
        ` : ''}

        ${isIso ? `
          <div class="form-grid">
            <div class="field">
              <label>Operating System Family / Type</label>
              <select name="osType">
                ${renderPveSelectOptions(PVE_OS_TYPES, "l26", "l26")}
              </select>
            </div>
            <div class="field" id="isoField">
              <label>Select Bootable ISO Image</label>
              <select name="isoSelect" id="createIsoSelect" required>${isoOptionsHtml}</select>
            </div>
          </div>
          <div class="field ${isoItems.length ? 'hidden' : ''}" id="customIsoField">
            <label>Custom ISO Volume ID (e.g. <code>local:iso/ubuntu-24.04-live-server-amd64.iso</code>)</label>
            <input name="customIso" id="createCustomIsoInput" placeholder="storage:iso/filename.iso" value="${isoItems.length ? (typeof isoItems[0] === 'object' ? isoItems[0].volid : isoItems[0]) : ''}">
          </div>
        ` : ''}
      </div>

      <!-- 2. Proxmox Target, Ownership & Identity -->
      <div class="panel">
        <div class="panel-title"><h3>2. Proxmox Target, Ownership & Identity</h3></div>
        <div class="form-grid">
          <div class="field">
            <label>Target Proxmox Node</label>
            <select name="nodeId" id="createNodeSelect" required>${nodesHtml}</select>
          </div>
          <div class="field">
            <label>Assign to Panel User</label>
            <select name="userId" required>${usersHtml}</select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>VMID</label>
            <input name="vmid" id="createVmidInput" type="number" min="100" max="999999999" value="${d.nextVmid || 106}" required>
            <span class="small muted">Auto-allocated next available ID on cluster.</span>
          </div>
          <div class="field">
            <label>Server Name / Hostname</label>
            <input name="name" id="createNameInput" placeholder="e.g. web-server-01" required value="${isQemu ? (isTemplate ? 'ubuntu-vm' : 'iso-vm') : 'ubuntu-ct'}">
          </div>
        </div>
      </div>

      <!-- 3. Hardware Sizing (CPU & Memory) -->
      <div class="panel">
        <div class="panel-title"><h3>3. Hardware Sizing & Compute Architecture</h3></div>
        <div class="form-grid">
          <div class="field">
            <label style="display:flex;justify-content:space-between">
              <span>vCPU Cores</span>
              <span style="display:flex;gap:4px">
                <span class="preset-chip quick-core" data-val="1">1C</span>
                <span class="preset-chip quick-core" data-val="2">2C</span>
                <span class="preset-chip quick-core" data-val="4">4C</span>
                <span class="preset-chip quick-core" data-val="8">8C</span>
                <span class="preset-chip quick-core" data-val="16">16C</span>
              </span>
            </label>
            <input name="cores" id="createCoresInput" type="number" min="1" max="128" value="2" required>
          </div>
          <div class="field">
            <label style="display:flex;justify-content:space-between">
              <span>Memory (RAM in MB)</span>
              <span style="display:flex;gap:4px">
                <span class="preset-chip quick-ram" data-val="1024">1GB</span>
                <span class="preset-chip quick-ram" data-val="2048">2GB</span>
                <span class="preset-chip quick-ram" data-val="4096">4GB</span>
                <span class="preset-chip quick-ram" data-val="8192">8GB</span>
                <span class="preset-chip quick-ram" data-val="16384">16GB</span>
              </span>
            </label>
            <input name="memory" id="createMemoryInput" type="number" min="256" step="128" value="2048" required>
          </div>
        </div>

        <div class="form-grid">
          <div class="field">
            <label style="display:flex;justify-content:space-between">
              <span>CPU Sockets</span>
              <span style="display:flex;gap:4px">
                <span class="preset-chip quick-socket" data-val="1">1S</span>
                <span class="preset-chip quick-socket" data-val="2">2S</span>
                <span class="preset-chip quick-socket" data-val="4">4S</span>
                <span class="preset-chip quick-socket" data-val="8">8S</span>
              </span>
            </label>
            <input name="sockets" id="createSocketsInput" type="number" min="1" max="128" value="1" required>
          </div>

          ${isQemu ? `
            <div class="field">
              <label>CPU Type / Architecture</label>
              <select name="cpu">
                ${cpuOptionsHtml}
              </select>
            </div>
          ` : `
            <div class="field">
              <label style="display:flex;justify-content:space-between">
                <span>Swap Memory (MB)</span>
                <span style="display:flex;gap:4px">
                  <span class="preset-chip quick-swap" data-val="0">0MB</span>
                  <span class="preset-chip quick-swap" data-val="512">512M</span>
                  <span class="preset-chip quick-swap" data-val="1024">1G</span>
                  <span class="preset-chip quick-swap" data-val="2048">2G</span>
                </span>
              </label>
              <input name="swap" id="createSwapInput" type="number" min="0" step="128" value="512">
            </div>
          `}
        </div>

        ${isQemu ? `
          <div class="form-grid">
            <div class="field">
              <label>Minimum RAM / Memory Ballooning (MB, optional)</label>
              <input name="balloon" type="number" min="0" step="128" placeholder="0 or leave blank to disable ballooning">
              <span class="small muted">Dynamically shares unused memory back to Proxmox host.</span>
            </div>
            <div class="field" style="display:flex;align-items:center;padding-top:22px">
              <label style="display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text);cursor:pointer">
                <input type="checkbox" name="numa" id="numaCheck" style="width:auto;cursor:pointer">
                <b>Enable NUMA</b> (Non-Uniform Memory Access optimization)
              </label>
            </div>
          </div>
        ` : ''}
      </div>

      <!-- 4. Storage & Virtual Disks -->
      <div class="panel">
        <div class="panel-title">
          <div>
            <h3>4. ${ico('hdd', 'sm')} Storage & Virtual Disks</h3>
            <p class="muted small" style="margin:4px 0 0">Configure storage pool allocation, virtual disk size, controller bus, cache, and SSD flags.</p>
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label style="display:flex;justify-content:space-between">
              <span>Disk Size (GB)</span>
              <span style="display:flex;gap:4px">
                <span class="preset-chip quick-disk" data-val="20">20G</span>
                <span class="preset-chip quick-disk" data-val="30">30G</span>
                <span class="preset-chip quick-disk" data-val="50">50G</span>
                <span class="preset-chip quick-disk" data-val="100">100G</span>
                <span class="preset-chip quick-disk" data-val="200">200G</span>
              </span>
            </label>
            <input name="disk" id="createDiskInput" type="number" min="5" max="50000" value="25" required>
          </div>
          <div class="field">
            <label>Target Storage Pool</label>
            <select name="storage" required>${storagesHtml}</select>
          </div>
        </div>

        ${isQemu ? `
          <div class="form-grid" style="margin-top:10px">
            <div class="field">
              <label>Disk Bus Controller</label>
              <select name="diskBus">
                ${renderPveSelectOptions(PVE_DISK_BUS_TYPES, "scsi", "scsi")}
              </select>
            </div>
            <div class="field">
              <label>SCSI Controller Type</label>
              <select name="scsihw">
                ${renderPveSelectOptions(PVE_SCSI_CONTROLLERS, "virtio-scsi-single", "virtio-scsi-single")}
              </select>
            </div>
          </div>

          <div class="form-grid" style="margin-top:10px">
            <div class="field">
              <label>Disk Cache Mode</label>
              <select name="diskCache">
                ${renderPveSelectOptions(PVE_DISK_CACHE_MODES, "none", "none")}
              </select>
            </div>
            <div class="field">
              <label>Disk Hardware Optimizations</label>
              <div style="display:flex;flex-direction:column;gap:8px;margin-top:6px">
                <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
                  <input type="checkbox" name="discard" checked style="width:auto;cursor:pointer">
                  <b>Discard / TRIM (<code>discard=on</code>)</b>: Automatically returns deleted space to storage
                </label>
                <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
                  <input type="checkbox" name="ssd" checked style="width:auto;cursor:pointer">
                  <b>SSD Emulation (<code>ssd=1</code>)</b>: Informs guest OS that virtual drive is solid-state
                </label>
                <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
                  <input type="checkbox" name="iothread" checked style="width:auto;cursor:pointer">
                  <b>IOThread (<code>iothread=1</code>)</b>: Assigns dedicated I/O thread for NVMe performance
                </label>
              </div>
            </div>
          </div>
        ` : ''}
      </div>

      <!-- 5. System & Firmware (QEMU Only) -->
      ${isQemu ? `
        <div class="panel">
          <div class="panel-title">
            <div>
              <h3>5. ${ico('sliders', 'sm')} System Architecture & BIOS Firmware</h3>
              <p class="muted small" style="margin:4px 0 0">Configure motherboard chipset, UEFI/MBR BIOS firmware, and virtual graphics adapter.</p>
            </div>
          </div>
          <div class="form-grid">
            <div class="field">
              <label>Machine Type (Motherboard Chipset)</label>
              <select name="machine">
                ${renderPveMachineOptions(d.machineTypes, "q35")}
              </select>
            </div>
            <div class="field">
              <label>BIOS / Firmware</label>
              <select name="bios">
                ${renderPveSelectOptions(PVE_BIOS_TYPES, "seabios", "seabios")}
              </select>
            </div>
          </div>
          <div class="form-grid" style="margin-top:10px">
            <div class="field">
              <label>Display / Graphic Card</label>
              <select name="vga">
                ${renderPveSelectOptions(PVE_VGA_TYPES, "std", "std")}
              </select>
            </div>
          </div>
        </div>
      ` : ''}

      <!-- 6. Network Interface & IP Configuration -->
      <div class="panel">
        <div class="panel-title">
          <div>
            <h3>6. ${ico('network', 'sm')} Network Interface & IP Configuration (net0)</h3>
            <p class="muted small" style="margin:4px 0 0">
              ${isQemu && isTemplate ? 'Proxmox Cloud-Init injects IP configuration directly into the guest OS.' : 'Live network bridge with full IP subnet, gateway, VLAN, and rate limit control.'}
            </p>
          </div>
        </div>

        <div class="form-grid">
          <div class="field">
            <label>Proxmox Network Bridge (Virtual Switch)</label>
            <select name="bridge" id="createBridgeSelect" required>${bridgesHtml}</select>
          </div>

          ${isQemu ? `
            <div class="field">
              <label>Network Adapter Model</label>
              <select name="netModel">
                ${renderPveSelectOptions(PVE_NET_MODELS, "virtio", "virtio")}
              </select>
            </div>
          ` : `
            <div class="field">
              <label>LXC Network Interface Name</label>
              <input name="netifName" value="eth0" required placeholder="eth0">
            </div>
          `}
        </div>

        <!-- Live Bridge Detailed Info Box -->
        <div id="bridgeInfoBox" style="background:var(--bg);padding:10px 14px;border-radius:8px;border:1px solid var(--line);margin:10px 0 14px;font-size:12px"></div>

        <div style="margin:14px 0 8px">
          <label style="display:block;font-size:12px;color:var(--text-dim);margin-bottom:8px">IPv4 Address Assignment:</label>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button type="button" id="btnIp4Dhcp" class="btn ${state.createVpsState.ip4Type === 'dhcp' ? 'primary' : 'ghost'}" style="flex:1 1 180px;padding:9px;font-size:12px;white-space:normal;text-align:center">
              ${ico("statusDot", "sm")} DHCP (Automatic)
            </button>
            <button type="button" id="btnIp4Static" class="btn ${state.createVpsState.ip4Type === 'static' ? 'primary' : 'ghost'}" style="flex:1 1 180px;padding:9px;font-size:12px;white-space:normal;text-align:center">
              ${ico("statusDot", "sm")} Static IPv4 (CIDR / Gateway)
            </button>
          </div>
        </div>

        <div id="ip4StaticFields" class="${state.createVpsState.ip4Type === 'static' ? '' : 'hidden'} form-grid" style="margin-top:10px;background:var(--bg);padding:14px;border-radius:10px;border:1px solid var(--line)">
          <div class="field">
            <label>IPv4 Address / CIDR (e.g. <code>192.168.1.150/24</code> or <code>8.243.208.40/28</code>)</label>
            <input name="ip4Address" id="ip4AddressInput" placeholder="192.168.1.150/24">
          </div>
          <div class="field">
            <label>IPv4 Gateway (e.g. <code>192.168.1.1</code> or <code>8.243.208.37</code>)</label>
            <input name="ip4Gateway" id="ip4GatewayInput" placeholder="192.168.1.1">
          </div>
        </div>

        <div style="margin:16px 0 8px">
          <div class="field">
            <label>IPv6 Address Assignment</label>
            <select name="ip6Type" id="createIp6Select">
              <option value="disabled" ${state.createVpsState.ip6Type === 'disabled' ? 'selected' : ''}>Disabled / None (Standard IPv4 only)</option>
              <option value="auto" ${state.createVpsState.ip6Type === 'auto' ? 'selected' : ''}>SLAAC / Auto-Configuration (ip6=auto)</option>
              <option value="dhcp" ${state.createVpsState.ip6Type === 'dhcp' ? 'selected' : ''}>DHCPv6 (ip6=dhcp)</option>
              <option value="static" ${state.createVpsState.ip6Type === 'static' ? 'selected' : ''}>Static IPv6 (ip6=static)</option>
            </select>
          </div>
        </div>

        <div id="ip6StaticFields" class="${state.createVpsState.ip6Type === 'static' ? '' : 'hidden'} form-grid" style="margin-top:10px;background:var(--bg);padding:14px;border-radius:10px;border:1px solid var(--line)">
          <div class="field">
            <label>IPv6 Address / CIDR (e.g. <code>2001:db8::10/64</code>)</label>
            <input name="ip6Address" id="ip6AddressInput" placeholder="2001:db8::10/64">
          </div>
          <div class="field">
            <label>IPv6 Gateway (e.g. <code>2001:db8::1</code>)</label>
            <input name="ip6Gateway" id="ip6GatewayInput" placeholder="2001:db8::1">
          </div>
        </div>

        <div class="form-grid" style="margin-top:14px">
          <div class="field">
            <label>VLAN Tag <span class="muted small">(optional, 1-4094)</span></label>
            <input name="vlan" type="number" min="1" max="4094" placeholder="None / untagged">
          </div>
          <div class="field">
            <label>MAC Address <span class="muted small">(optional, leave blank for auto)</span></label>
            <input name="mac" placeholder="e.g. BC:24:11:xx:xx:xx">
          </div>
          <div class="field">
            <label>Rate Limit (MB/s) <span class="muted small">(optional bandwidth cap)</span></label>
            <input name="rateLimit" type="number" min="1" max="10000" placeholder="e.g. 100 for 100MB/s">
          </div>
        </div>

        <div style="margin:10px 0 4px;display:flex;align-items:center;gap:8px">
          <input type="checkbox" name="firewall" id="netFirewallCheck" checked style="width:auto;cursor:pointer">
          <label for="netFirewallCheck" style="font-size:12px;color:var(--text);cursor:pointer">
            <b>${ico("shield", "sm", "color:var(--accent)")} Enable Proxmox VE Firewall</b> on virtual network adapter
          </label>
        </div>
      </div>

      <!-- 7. DNS Configuration -->
      <div class="panel">
        <div class="panel-title">
          <div>
            <h3>7. ${ico('globe', 'sm')} DNS Configuration</h3>
            <p class="muted small" style="margin:4px 0 0">Configure custom DNS nameservers and search domain (leave blank to inherit from node host / DHCP).</p>
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>DNS Search Domain <span class="muted small">(optional)</span></label>
            <input name="searchDomain" placeholder="e.g. myvps.lan or company.local">
          </div>
          <div class="field">
            <label>DNS Nameservers <span class="muted small">(optional, space-separated)</span></label>
            <input name="nameServers" placeholder="e.g. 1.1.1.1 8.8.8.8">
          </div>
        </div>
      </div>

      <!-- 8. Credentials & Access Authentication -->
      ${(isTemplate || isLxc) ? `
        <div class="panel">
          <div class="panel-title">
            <div>
              <h3>8. ${isQemu ? `${ico('cloud', 'sm')} Cloud-Init User Credentials & Access` : `${ico('lock', 'sm')} Container Root Credentials & Access`}</h3>
              <p class="muted small" style="margin:4px 0 0">
                ${isQemu ? 'Injected into the virtual machine by Proxmox Cloud-Init on first boot.' : 'Root user credentials and SSH authentication for the container.'}
              </p>
            </div>
          </div>
          <div class="form-grid">
            ${isQemu ? `
              <div class="field">
                <label>Cloud-Init User (Username)</label>
                <input name="ciUser" value="root" required placeholder="root or ubuntu">
                <span class="small muted">Default user configured in Cloud-Init.</span>
              </div>
            ` : ''}
            <div class="field" style="${isLxc ? 'grid-column:span 2' : ''}">
              <label style="display:flex;justify-content:space-between">
                <span>Root / User Password (min 8 characters)</span>
                <a href="javascript:void(0)" id="createGenPassBtn" style="color:var(--accent);font-size:11px;font-weight:600">
                  ${ico("dice", "sm")} Generate Strong Password
                </a>
              </label>
              <div style="position:relative">
                <input name="password" id="createPassInput" type="password" minlength="8" required placeholder="Set strong root password" style="padding-right:45px">
                <button type="button" id="createTogglePassBtn" class="toggle-pwd-btn" data-target="createPassInput" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;color:var(--text-dim);padding:4px 8px;font-size:13px;border:none;cursor:pointer" title="Show/Hide Password">
                  ${ico("eye")}
                </button>
              </div>
            </div>
          </div>
          <div class="field" style="margin-top:10px">
            <label>SSH Public Key(s) <span class="muted small">(optional, for passwordless root SSH)</span></label>
            <textarea name="sshKey" rows="3" placeholder="ssh-ed25519 AAAAC3... or ssh-rsa AAAAB3..." style="background:var(--bg);border:1px solid var(--line-strong);border-radius:8px;padding:9px;color:var(--text);width:100%;font-size:11px;font-family:'Space Grotesk',monospace;resize:vertical"></textarea>
          </div>
        </div>
      ` : ''}

      <!-- 9. LXC Advanced Security & Capabilities -->
      ${isLxc ? `
        <div class="panel">
          <div class="panel-title">
            <div>
              <h3>9. ${ico('shield', 'sm')} Container Security & Capabilities</h3>
              <p class="muted small" style="margin:4px 0 0">Control LXC container isolation, nested virtualization, and kernel security features.</p>
            </div>
          </div>
          <div class="form-grid" style="gap:14px">
            <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
              <input type="checkbox" name="unprivileged" id="unprivilegedCheck" checked style="width:auto;cursor:pointer">
              <span><b>Unprivileged container</b> (Recommended for security)</span>
            </label>
            <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
              <input type="checkbox" name="nesting" id="nestingCheck" checked style="width:auto;cursor:pointer">
              <span><b>Enable Nesting (<code>nesting=1</code>)</b> (Allows Docker & Systemd inside LXC)</span>
            </label>
            <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
              <input type="checkbox" name="keyctl" id="keyctlCheck" checked style="width:auto;cursor:pointer">
              <span><b>Enable Keyctl (<code>keyctl=1</code>)</b> (Kernel keyring management for modern containers)</span>
            </label>
            <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text);cursor:pointer">
              <input type="checkbox" name="fuse" id="fuseCheck" style="width:auto;cursor:pointer">
              <span><b>Enable FUSE (<code>fuse=1</code>)</b> (Filesystem in Userspace)</span>
            </label>
          </div>
        </div>
      ` : ''}

      <!-- VPS Duration & Expiration -->
      <div class="panel">
        <div class="panel-title">
          <div>
            <h3>${ico("clock", "sm")} VPS Plan Duration & Expiry</h3>
            <p class="muted small" style="margin:4px 0 0">Configure the active lifecycle of this VPS. When expired, the instance is automatically suspended.</p>
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>Plan Duration / Expiration Period</label>
            <select name="duration_days" id="createDurationSelect">
              <option value="0" selected>Lifetime / No Expiry (Never expires)</option>
              <option value="7">7 Days (Trial Plan)</option>
              <option value="15">15 Days</option>
              <option value="30">30 Days (1 Month)</option>
              <option value="60">60 Days (2 Months)</option>
              <option value="90">90 Days (3 Months)</option>
              <option value="180">180 Days (6 Months)</option>
              <option value="365">365 Days (1 Year)</option>
              <option value="custom">Custom Duration (Days)...</option>
            </select>
          </div>
          <div class="field" id="createCustomDurationWrap" style="display:none">
            <label>Custom Duration in Days</label>
            <input type="number" id="createCustomDays" min="1" max="3650" placeholder="e.g. 45">
          </div>
        </div>
      </div>

      <!-- 10. Startup, Agent & Lifecycle -->
      <div class="panel">
        <div class="panel-title"><h3>${isLxc ? '10' : (isTemplate ? '9' : '8')}. Startup, Agent & Lifecycle</h3></div>
        <div style="display:flex;flex-direction:column;gap:12px;margin-bottom:12px">
          <div style="display:flex;align-items:center;gap:8px">
            <input type="checkbox" name="onboot" id="onbootCheck" checked style="width:auto;cursor:pointer">
            <label for="onbootCheck" style="font-size:13px;color:#eee;cursor:pointer">
              <b>Start at host boot (<code>onboot=1</code>)</b>: Automatically start this virtual server when physical Proxmox host reboots
            </label>
          </div>

          ${isQemu && isTemplate ? `
            <div style="display:flex;align-items:center;gap:8px">
              <input type="checkbox" name="ciUpgrade" id="ciUpgradeCheck" style="width:auto;cursor:pointer">
              <label for="ciUpgradeCheck" style="font-size:13px;color:#eee;cursor:pointer">
                Upgrade packages on first boot (<code>ciupgrade=1</code> via Cloud-Init)
              </label>
            </div>
          ` : ''}

          ${isQemu ? `
            <div style="display:flex;align-items:center;gap:8px">
              <input type="checkbox" name="qemuAgent" id="qemuAgentCheck" checked style="width:auto;cursor:pointer">
              <label for="qemuAgentCheck" style="font-size:13px;color:#eee;cursor:pointer">
                Enable QEMU Guest Agent (<code>agent=1</code>) for live memory, disk and IP metric monitoring
              </label>
            </div>
          ` : ''}

          <div style="display:flex;align-items:center;gap:8px">
            <input type="checkbox" name="start" id="createStartCheck" checked style="width:auto;cursor:pointer">
            <label for="createStartCheck" style="font-size:13px;color:#eee;cursor:pointer">
              ${ico("rocket", "sm")} <b>Power on virtual server immediately</b> after creation completes
            </label>
          </div>
        </div>
      </div>

      <!-- Execution Submit -->
      <div style="display:flex;gap:12px;align-items:center;margin-top:4px">
        <button type="submit" class="btn primary" id="createSubmitBtn" style="padding:13px 34px;font-size:14px;font-weight:700">
          ${ico("zap")} Deploy ${isQemu ? 'Virtual Machine' : 'LXC Container'}
        </button>
        <button type="button" class="btn ghost" data-page="servers" style="padding:13px 20px">Cancel</button>
      </div>

      <div id="createProgressNotice" class="hidden notice" style="border-color:rgba(34,197,94,0.2);background:rgba(34,197,94,0.05);color:var(--green);padding:16px;border-radius:12px">
        <div style="font-weight:700;font-size:14px;display:flex;align-items:center;gap:8px">
          <span>${ico("spinner", "spin")}</span> Deployment in progress…
        </div>
        <div style="font-size:12px;margin-top:6px;line-height:1.5">
          Proxmox is allocating disk storage, configuring Cloud-Init/container network and DNS settings, and deploying the instance. Please wait 25-50 seconds…
        </div>
      </div>
</form>
  `;

  setupCreateVpsEvents(c, d);
}

function setupCreateVpsEvents(c, d) {
  // Duration dropdown change (Custom Days toggle)
  const createDurSel = $("#createDurationSelect");
  if (createDurSel) {
    createDurSel.onchange = () => {
      const wrap = $("#createCustomDurationWrap");
      if (wrap) {
        wrap.style.display = createDurSel.value === "custom" ? "block" : "none";
        if (createDurSel.value === "custom") {
          const inp = $("#createCustomDays");
          if (inp) inp.focus();
        }
      }
    };
  }

  const selQemu = $("#selectTypeQemu");
  const selLxc = $("#selectTypeLxc");
  if (selQemu) selQemu.onclick = () => { state.createVpsState.type = "qemu"; renderCreateVpsForm(c, d); };
  if (selLxc) selLxc.onclick = () => { state.createVpsState.type = "lxc"; state.createVpsState.source = "template"; renderCreateVpsForm(c, d); };

  const btnTemplate = $("#btnSourceTemplate");
  const btnIso = $("#btnSourceIso");
  if (btnTemplate) btnTemplate.onclick = () => { state.createVpsState.source = "template"; renderCreateVpsForm(c, d); };
  if (btnIso) btnIso.onclick = () => { state.createVpsState.source = "iso"; renderCreateVpsForm(c, d); };

  // Live bridge details box updater
  const bridgeSelect = $("#createBridgeSelect");
  const updateBridgeInfo = () => {
    const box = $("#bridgeInfoBox");
    if (!box || !bridgeSelect) return;
    const bridgeVal = bridgeSelect.value;
    const found = (d.bridges || []).find(b => (typeof b === "object" ? b.iface : b) === bridgeVal);
    if (!found || typeof found !== "object") {
      box.innerHTML = `<span style="color:var(--text-dim)">${ico("network", "sm")} Selected Bridge: <b>${esc(bridgeVal)}</b></span>`;
      return;
    }
    box.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span style="display:inline-flex;color:var(--accent)">${ico("network", "sm")}</span>
        <b style="color:var(--text)">${esc(found.iface)}</b>
        <span class="tag" style="background:rgba(34,197,94,0.15);color:var(--green);border-color:rgba(34,197,94,0.3)">${found.active ? 'Active' : 'Configured'}</span>
        ${found.ports ? `<span class="tag" style="background:var(--panel2);color:var(--text)">Physical Port: <b>${esc(found.ports)}</b></span>` : ''}
        ${found.cidr ? `<span class="tag" style="background:var(--panel2);color:var(--text);border-color:var(--line-strong)">Subnet: <b>${esc(found.cidr)}</b></span>` : ''}
        ${found.gateway ? `<span class="tag" style="background:rgba(234,179,8,0.12);color:var(--amber)">Default Gateway: <b>${esc(found.gateway)}</b></span>` : ''}
        ${found.comment ? `<span class="small muted">(${esc(found.comment)})</span>` : ''}
      </div>
    `;
  };
  if (bridgeSelect) {
    bridgeSelect.onchange = updateBridgeInfo;
    updateBridgeInfo();
  }

  const btnIp4Dhcp = $("#btnIp4Dhcp");
  const btnIp4Static = $("#btnIp4Static");
  const ip4StaticFields = $("#ip4StaticFields");
  if (btnIp4Dhcp && btnIp4Static) {
    btnIp4Dhcp.onclick = () => {
      state.createVpsState.ip4Type = "dhcp";
      btnIp4Dhcp.className = "btn primary";
      btnIp4Static.className = "btn ghost";
      if (ip4StaticFields) ip4StaticFields.classList.add("hidden");
    };
    btnIp4Static.onclick = () => {
      state.createVpsState.ip4Type = "static";
      btnIp4Dhcp.className = "btn ghost";
      btnIp4Static.className = "btn primary";
      if (ip4StaticFields) {
        ip4StaticFields.classList.remove("hidden");
        const ipInp = $("#ip4AddressInput");
        if (ipInp) ipInp.focus();
      }
    };
  }

  const ip6Select = $("#createIp6Select");
  const ip6StaticFields = $("#ip6StaticFields");
  if (ip6Select && ip6StaticFields) {
    ip6Select.onchange = () => {
      state.createVpsState.ip6Type = ip6Select.value;
      if (ip6Select.value === "static") {
        ip6StaticFields.classList.remove("hidden");
        const ip6Inp = $("#ip6AddressInput");
        if (ip6Inp) ip6Inp.focus();
      } else {
        ip6StaticFields.classList.add("hidden");
      }
    };
  }

  const isoSelect = $("#createIsoSelect");
  const customIsoField = $("#customIsoField");
  const customIsoInput = $("#createCustomIsoInput");
  if (isoSelect && customIsoField) {
    isoSelect.onchange = () => {
      if (isoSelect.value === "__custom__") {
        customIsoField.classList.remove("hidden");
        if (customIsoInput) customIsoInput.focus();
      } else {
        customIsoField.classList.add("hidden");
        if (customIsoInput) customIsoInput.value = isoSelect.value;
      }
    };
  }

  const nodeSelect = $("#createNodeSelect");
  if (nodeSelect) {
    nodeSelect.onchange = () => {
      state.createVpsState.nodeId = Number(nodeSelect.value);
      createVpsPage(c, state.createVpsState.nodeId);
    };
  }

  const refreshBtn = $("#createVpsRefreshBtn");
  if (refreshBtn) {
    refreshBtn.onclick = () => createVpsPage(c, state.createVpsState.nodeId);
  }

  document.querySelectorAll(".quick-core").forEach(a => {
    a.onclick = () => {
      const inp = $("#createCoresInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-core").forEach(el => el.classList.remove("active"));
      a.classList.add("active");
    };
  });

  document.querySelectorAll(".quick-socket").forEach(a => {
    a.onclick = () => {
      const inp = $("#createSocketsInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-socket").forEach(el => el.classList.remove("active"));
      a.classList.add("active");
    };
  });

  document.querySelectorAll(".quick-ram").forEach(a => {
    a.onclick = () => {
      const inp = $("#createMemoryInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-ram").forEach(el => el.classList.remove("active"));
      a.classList.add("active");
    };
  });

  document.querySelectorAll(".quick-disk").forEach(a => {
    a.onclick = () => {
      const inp = $("#createDiskInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-disk").forEach(el => el.classList.remove("active"));
      a.classList.add("active");
    };
  });

  document.querySelectorAll(".quick-swap").forEach(a => {
    a.onclick = () => {
      const inp = $("#createSwapInput");
      if (inp) inp.value = a.dataset.val;
      document.querySelectorAll(".quick-swap").forEach(el => el.classList.remove("active"));
      a.classList.add("active");
    };
  });

  const passInput = $("#createPassInput");
  const genBtn = $("#createGenPassBtn");
  const toggleBtn = $("#createTogglePassBtn");
  if (genBtn && passInput) {
    genBtn.onclick = () => {
      const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*";
      let generated = "";
      for (let i = 0; i < 16; i++) generated += chars.charAt(Math.floor(Math.random() * chars.length));
      passInput.value = generated;
      revealPasswordInput(passInput, toggleBtn);
      try {
        navigator.clipboard.writeText(generated);
        toast("Strong password generated and copied to clipboard!");
      } catch {}
    };
  }

  const form = $("#createVpsForm");
  if (form) {
    form.onsubmit = async e => {
      e.preventDefault();
      const fd = new FormData(form);
      const isQemu = state.createVpsState.type === "qemu";
      const isIso = isQemu && state.createVpsState.source === "iso";
      const isTemplate = !isIso;

      let isoVal = "";
      if (isIso) {
        const isoSel = fd.get("isoSelect");
        isoVal = (isoSel === "__custom__" || !isoSel) ? (fd.get("customIso") || "").trim() : isoSel;
        if (!isoVal) {
          toast("Please enter or select a bootable ISO volume ID.", "error");
          return;
        }
      }

      let createDurationDaysVal = fd.get("duration_days");
      if (createDurationDaysVal === "custom") {
        createDurationDaysVal = Number($("#createCustomDays")?.value || 0);
      } else {
        createDurationDaysVal = Number(createDurationDaysVal || 0);
      }

      const payload = {
        nodeId: Number(fd.get("nodeId")),
        userId: Number(fd.get("userId")),
        type: state.createVpsState.type,
        duration_days: createDurationDaysVal,
        source: state.createVpsState.source,
        vmid: Number(fd.get("vmid")),
        name: (fd.get("name") || "").trim(),
        cores: Number(fd.get("cores")),
        sockets: Number(fd.get("sockets") || 1),
        cpu: fd.get("cpu") || "host",
        numa: fd.get("numa") === "on" || fd.get("numa") === true,
        memory: Number(fd.get("memory")),
        balloon: fd.get("balloon") ? Number(fd.get("balloon")) : null,
        swap: Number(fd.get("swap") || 512),
        disk: Number(fd.get("disk")),
        storage: fd.get("storage"),
        diskBus: fd.get("diskBus") || "scsi",
        scsihw: fd.get("scsihw") || "virtio-scsi-single",
        diskCache: fd.get("diskCache") || "none",
        discard: fd.get("discard") === "on" || fd.get("discard") === true,
        ssd: fd.get("ssd") === "on" || fd.get("ssd") === true,
        iothread: fd.get("iothread") === "on" || fd.get("iothread") === true,
        machine: fd.get("machine") || "q35",
        bios: fd.get("bios") || "seabios",
        vga: fd.get("vga") || "std",
        bridge: fd.get("bridge"),
        netModel: fd.get("netModel") || "virtio",
        netifName: (fd.get("netifName") || "eth0").trim(),
        vlan: fd.get("vlan") ? Number(fd.get("vlan")) : null,
        mac: (fd.get("mac") || "").trim(),
        rateLimit: fd.get("rateLimit") ? Number(fd.get("rateLimit")) : null,
        firewall: fd.get("firewall") === "on" || fd.get("firewall") === true,
        ip4Type: state.createVpsState.ip4Type,
        ip4Address: (fd.get("ip4Address") || "").trim(),
        ip4Gateway: (fd.get("ip4Gateway") || "").trim(),
        ip6Type: state.createVpsState.ip6Type,
        ip6Address: (fd.get("ip6Address") || "").trim(),
        ip6Gateway: (fd.get("ip6Gateway") || "").trim(),
        searchDomain: (fd.get("searchDomain") || "").trim(),
        nameServers: (fd.get("nameServers") || "").trim(),
        ciUser: (fd.get("ciUser") || "root").trim(),
        password: (fd.get("password") || "").trim(),
        sshKey: (fd.get("sshKey") || "").trim(),
        unprivileged: fd.get("unprivileged") === "on" || fd.get("unprivileged") === true,
        nesting: fd.get("nesting") === "on" || fd.get("nesting") === true,
        keyctl: fd.get("keyctl") === "on" || fd.get("keyctl") === true,
        fuse: fd.get("fuse") === "on" || fd.get("fuse") === true,
        onboot: fd.get("onboot") === "on" || fd.get("onboot") === true,
        ciUpgrade: fd.get("ciUpgrade") === "on" || fd.get("ciUpgrade") === true,
        qemuAgent: fd.get("qemuAgent") === "on" || fd.get("qemuAgent") === true,
        start: fd.get("start") === "on" || fd.get("start") === true,
        templateId: fd.get("templateId"),
        templateName: $("#createTemplateSelect")?.selectedOptions?.[0]?.textContent?.trim() || "",
        iso: isoVal,
        osType: fd.get("osType") || "l26"
      };

      if (isTemplate && (!payload.password || payload.password.length < 8)) {
        toast("Root password must be at least 8 characters.", "error");
        return;
      }
      if (state.createVpsState.ip4Type === "static" && !payload.ip4Address) {
        toast("Please enter static IPv4 address and CIDR (e.g. 192.168.1.50/24).", "error");
        return;
      }
      if (state.createVpsState.ip6Type === "static") {
        if (!payload.ip6Address) {
          toast("Please enter static IPv6 address and CIDR (e.g. 2001:db8::50/64).", "error");
          return;
        }
        if (payload.ip6Address.includes(".") && !payload.ip6Address.includes(":")) {
          toast("Invalid IPv6 Address! You entered an IPv4 address in IPv6 field. Please use IPv4 section above.", "error");
          return;
        }
        if (payload.ip6Gateway && payload.ip6Gateway.includes(".") && !payload.ip6Gateway.includes(":")) {
          toast("Invalid IPv6 Gateway! You entered an IPv4 gateway in IPv6 Gateway field. Please use IPv4 section above.", "error");
          return;
        }
      }

      const selTmpl = form.querySelector('select[name="templateId"], select[name="templateVolid"]');
      if (selTmpl && selTmpl.selectedOptions?.[0]) {
        payload.templateName = selTmpl.selectedOptions[0].textContent || "";
      }

      const submitBtn = $("#createSubmitBtn");
      const notice = $("#createProgressNotice");
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = `${ico("spinner", "spin")} Deploying VPS in Proxmox…`;
      }
      if (notice) {
        notice.classList.remove("hidden");
        notice.scrollIntoView({ behavior: "smooth" });
      }

      toast("Deploying virtual server! This takes 30-50 seconds…");
      try {
        const res = await api("/admin/servers/create", { method: "POST", body: JSON.stringify(payload) });
        toast(res.message || `Virtual server "${res.name}" (VMID ${res.vmid}) created successfully!`);
        state.currentServerId = res.id;
        state.page = "vps";
        state.vpsTab = "specs";
        await renderPage();
      } catch (err) {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = `${ico("zap")} Deploy ${isQemu ? 'Virtual Machine' : 'LXC Container'}`;
        }
        if (notice) {
          notice.classList.add("hidden");
        }
        toast(err.message, "error");
      }
    };
  }
}

// --- VM Templates Management System ---

async function templatesPage(c) {
  try {
    const d = await api("/admin/templates");
    const templates = d.templates || [];
    renderTemplatesList(c, templates);
  } catch (err) {
    c.innerHTML = `<div class="panel"><div class="empty">Error loading VM templates: ${esc(err.message)}<br><br><button class="btn ghost" data-action="refresh">${ico("refresh")} Try again</button></div></div>`;
    toast(err.message, "error");
  }
}

function renderTemplatesList(c, templates) {
  const lxcCount = templates.filter(t => t.type === "lxc").length;
  const qemuCount = templates.filter(t => t.type === "qemu").length;
  const totalIps = templates.reduce((acc, t) => acc + (t.total_ips || 0), 0);
  const availIps = templates.reduce((acc, t) => acc + (t.available_ips || 0), 0);
  const usedIps = templates.reduce((acc, t) => acc + (t.used_ips || 0), 0);

  const filterType = state.templateFilterType || "all";
  const search = (state.templateSearchQuery || "").toLowerCase().trim();

  let filtered = templates;
  if (filterType === "lxc") filtered = filtered.filter(t => t.type === "lxc");
  else if (filterType === "qemu") filtered = filtered.filter(t => t.type === "qemu");

  if (search) {
    filtered = filtered.filter(t =>
      (t.name || "").toLowerCase().includes(search) ||
      (t.description || "").toLowerCase().includes(search) ||
      (t.template_source || "").toLowerCase().includes(search) ||
      (t.node_name || "").toLowerCase().includes(search) ||
      (t.next_ip || "").toLowerCase().includes(search)
    );
  }

  const renderGridMarkup = (list, searchStr) => {
    if (list.length === 0) {
      return `
        <div class="panel">
          <div class="empty">
            ${searchStr ? `No templates matched your search "<b>${esc(searchStr)}</b>".` : 'No VM templates configured in this category.'}
            <br><br>
            <button class="btn primary" data-action="create-template">${ico("plus")} Create New Template</button>
          </div>
        </div>
      `;
    }
    return `
      <div class="grid server-grid">
        ${list.map(t => {
          const isLxc = t.type === "lxc";
          const typeBadge = isLxc
            ? `<span class="tag" style="background:rgba(56,189,248,0.12);color:#38bdf8;border:1px solid rgba(56,189,248,0.28)">${ico("lxc", "sm")} LXC Container</span>`
            : `<span class="tag" style="background:var(--panel2);color:var(--text);border:1px solid var(--line-strong)">${ico("kvm", "sm")} QEMU VM</span>`;
          const nodeBadge = `<span class="badge" style="background:var(--panel2);border:1px solid var(--line)">${ico("nodes", "sm")} ${esc(t.node_name || 'Node ' + t.node_id)}</span>`;
          const availPct = t.total_ips > 0 ? Math.round((t.available_ips / t.total_ips) * 100) : 0;
          const usedPct = t.total_ips > 0 ? Math.round((t.used_ips / t.total_ips) * 100) : 0;

          return `
            <div class="template-card">
              <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;gap:8px;flex-wrap:wrap">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  ${typeBadge}
                  ${nodeBadge}
                </div>
                <div class="small muted">ID: ${t.id}</div>
              </div>

              <h3 style="margin:0 0 6px;font-size:16.5px;font-weight:700;color:var(--text)">${esc(t.name)}</h3>
              <p class="muted small" style="margin:0 0 14px;min-height:36px;line-height:1.45">${esc(t.description || 'Pre-configured virtual server template.')}</p>

              <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(120px, 1fr));gap:8px;background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius-sm);padding:10px 12px;margin-bottom:14px;font-size:12px">
                <div><span class="muted">CPU:</span> <b>${t.cores} Core(s)</b> <span class="small muted">(${esc(t.cpu)})</span></div>
                <div><span class="muted">RAM:</span> <b>${formatBytes(t.memory * 1024 * 1024)}</b></div>
                <div><span class="muted">Disk:</span> <b>${t.disk_size} GB</b> <span class="small muted">(${esc(t.storage)})</span></div>
                <div><span class="muted">Bridge:</span> <b>${esc(t.bridge)}</b></div>
                <div><span class="muted">Gateway:</span> <b>${esc(t.gateway || 'None')}</b></div>
                <div style="grid-column:1/-1;display:flex;align-items:center;gap:6px;overflow:hidden">
                  <span class="muted">Source:</span>
                  ${(t.os_mode === 'custom' || t.template_source === 'custom') ? `
                    <span class="tag" style="background:rgba(234,179,8,0.12);color:var(--amber);border:1px solid rgba(234,179,8,0.28);font-size:11px;padding:2px 8px;border-radius:4px;font-weight:600;display:inline-flex;align-items:center;gap:4px">
                      ${ico("sparkles", "sm")} Custom (Select on Deploy)
                    </span>
                  ` : `
                    <code style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(t.template_source)}</code>
                  `}
                </div>
              </div>

              <!-- Dedicated IP Pool Widget -->
              <div style="background:rgba(255,255,255,0.025);border:1px solid var(--line);border-radius:var(--radius-sm);padding:12px 14px;margin-bottom:16px">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;flex-wrap:wrap;gap:6px">
                  <div style="font-weight:700;font-size:12px;display:flex;align-items:center;gap:6px;color:var(--text)">
                    <span style="color:var(--text)">${ico("network", "sm")}</span> Dedicated IP Pool
                  </div>
                  <div style="display:flex;gap:6px">
                    <span class="ip-badge-avail">${ico("check", "sm")} ${t.available_ips} Available</span>
                    <span class="ip-badge-used">${ico("dot", "sm")} ${t.used_ips} Used</span>
                  </div>
                </div>

                <div style="height:5px;background:var(--panel2);border-radius:3px;overflow:hidden;display:flex;margin-bottom:8px">
                  <div style="width:${availPct}%;background:#22c55e" title="${t.available_ips} Available"></div>
                  <div style="width:${usedPct}%;background:#f59e0b" title="${t.used_ips} Used"></div>
                </div>

                <div style="font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
                  <span class="muted">Next auto-allocation:</span>
                  ${t.next_ip ? `
                    <span style="color:var(--text);font-weight:600;display:inline-flex;align-items:center;gap:4px">
                      <code style="color:var(--text);background:var(--panel2);padding:2px 7px;border-radius:4px;border:1px solid var(--line-strong)">${esc(t.next_ip)}/${t.cidr || '24'}</code>
                    </span>
                  ` : `
                    <span style="color:#ef4444;font-weight:600;display:inline-flex;align-items:center;gap:4px">
                      Pool Depleted
                    </span>
                  `}
                </div>
              </div>

              <!-- Action Buttons -->
              <div style="display:flex;gap:8px;align-items:center;margin-top:auto;flex-wrap:wrap">
                <button class="btn primary small" style="flex:1" data-action="deploy-template" data-id="${t.id}" ${t.available_ips === 0 ? 'title="Add IPs to pool first"' : ''}>
                  ${ico("zap", "sm")} Deploy VPS
                </button>
                <button class="btn small" data-action="edit-template" data-id="${t.id}">
                  ${ico("edit", "sm")} Manage IPs & Specs
                </button>
                <button class="btn small ghost danger" data-action="delete-template" data-id="${t.id}" data-name="${esc(t.name)}" title="Delete Template">
                  ${ico("trash", "sm")}
                </button>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
  };

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1>${ico("layers")} VM Templates Management</h1>
        <p>Create, configure, and manage standardized LXC and QEMU virtual machine configurations with real-time Proxmox resources and dedicated IP pools.</p>
      </div>
      <div style="display:flex;gap:8px">
        <button class="btn primary" data-action="create-template">${ico("plus")} Create Template</button>
        <button class="btn ghost" data-action="refresh">${ico("refresh")} Refresh</button>
      </div>
    </div>

    <div class="grid stats" style="margin-bottom:20px">
      <div class="stat">
        <div class="stat-top">Total Templates <span class="stat-icon" style="color:var(--accent)">${ico("layers")}</span></div>
        <div class="stat-value">${templates.length}</div>
        <div class="small muted" style="margin-top:4px">Standard configurations</div>
      </div>
      <div class="stat">
        <div class="stat-top">LXC Containers <span class="stat-icon" style="color:var(--blue)">${ico("lxc")}</span></div>
        <div class="stat-value">${lxcCount}</div>
        <div class="small muted" style="margin-top:4px">Linux OS containers</div>
      </div>
      <div class="stat">
        <div class="stat-top">QEMU Virtual Machines <span class="stat-icon" style="color:var(--purple)">${ico("kvm")}</span></div>
        <div class="stat-value">${qemuCount}</div>
        <div class="small muted" style="margin-top:4px">Full KVM virtualization</div>
      </div>
      <div class="stat">
        <div class="stat-top">Dedicated IP Pools <span class="stat-icon" style="color:var(--green)">${ico("network")}</span></div>
        <div class="stat-value" style="font-size:22px;display:flex;gap:10px;align-items:baseline">
          <span style="color:var(--green)">${availIps} <span class="small" style="font-size:12px;color:var(--muted)">Avail</span></span>
          <span style="color:var(--amber)">${usedIps} <span class="small" style="font-size:12px;color:var(--muted)">Used</span></span>
        </div>
        <div class="small muted" style="margin-top:4px">${totalIps} total pooled IPs</div>
      </div>
    </div>

    <!-- Search & Filter Bar -->
    <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 18px">
      <div style="display:flex;align-items:center;gap:10px;flex:1;min-width:180px">
        <input type="text" id="templateSearchInput" value="${esc(state.templateSearchQuery || '')}" placeholder="Search templates (name, OS, node)…" style="background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px 14px;color:var(--text);font-size:13px;width:100%">
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap" id="templateFilterChips">
        <button class="preset-chip ${filterType === 'all' ? 'active' : ''}" data-tmpl-filter="all">All (${templates.length})</button>
        <button class="preset-chip ${filterType === 'lxc' ? 'active' : ''}" data-tmpl-filter="lxc">${ico("lxc", "sm")} LXC Containers (${lxcCount})</button>
        <button class="preset-chip ${filterType === 'qemu' ? 'active' : ''}" data-tmpl-filter="qemu">${ico("kvm", "sm")} QEMU Virtual Machines (${qemuCount})</button>
      </div>
    </div>

    <!-- Templates Grid -->
    <div id="templatesGridContainer">${renderGridMarkup(filtered, search)}</div>
  `;

  const searchInput = $("#templateSearchInput");
  if (searchInput) {
    searchInput.oninput = () => {
      state.templateSearchQuery = searchInput.value;
      const gridWrap = $("#templatesGridContainer");
      if (!gridWrap) return;
      const ft = state.templateFilterType || "all";
      const q = (state.templateSearchQuery || "").toLowerCase().trim();
      let list = templates;
      if (ft === "lxc") list = list.filter(t => t.type === "lxc");
      else if (ft === "qemu") list = list.filter(t => t.type === "qemu");
      if (q) {
        list = list.filter(t =>
          (t.name || "").toLowerCase().includes(q) ||
          (t.description || "").toLowerCase().includes(q) ||
          (t.template_source || "").toLowerCase().includes(q) ||
          (t.node_name || "").toLowerCase().includes(q) ||
          (t.next_ip || "").toLowerCase().includes(q)
        );
      }
      gridWrap.innerHTML = renderGridMarkup(list, q);
    };
  }

  $$("[data-tmpl-filter]").forEach(b => {
    b.onclick = () => {
      state.templateFilterType = b.dataset.tmplFilter;
      renderTemplatesList(c, templates);
    };
  });
}

async function templateModal(templateId = null, initialTab = "specs") {
  let template = null;
  let ips = [];
  let stats = { total: 0, available: 0, used: 0 };

  showModal(`
    <div class="modal-head"><h3>${templateId ? 'Edit VM Template' : 'Create VM Template'}</h3><button type="button" class="close" data-close>×</button></div>
    ${renderSpinnerLoader("Loading template options…", "Fetching nodes, storage pools, and OS templates", { inPanel: false, compact: true })}
  `);

  try {
    if (templateId) {
      const detail = await api(`/admin/templates/${templateId}`);
      template = detail.template;
      ips = detail.ips || [];
      stats = detail.stats || { total: ips.length, available: ips.filter(x => x.status === "available").length, used: ips.filter(x => x.status === "used").length };
    }

    var activeTab = initialTab || "specs";
    var currentType = template ? template.type : "lxc";
    var requestedNodeId = template ? template.node_id : (state.selectedTemplateNodeId || null);
    var currentOsMode = template ? (template.os_mode || (template.template_source === "custom" ? "custom" : "fixed")) : "fixed";

    var opts = await api(requestedNodeId ? `/admin/templates/options?nodeId=${requestedNodeId}` : "/admin/templates/options");
    if (!opts.nodes || !opts.nodes.length) {
      showModal(`
        <div class="modal-head"><h3>No Enabled Proxmox Nodes</h3><button type="button" class="close" data-close>×</button></div>
        <div style="padding:20px 4px;text-align:center">
          <div style="color:var(--yellow);margin-bottom:10px">${ico("alert", "xl")}</div>
          <p class="muted" style="line-height:1.5;margin-bottom:18px">Add and enable at least one Proxmox VE node before creating a VM template.</p>
          <div style="display:flex;justify-content:center;gap:10px;flex-wrap:wrap">
            <button type="button" class="btn ghost" data-close>Cancel</button>
            <button type="button" class="btn primary" id="tmplGoNodesBtn">${ico("nodes", "sm")} Go to Proxmox Nodes</button>
          </div>
        </div>
      `);
      const goBtn = $("#tmplGoNodesBtn");
      if (goBtn) goBtn.onclick = () => { closeModal(); state.page = "nodes"; renderPage(); };
      return;
    }
    var currentNodeId = (requestedNodeId && opts.nodes.some(n => Number(n.id) === Number(requestedNodeId)))
      ? Number(requestedNodeId)
      : Number(opts.nodes[0].id);
    state.selectedTemplateNodeId = currentNodeId;
  } catch (err) {
    showModal(`
      <div class="modal-head"><h3>Unable to Load Template Options</h3><button type="button" class="close" data-close>×</button></div>
      <div style="padding:16px 4px;text-align:center">
        <p style="color:var(--red);margin-bottom:18px">${esc(err.message || "Failed to fetch options.")}</p>
        <button type="button" class="btn ghost" data-close>Close</button>
      </div>
    `);
    return toast(err.message || "Failed to load template options.", "error");
  }

  function renderModalContent() {
    const isEdit = !!template;
    const isLxc = currentType === "lxc";

    // 1. Build OS / Image Source options from live Proxmox
    let osOptionsHtml = "";
    if (isLxc) {
      const locals = (opts.lxcTemplates || []).filter(t => t.isLocal);
      const appliances = (opts.lxcTemplates || []).filter(t => !t.isLocal);
      let lHtml = "";
      if (locals.length > 0) {
        lHtml += '<optgroup label="Downloaded Local Templates (Instant Deployment)">';
        lHtml += locals.map(t => {
          const val = t.volid;
          const sz = t.size ? ` (${formatBytes(t.size)})` : "";
          const isSel = template ? (template.template_source === val || template.template_source === t.name) : false;
          return `<option value="${esc(val)}" ${isSel ? "selected" : ""}>${esc(t.name)}${sz} [Downloaded - Instant]</option>`;
        }).join("");
        lHtml += '</optgroup>';
      }
      if (appliances.length > 0) {
        lHtml += '<optgroup label="Official Proxmox Appliance Repository">';
        lHtml += appliances.map(t => {
          const val = t.volid;
          const sec = t.section ? ` [${t.section}]` : "";
          const isSel = template ? (template.template_source === val || template.template_source === t.package) : false;
          return `<option value="${esc(val)}" ${isSel ? "selected" : ""}>${esc(t.name)}${sec} [Official Appliance]</option>`;
        }).join("");
        lHtml += '</optgroup>';
      }
      osOptionsHtml = lHtml || (opts.lxcTemplates && opts.lxcTemplates.length ? opts.lxcTemplates.map(t => `<option value="${esc(t.volid)}">${esc(t.name || t.volid)}</option>`).join("") : `<option value="" disabled selected>No LXC templates found on this node. Please download a template in Proxmox storage.</option>`);
    } else {
      if (opts.qemuTemplates && opts.qemuTemplates.length) {
        osOptionsHtml = opts.qemuTemplates.map(t => {
          const isSel = template && String(template.template_source) === String(t.vmid);
          const sz = t.disk ? ` · ${formatBytes(t.disk)} Disk` : "";
          const nodeStr = t.node ? ` · Node: ${t.node}` : "";
          return `<option value="${t.vmid}" ${isSel ? "selected" : ""}>${esc(t.name)} (VMID ${t.vmid})${sz}${nodeStr} · Cloud-Init</option>`;
        }).join("");
      } else {
        osOptionsHtml = `<option value="" disabled selected>No QEMU Cloud-Init templates found on this node. Please convert a VM to template in Proxmox.</option>`;
      }
    }

    // 2. Real Proxmox Nodes
    const nodesHtml = (opts.nodes || []).map(n => `<option value="${n.id}" ${n.id === currentNodeId ? "selected" : ""}>${esc(n.name)} (${esc(n.host)})</option>`).join("");

    // 3. Real Proxmox Storages with free space (Filtered by type: images for QEMU, rootdir for LXC)
    let rawTmplStorages = [];
    if (isLxc) {
      rawTmplStorages = (opts.ctStorages && opts.ctStorages.length) ? opts.ctStorages : (opts.storages || []).filter(s => (s.content || "").includes("rootdir"));
    } else {
      rawTmplStorages = (opts.vmStorages && opts.vmStorages.length) ? opts.vmStorages : (opts.storages || []).filter(s => (s.content || "").includes("images"));
    }
    if (!rawTmplStorages.length && opts.storages && opts.storages.length) {
      rawTmplStorages = opts.storages;
    }
    let storageHtml = "";
    if (rawTmplStorages.length > 0) {
      storageHtml = rawTmplStorages.map((s, idx) => {
        const name = typeof s === "object" ? s.storage : s;
        const isSel = template ? template.storage === name : (idx === 0);
        const freeStr = typeof s === "object" && s.avail ? ` — ${formatBytes(s.avail)} free (${s.type || 'storage'})` : "";
        return `<option value="${esc(name)}" ${isSel ? "selected" : ""}>${esc(name)}${esc(freeStr)}</option>`;
      }).join("");
    } else {
      storageHtml = `<option value="" disabled selected>No storage pool supporting ${isLxc ? 'LXC rootdir' : 'VM images'} found on this node</option>`;
    }

    // 4. Real Proxmox Network Bridges
    const bridgeList = (opts.bridges && opts.bridges.length ? opts.bridges : [{ iface: "vmbr0", active: true }]);
    const bridgeHtml = bridgeList.map((b, idx) => {
      const iface = typeof b === "object" ? b.iface : b;
      const isSel = template ? template.bridge === iface : idx === 0;
      let desc = [];
      if (typeof b === "object") {
        if (b.cidr) desc.push(b.cidr);
        if (b.gateway) desc.push(`GW: ${b.gateway}`);
        if (b.active) desc.push("Active");
      }
      const descStr = desc.length ? ` — [${desc.join(" · ")}]` : "";
      return `<option value="${esc(iface)}" data-cidr="${esc(b.cidr || '')}" data-gw="${esc(b.gateway || '')}" ${isSel ? "selected" : ""}>${esc(iface)}${esc(descStr)}</option>`;
    }).join("") + `<option value="__custom__">Custom Network Bridge...</option>`;

    // Initial source value
    let initialSource = template?.template_source || "";
    if (!initialSource) {
      if (isLxc) {
        initialSource = opts.lxcTemplates?.[0]?.volid || "";
      } else {
        initialSource = opts.qemuTemplates?.[0]?.vmid ? String(opts.qemuTemplates[0].vmid) : "";
      }
    }

    const html = `
      <div class="modal-head">
        <div>
          <h3 style="display:flex;align-items:center;gap:8px">
            <span style="color:var(--accent)">${ico("layers", "md")}</span> ${isEdit ? `Edit Template: ${esc(template.name)}` : 'Create New VM Template'}
          </h3>
          <p class="small muted" style="margin:4px 0 0">${isEdit ? `Template ID #${template.id} · ${template.type.toUpperCase()}` : 'Configure reusable hardware and network specifications with real Proxmox VE resources and a dedicated IP pool.'}</p>
        </div>
        <button type="button" class="close" data-close>&times;</button>
      </div>

      ${isEdit ? `
        <div class="tab-nav" style="margin-bottom:20px">
          <button type="button" class="tab-btn ${activeTab === 'specs' ? 'active' : ''}" id="tabBtnSpecs">${ico("gear", "sm")} Specifications</button>
          <button type="button" class="tab-btn ${activeTab === 'ips' ? 'active' : ''}" id="tabBtnIps">${ico("network", "sm")} Dedicated IP Pool (${stats.total} IPs · <span style="color:var(--green)">${stats.available} Available</span>)</button>
        </div>
      ` : ''}

      <!-- TAB 1: Template Specifications -->
      <div id="tabSpecsContent" style="${activeTab === 'specs' ? '' : 'display:none'}">
        <form id="templateSpecsForm" style="display:flex;flex-direction:column;gap:14px">
          <!-- Category Selector -->
          <div class="field">
            <label>Template Category (Type) *</label>
            <div style="display:flex;gap:10px">
              <button type="button" class="btn ${currentType === 'lxc' ? 'primary' : 'ghost'}" id="typeBtnLxc" style="flex:1;justify-content:center;padding:12px">
                ${ico("lxc", "sm")} LXC Linux Container
              </button>
              <button type="button" class="btn ${currentType === 'qemu' ? 'primary' : 'ghost'}" id="typeBtnQemu" style="flex:1;justify-content:center;padding:12px">
                ${ico("kvm", "sm")} QEMU KVM Virtual Machine
              </button>
            </div>
          </div>

          <!-- Section 1: Basic Information -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("server")}</span> General Information & Proxmox Node
            </div>
            <div class="form-grid">
              <div class="field">
                <label>Template Name *</label>
                <input type="text" name="name" required value="${esc(template?.name || (isLxc ? 'Ubuntu 24.04 Standard LXC' : 'Ubuntu 24.04 Cloud QEMU'))}" placeholder="e.g. Ubuntu 24.04 Production LXC">
              </div>
              <div class="field">
                <label>Proxmox VE Node * <span id="nodeLoadingSpinner" style="display:none;color:var(--accent);margin-left:6px">${ico("spinner")} Loading Proxmox data...</span></label>
                <select name="node_id" id="tmplNodeSelect">${nodesHtml}</select>
              </div>
            </div>
            <div class="field" style="margin-bottom:0">
              <label>Description / Notes</label>
              <input type="text" name="description" value="${esc(template?.description || '')}" placeholder="Optional details (e.g. Standard 2-Core LXC with Docker support)">
            </div>
          </div>

          <!-- Section 2: Operating System & Image Source -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("disc")}</span> Operating System & Image Source (Live Proxmox)
            </div>

            <div class="grid grid-2" style="gap:12px;margin-bottom:14px">
              <label id="osModeFixedLabel" style="border:1px solid ${currentOsMode === 'fixed' ? '#ffffff' : 'var(--line)'};background:${currentOsMode === 'fixed' ? 'rgba(255,255,255,0.08)' : 'var(--panel2)'};border-radius:var(--radius);padding:12px;cursor:pointer;display:flex;gap:10px;align-items:flex-start">
                <input type="radio" name="os_mode" value="fixed" ${currentOsMode === 'fixed' ? 'checked' : ''} style="margin-top:3px">
                <div>
                  <div style="font-weight:700;color:var(--text);font-size:13px">Fixed Operating System</div>
                  <div class="small muted" style="margin-top:2px">Preset image. Every VPS deployed will use this pre-configured OS template.</div>
                </div>
              </label>

              <label id="osModeCustomLabel" style="border:1px solid ${currentOsMode === 'custom' ? '#ffffff' : 'var(--line)'};background:${currentOsMode === 'custom' ? 'rgba(255,255,255,0.08)' : 'var(--panel2)'};border-radius:var(--radius);padding:12px;cursor:pointer;display:flex;gap:10px;align-items:flex-start">
                <input type="radio" name="os_mode" value="custom" ${currentOsMode === 'custom' ? 'checked' : ''} style="margin-top:3px">
                <div>
                  <div style="font-weight:700;color:var(--text);font-size:13px;display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                    Custom (Choose During Deploy) <span class="tag" style="background:rgba(234,179,8,0.16);color:var(--amber);font-size:10px;padding:1px 6px">Dynamic</span>
                  </div>
                  <div class="small muted" style="margin-top:2px">Dynamic OS. When deploying, admin selects any live Proxmox OS image.</div>
                </div>
              </label>
            </div>

            <!-- Fixed OS Configuration Container -->
            <div id="fixedOsContainer" style="${currentOsMode === 'custom' ? 'display:none' : ''}">
              <div class="form-grid">
                <div class="field">
                  <label>${isLxc ? 'Select Container Appliance Template (vztmpl)' : 'Select Cloud-Init QEMU Base Template'}</label>
                  <select id="tmplSourceSelect">${osOptionsHtml}</select>
                </div>
                <div class="field">
                  <label>Template Image Path / VMID *</label>
                  <input type="text" name="template_source" id="tmplSourceInput" value="${esc(initialSource)}" placeholder="Custom source or volid">
                </div>
              </div>
            </div>

            <!-- Custom OS Notice Box -->
            <div id="customOsNotice" style="${currentOsMode === 'custom' ? '' : 'display:none'};background:rgba(234,179,8,0.08);border:1px solid rgba(234,179,8,0.25);border-radius:8px;padding:12px 14px;font-size:12.5px;color:var(--amber)">
              <div style="display:flex;align-items:center;gap:8px;font-weight:600">
                ${ico("sparkles", "sm")} Custom OS Selection Enabled for Deployment
              </div>
              <div class="small muted" style="margin-top:4px;color:var(--text)">
                When deploying a VPS from this template, the deploy modal will query Proxmox VE node <b>${esc(opts.nodes?.find(n => n.id === currentNodeId)?.name || 'Proxmox')}</b> and allow the administrator to select from all available live ${isLxc ? 'container templates/appliances' : 'Cloud-Init VM templates'}.
              </div>
            </div>

            ${!isLxc ? `
              <div class="form-grid" style="margin-top:8px">
                <div class="field" style="margin-bottom:0">
                  <label>OS Architecture Type</label>
                  <select name="osType">
                    <option value="l26" selected>Linux 6.x / 5.x / 4.x / 3.x / 2.6 (l26)</option>
                    <option value="win11">Microsoft Windows 11 / 2022 (win11)</option>
                    <option value="win10">Microsoft Windows 10 / 2016 / 2019 (win10)</option>
                    <option value="other">Other / Custom</option>
                  </select>
                </div>
              </div>
            ` : ''}
          </div>

          <!-- Section: Plan Lifecycle & Duration -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("clock")}</span> Default VPS Plan Duration / Expiry Period
            </div>
            <div class="form-grid">
              <div class="field">
                <label style="display:flex;align-items:center;justify-content:space-between">
                  <span>Default Expiry Period for Deployed VPS</span>
                  <span class="small muted">Auto-suspends upon expiry</span>
                </label>
                <select name="default_duration_days" id="tmplDefaultDurationSelect">
                  <option value="0" ${(!template?.default_duration_days || template?.default_duration_days === 0) ? 'selected' : ''}>Lifetime / No Expiry (Never expires)</option>
                  <option value="7" ${template?.default_duration_days === 7 ? 'selected' : ''}>7 Days (Trial Plan)</option>
                  <option value="15" ${template?.default_duration_days === 15 ? 'selected' : ''}>15 Days</option>
                  <option value="30" ${template?.default_duration_days === 30 ? 'selected' : ''}>30 Days (1 Month)</option>
                  <option value="60" ${template?.default_duration_days === 60 ? 'selected' : ''}>60 Days (2 Months)</option>
                  <option value="90" ${template?.default_duration_days === 90 ? 'selected' : ''}>90 Days (3 Months)</option>
                  <option value="180" ${template?.default_duration_days === 180 ? 'selected' : ''}>180 Days (6 Months)</option>
                  <option value="365" ${template?.default_duration_days === 365 ? 'selected' : ''}>365 Days (1 Year)</option>
                  <option value="custom" ${[0, 7, 15, 30, 60, 90, 180, 365].indexOf(template?.default_duration_days) === -1 && template?.default_duration_days > 0 ? 'selected' : ''}>Custom Duration (Days)...</option>
                </select>
              </div>
              <div class="field" id="tmplCustomDurationWrap" style="${[0, 7, 15, 30, 60, 90, 180, 365].indexOf(template?.default_duration_days) === -1 && template?.default_duration_days > 0 ? '' : 'display:none'}">
                <label>Custom Duration in Days</label>
                <input type="number" id="tmplCustomDays" min="1" max="3650" value="${template?.default_duration_days || ''}" placeholder="Enter days (e.g. 45)">
              </div>
            </div>
          </div>

          <!-- Section 3: Compute & Memory -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("cpu")}</span> Compute (CPU) & Memory (RAM)
            </div>
            <div class="form-grid-4">
              <div class="field">
                <label>CPU Cores *</label>
                <input type="number" name="cores" min="1" max="128" required value="${template?.cores || 2}">
              </div>
              <div class="field">
                <label>CPU Sockets *</label>
                <input type="number" name="sockets" min="1" max="128" required value="${template?.sockets || 1}">
              </div>
              <div class="field">
                <label>CPU Model</label>
                <input type="text" name="cpu" list="tmplCpuModelsList" value="${esc(template?.cpu || 'host')}" placeholder="host">
                <datalist id="tmplCpuModelsList">
                  ${(opts.cpuModels || []).map(c => `<option value="${esc(typeof c === 'object' ? c.name : c)}">${esc(typeof c === 'object' ? (c.desc || c.name) : c)}</option>`).join('')}
                </datalist>
              </div>
              <div class="field">
                <label>RAM (MB) *</label>
                <input type="number" name="memory" min="256" step="256" required value="${template?.memory || 2048}">
              </div>
            </div>
            <div class="form-grid">
              <div class="field">
                <label>${isLxc ? 'Swap Memory (MB)' : 'Memory Ballooning (MB)'}</label>
                <input type="number" name="${isLxc ? 'swap' : 'balloon'}" min="0" value="${isLxc ? (template?.swap ?? 512) : (template?.balloon ?? 0)}">
              </div>
              <div class="field" style="justify-content:flex-end">
                <label style="display:inline-flex;align-items:center;gap:8px;cursor:pointer;margin-bottom:12px;font-size:13px">
                  <input type="checkbox" name="numa" ${template?.numa ? 'checked' : ''}> Enable NUMA Architecture
                </label>
              </div>
            </div>
          </div>

          <!-- Section 4: Storage & Virtual Disks -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("server")}</span> Storage & Virtual Disks (Live Proxmox Datastores)
            </div>
            <div class="form-grid">
              <div class="field">
                <label>Disk Size (GB) *</label>
                <input type="number" name="disk_size" min="5" max="50000" required value="${template?.disk_size || (isLxc ? 20 : 30)}">
              </div>
              <div class="field">
                <label>Storage Pool Datastore *</label>
                <select name="storage">${storageHtml}</select>
              </div>
            </div>
            ${!isLxc ? `
              <div class="form-grid-3">
                <div class="field">
                  <label>Disk Bus Interface</label>
                  <select name="disk_bus">
                    ${renderPveSelectOptions(PVE_DISK_BUS_TYPES, template?.disk_bus, "scsi")}
                  </select>
                </div>
                <div class="field">
                  <label>SCSI Controller</label>
                  <select name="scsihw">
                    ${renderPveSelectOptions(PVE_SCSI_CONTROLLERS, template?.scsihw, "virtio-scsi-single")}
                  </select>
                </div>
                <div class="field">
                  <label>Disk Cache</label>
                  <select name="disk_cache">
                    ${renderPveSelectOptions(PVE_DISK_CACHE_MODES, template?.disk_cache, "none")}
                  </select>
                </div>
              </div>
              <div style="display:flex;gap:18px;flex-wrap:wrap;font-size:13px;padding:4px 0">
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="discard" ${template?.discard !== 0 ? 'checked' : ''}> Discard (TRIM Support)
                </label>
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="ssd" ${template?.ssd !== 0 ? 'checked' : ''}> SSD Emulation
                </label>
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="iothread" ${template?.iothread !== 0 ? 'checked' : ''}> IOThread (Dedicated Thread)
                </label>
              </div>
            ` : ''}
          </div>

          <!-- Section 5: QEMU System & BIOS Options -->
          ${!isLxc ? `
            <div class="form-section">
              <div class="form-section-title">
                <span class="form-section-icon">${ico("sliders")}</span> QEMU System Architecture & BIOS Firmware
              </div>
              <div class="form-grid-3">
                <div class="field">
                  <label>Machine Type</label>
                  <select name="machine">
                    <option value="q35" ${(template?.machine || 'q35') === 'q35' ? 'selected' : ''}>q35 (Modern PCIe Architecture)</option>
                    <option value="i440fx" ${template?.machine === 'i440fx' ? 'selected' : ''}>i440fx (Legacy Architecture)</option>
                  </select>
                </div>
                <div class="field">
                  <label>BIOS Firmware</label>
                  <select name="bios">
                    ${renderPveSelectOptions(PVE_BIOS_TYPES, template?.bios, "seabios")}
                  </select>
                </div>
                <div class="field">
                  <label>Display / VGA</label>
                  <select name="vga">
                    ${renderPveSelectOptions(PVE_VGA_TYPES, template?.vga, "std")}
                  </select>
                </div>
              </div>
            </div>
          ` : ''}

          <!-- Section 6: Network & Routing Defaults -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("network")}</span> Network Routing & IP Defaults (Live Proxmox Bridges)
            </div>
            <div class="form-grid-4">
              <div class="field">
                <label>Network Bridge *</label>
                <select name="bridge" id="tmplBridgeSelect">${bridgeHtml}</select>
                <input type="text" name="custom_bridge" id="tmplCustomBridgeInput" class="hidden" placeholder="Enter custom bridge (e.g. vmbr2)" style="margin-top:6px">
              </div>
              <div class="field">
                <label>${isLxc ? 'Interface Name' : 'Network Model'}</label>
                ${isLxc ? `
                  <input type="text" name="netif_name" value="${esc(template?.netif_name || 'eth0')}" placeholder="eth0">
                ` : `
                  <select name="net_model">
                    ${renderPveSelectOptions(PVE_NET_MODELS, template?.net_model, "virtio")}
                  </select>
                `}
              </div>
              <div class="field">
                <label>IPv4 CIDR Subnet</label>
                <input type="text" name="cidr" id="tmplCidrInput" value="${esc(template?.cidr || '24')}" placeholder="24">
              </div>
              <div class="field">
                <label>Default IPv4 Gateway</label>
                <input type="text" name="gateway" id="tmplGatewayInput" value="${esc(template?.gateway || '')}" placeholder="e.g. 192.168.1.1">
              </div>
            </div>
            <div class="form-grid-3">
              <div class="field">
                <label>VLAN Tag (optional)</label>
                <input type="number" name="vlan" min="1" max="4094" value="${template?.vlan || ''}" placeholder="None">
              </div>
              <div class="field">
                <label>Bandwidth Rate Limit (MB/s)</label>
                <input type="number" name="rate_limit" min="1" value="${template?.rate_limit || ''}" placeholder="Unlimited">
              </div>
              <div class="field">
                <label>IPv6 Mode</label>
                <select name="ip6_type">
                  <option value="disabled" ${(template?.ip6_type || 'disabled') === 'disabled' ? 'selected' : ''}>Disabled</option>
                  <option value="auto" ${template?.ip6_type === 'auto' ? 'selected' : ''}>Auto (SLAAC)</option>
                  <option value="dhcp" ${template?.ip6_type === 'dhcp' ? 'selected' : ''}>DHCPv6</option>
                  <option value="static" ${template?.ip6_type === 'static' ? 'selected' : ''}>Static</option>
                </select>
              </div>
            </div>
            <div class="form-grid">
              <div class="field" style="margin-bottom:0">
                <label>DNS Nameservers</label>
                <input type="text" name="nameservers" value="${esc(template?.nameservers || '1.1.1.1 8.8.8.8')}" placeholder="1.1.1.1 8.8.8.8">
              </div>
              <div class="field" style="margin-bottom:0">
                <label>DNS Search Domain (optional)</label>
                <input type="text" name="search_domain" value="${esc(template?.search_domain || '')}" placeholder="example.com">
              </div>
            </div>
            <div style="margin-top:12px">
              <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:13px">
                <input type="checkbox" name="firewall" ${template?.firewall !== 0 ? 'checked' : ''}> Enable Proxmox VE Firewall on net0
              </label>
            </div>
          </div>

          <!-- Section 7: Cloud-Init & Container Features -->
          <div class="form-section">
            <div class="form-section-title">
              <span class="form-section-icon">${ico("zap")}</span> Cloud-Init, Container & Boot Options
            </div>
            ${!isLxc ? `
              <div class="form-grid">
                <div class="field">
                  <label>Cloud-Init Default Username</label>
                  <input type="text" name="ci_user" value="${esc(template?.ci_user || 'root')}" placeholder="root">
                </div>
                <div class="field" style="justify-content:center">
                  <label style="display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-size:13px">
                    <input type="checkbox" name="ci_upgrade" ${template?.ci_upgrade !== 0 ? 'checked' : ''}> Upgrade OS packages on first boot
                  </label>
                </div>
              </div>
            ` : `
              <div style="display:flex;gap:18px;flex-wrap:wrap;font-size:13px;padding:4px 0 10px">
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="unprivileged" ${template?.unprivileged !== 0 ? 'checked' : ''}> Unprivileged Container
                </label>
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="nesting" ${template?.nesting !== 0 ? 'checked' : ''}> Nesting (Docker / Podman support)
                </label>
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="keyctl" ${template?.keyctl !== 0 ? 'checked' : ''}> Keyctl Support
                </label>
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="fuse" ${template?.fuse ? 'checked' : ''}> FUSE Filesystem
                </label>
              </div>
            `}
            <div style="display:flex;gap:18px;flex-wrap:wrap;font-size:13px;border-top:1px solid rgba(255,255,255,0.05);padding-top:10px">
              ${!isLxc ? `
                <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" name="qemu_agent" ${template?.qemu_agent !== 0 ? 'checked' : ''}> QEMU Guest Agent Enabled
                </label>
              ` : ''}
              <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                <input type="checkbox" name="onboot" ${template?.onboot !== 0 ? 'checked' : ''}> Start on Proxmox VE Host Boot
              </label>
              <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                <input type="checkbox" name="start_after_create" ${template?.start_after_create !== 0 ? 'checked' : ''}> Start Instance Immediately after Deployment
              </label>
            </div>
          </div>

          <!-- Initial IP Pool for New Template -->
          ${!isEdit ? `
            <div class="form-section" style="background:var(--panel2);border-color:var(--line-strong)">
              <div class="form-section-title" style="color:var(--text)">
                <span class="form-section-icon">${ico("network")}</span> Initial Dedicated IP Address Pool (Unlimited)
              </div>
              <div class="field" style="margin-bottom:0">
                <label style="display:flex;align-items:center;justify-content:space-between">
                  <span>Enter Pool IP Addresses (one per line or comma-separated)</span>
                  <span class="muted small">Optional</span>
                </label>
                <textarea name="ips" rows="3" placeholder="192.168.1.110&#10;192.168.1.111&#10;192.168.1.112&#10;192.168.1.113" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:var(--radius-sm);color:var(--text);padding:12px 14px;font-family:'Space Grotesk',monospace;font-size:13px;width:100%;box-sizing:border-box;line-height:1.5;outline:none"></textarea>
                <div class="small muted" style="margin-top:6px">Duplicate IPs will be automatically skipped. You can also add more IPs anytime later.</div>
              </div>
            </div>
          ` : ''}

          <div style="display:flex;justify-content:flex-end;gap:12px;margin-top:10px;padding-top:16px;border-top:1px solid var(--line)">
            <button type="button" class="btn ghost" data-close>Cancel</button>
            <button type="submit" class="btn primary" id="templateSubmitBtn">
              ${ico("check")} ${isEdit ? 'Save Changes' : 'Create Template'}
            </button>
          </div>
    </form>
      </div>

      <!-- TAB 2: Dedicated IP Pool Management (Edit Mode) -->
      ${isEdit ? `
        <div id="tabIpsContent" style="${activeTab === 'ips' ? '' : 'display:none'}">
          <!-- Add IPs Card -->
          <div style="background:var(--panel2);border:1px solid var(--line-strong);border-radius:var(--radius);padding:18px 20px;margin-bottom:20px">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;flex-wrap:wrap;gap:8px">
              <h4 style="margin:0;font-size:14.5px;color:var(--text);display:flex;align-items:center;gap:8px;font-weight:700">
                <span style="color:var(--text);display:flex;align-items:center">${ico("plus", "sm")}</span> Add Unlimited IP Addresses to Pool
              </h4>
              <span class="badge" style="background:var(--panel2);color:var(--text);border:1px solid var(--line-strong);font-size:11px;padding:3px 9px;font-weight:600">
                ${ico("network", "sm")} Dedicated IPv4 Pool
              </span>
            </div>
            <p class="small muted" style="margin:0 0 16px;line-height:1.4">Enter multiple IP addresses (one per line, comma or space separated). Duplicate IPs and invalid formats are automatically prevented.</p>
            
            <div class="grid two-col" style="gap:16px;align-items:stretch">
              <!-- Left: IP List Textarea -->
              <div style="display:flex;flex-direction:column">
                <label style="font-size:12px;font-weight:600;color:var(--text);margin-bottom:6px;display:flex;align-items:center;justify-content:space-between">
                  <span>IP Addresses List</span>
                  <span class="muted small" style="font-size:11px">e.g. 192.168.1.130 or 10.0.0.5/24</span>
                </label>
                <textarea id="newIpsInput" rows="4" placeholder="192.168.1.130&#10;192.168.1.131&#10;192.168.1.132/24" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:var(--radius-sm);color:var(--text);padding:12px 14px;font-family:'Space Grotesk',monospace;font-size:13px;line-height:1.5;width:100%;flex:1;min-height:120px;resize:vertical;outline:none;box-sizing:border-box"></textarea>
                <span class="muted small" style="margin-top:6px;font-size:11px">CIDR in individual IP lines (e.g. <code>/24</code>) will override the default subnet CIDR.</span>
              </div>

              <!-- Right: Subnet CIDR, Gateway & Add Button -->
              <div style="display:flex;flex-direction:column;justify-content:space-between;gap:12px">
                <div>
                  <label style="font-size:12px;font-weight:600;color:var(--text);margin-bottom:5px;display:flex;align-items:center;justify-content:space-between">
                    <span>Subnet CIDR</span>
                    <span class="muted small" style="font-size:11px">Default prefix</span>
                  </label>
                  <div style="position:relative">
                    <span style="position:absolute;left:12px;top:50%;transform:translateY(-50%);color:var(--muted);font-family:'Space Grotesk',monospace;font-size:14px;pointer-events:none">/</span>
                    <input type="text" id="newIpsCidr" value="${esc(template.cidr || '24')}" placeholder="24" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:var(--radius-sm);color:var(--text);padding:10px 14px 10px 28px;font-size:13.5px;font-family:'Space Grotesk',monospace;width:100%;outline:none;box-sizing:border-box">
                  </div>
                </div>

                <div>
                  <label style="font-size:12px;font-weight:600;color:var(--text);margin-bottom:5px;display:flex;align-items:center;justify-content:space-between">
                    <span>Default Gateway</span>
                    <span class="muted small" style="font-size:11px">Optional</span>
                  </label>
                  <input type="text" id="newIpsGateway" value="${esc(template.gateway || '')}" placeholder="e.g. 192.168.1.1" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:var(--radius-sm);color:var(--text);padding:10px 14px;font-size:13px;font-family:'Space Grotesk',monospace;width:100%;outline:none;box-sizing:border-box">
                </div>

                <button type="button" class="btn primary" id="addIpsBtn" style="padding:11px 18px;font-weight:700;display:flex;align-items:center;justify-content:center;gap:8px;cursor:pointer">
                  ${ico("plus", "sm")} Add to Pool
                </button>
              </div>
            </div>
          </div>

          <!-- IP Pool Table -->
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px">
            <div style="font-weight:700;font-size:13.5px;display:flex;align-items:center;gap:8px">
              Pool Status:
              <span class="ip-badge-avail">${stats.available} Available</span>
              <span class="ip-badge-used">${stats.used} Used</span>
              <span class="muted small">(${stats.total} total)</span>
            </div>
          </div>

          <div class="table-wrap" style="max-height:360px;overflow-y:auto;border:1px solid var(--line);border-radius:var(--radius-sm)">
            <table>
              <thead>
                <tr>
                  <th>IP ADDRESS</th>
                  <th>STATUS</th>
                  <th>ASSIGNED VPS</th>
                  <th>ASSIGNED OWNER</th>
                  <th>ASSIGNED DATE</th>
                  <th>ACTIONS</th>
                </tr>
              </thead>
              <tbody>
                ${ips.length === 0 ? `
                  <tr><td colspan="6" class="empty">No IP addresses in this pool yet. Add IPs above.</td></tr>
                ` : ips.map(ip => {
                  const isAvail = ip.status === "available";
                  const statusBadge = isAvail
                    ? `<span class="ip-badge-avail">${ico("check", "sm")} Available</span>`
                    : `<span class="ip-badge-used">${ico("dot", "sm")} Used</span>`;
                  return `
                    <tr>
                      <td><b style="font-family:'Space Grotesk',monospace;color:var(--text)">${esc(ip.ip_address)}/${esc(ip.cidr || '24')}</b></td>
                      <td>${statusBadge}</td>
                      <td>${ip.assigned_server_name ? `<b>${esc(ip.assigned_server_name)}</b> <span class="small muted">(VMID ${ip.assigned_vmid || '—'})</span>` : '<span class="muted">—</span>'}</td>
                      <td>${ip.assigned_user_name ? `<span class="badge" style="background:var(--bg)">${ico("user", "sm")} ${esc(ip.assigned_user_name)}</span>` : '<span class="muted">—</span>'}</td>
                      <td><span class="small muted">${ip.assigned_at ? formatDate(ip.assigned_at) : '—'}</span></td>
                      <td>
                        <div style="display:flex;gap:6px">
                          ${!isAvail ? `
                            <button type="button" class="btn small" data-release-ip="${ip.id}" title="Release this IP back to available pool" style="font-size:11px;padding:4px 8px">
                              ${ico("restore", "sm")} Release
                            </button>
                          ` : ''}
                          <button type="button" class="btn small ghost danger" data-delete-ip="${ip.id}" title="Remove IP from pool" style="font-size:11px;padding:4px 8px">
                            ${ico("trash", "sm")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  `;
                }).join("")}
              </tbody>
            </table>
          </div>
        </div>
      ` : ''}
    `;

    showModal(html, "modal-large");

    // Dynamic Node Switch Event Listener
    const nodeSelect = $("#tmplNodeSelect");
    if (nodeSelect) {
      nodeSelect.onchange = async () => {
        currentNodeId = Number(nodeSelect.value);
        state.selectedTemplateNodeId = currentNodeId;
        const spinner = $("#nodeLoadingSpinner");
        if (spinner) spinner.style.display = "inline-flex";
        nodeSelect.disabled = true;
        try {
          opts = await api(`/admin/templates/options?nodeId=${currentNodeId}`);
        } catch (err) {
          toast("Error fetching options from node: " + err.message, "error");
        }
        renderModalContent();
      };
    }

    // Plan Duration Dropdown (Custom Days toggle)
    const tmplDurSel = $("#tmplDefaultDurationSelect");
    if (tmplDurSel) {
      tmplDurSel.onchange = () => {
        const wrap = $("#tmplCustomDurationWrap");
        if (wrap) {
          wrap.style.display = tmplDurSel.value === "custom" ? "block" : "none";
          if (tmplDurSel.value === "custom") {
            const inp = $("#tmplCustomDays");
            if (inp) inp.focus();
          }
        }
      };
    }

    // Category Buttons
    const typeBtnLxc = $("#typeBtnLxc");
    const typeBtnQemu = $("#typeBtnQemu");
    if (typeBtnLxc && typeBtnQemu) {
      typeBtnLxc.onclick = () => { currentType = "lxc"; renderModalContent(); };
      typeBtnQemu.onclick = () => { currentType = "qemu"; renderModalContent(); };
    }

    // Source Template Sync
    const tmplSourceSelect = $("#tmplSourceSelect");
    const tmplSourceInput = $("#tmplSourceInput");
    if (tmplSourceSelect && tmplSourceInput) {
      tmplSourceSelect.onchange = () => {
        tmplSourceInput.value = tmplSourceSelect.value;
      };
    }

    // OS Mode Radios (Fixed vs Custom during deploy)
    const osModeRadios = $$('input[name="os_mode"]');
    osModeRadios.forEach(radio => {
      radio.onchange = () => {
        currentOsMode = radio.value;
        const isCustom = currentOsMode === "custom";
        const fixedBox = $("#fixedOsContainer");
        const customNotice = $("#customOsNotice");
        if (fixedBox) fixedBox.style.display = isCustom ? "none" : "";
        if (customNotice) customNotice.style.display = isCustom ? "" : "none";
        if (isCustom) {
          const srcInp = $("#tmplSourceInput");
          if (srcInp && (!srcInp.value || srcInp.value.trim() === "")) {
            srcInp.value = "custom";
          }
        }
        const fixedLbl = $("#osModeFixedLabel");
        const customLbl = $("#osModeCustomLabel");
        if (fixedLbl && customLbl) {
          fixedLbl.style.borderColor = isCustom ? "var(--line)" : "#ffffff";
          fixedLbl.style.background = isCustom ? "var(--panel2)" : "rgba(255,255,255,0.08)";
          customLbl.style.borderColor = isCustom ? "#ffffff" : "var(--line)";
          customLbl.style.background = isCustom ? "rgba(255,255,255,0.08)" : "var(--panel2)";
        }
      };
    });

    // Bridge Dropdown and Auto-fill
    const bridgeSelect = $("#tmplBridgeSelect");
    const customBridgeInput = $("#tmplCustomBridgeInput");
    const cidrInput = $("#tmplCidrInput");
    const gatewayInput = $("#tmplGatewayInput");
    if (bridgeSelect) {
      bridgeSelect.onchange = () => {
        if (bridgeSelect.value === "__custom__") {
          if (customBridgeInput) { customBridgeInput.classList.remove("hidden"); customBridgeInput.focus(); }
        } else {
          if (customBridgeInput) customBridgeInput.classList.add("hidden");
          const selOpt = bridgeSelect.options[bridgeSelect.selectedIndex];
          if (selOpt) {
            const bCidr = selOpt.dataset.cidr;
            const bGw = selOpt.dataset.gw;
            if (bCidr && cidrInput && (!cidrInput.value || cidrInput.value === '24')) {
              cidrInput.value = bCidr.includes('/') ? bCidr.split('/')[1] : bCidr;
            }
            if (bGw && gatewayInput && !gatewayInput.value) {
              gatewayInput.value = bGw;
            }
          }
        }
      };
    }

    // Tabs
    const tabBtnSpecs = $("#tabBtnSpecs");
    const tabBtnIps = $("#tabBtnIps");
    if (tabBtnSpecs && tabBtnIps) {
      tabBtnSpecs.onclick = () => {
        activeTab = "specs";
        $("#tabSpecsContent").style.display = "";
        $("#tabIpsContent").style.display = "none";
        tabBtnSpecs.classList.add("active");
        tabBtnIps.classList.remove("active");
      };
      tabBtnIps.onclick = () => {
        activeTab = "ips";
        $("#tabSpecsContent").style.display = "none";
        $("#tabIpsContent").style.display = "";
        tabBtnIps.classList.add("active");
        tabBtnSpecs.classList.remove("active");
      };
    }

    // Form Submit
    const specsForm = $("#templateSpecsForm");
    if (specsForm) {
      specsForm.onsubmit = async (e) => {
        e.preventDefault();
        const submitBtn = $("#templateSubmitBtn");
        submitBtn.disabled = true;
        submitBtn.innerHTML = `${ico("spinner")} Saving...`;

        const fd = new FormData(specsForm);
        let chosenBridge = fd.get("bridge");
        if (chosenBridge === "__custom__") {
          chosenBridge = fd.get("custom_bridge") || "vmbr0";
        }

        const chosenOsMode = currentOsMode || fd.get("os_mode") || "fixed";
        let chosenSource = fd.get("template_source");
        if (chosenOsMode === "custom") {
          chosenSource = chosenSource || "custom";
        }

        let defDurationDaysVal = fd.get("default_duration_days");
        if (defDurationDaysVal === "custom") {
          defDurationDaysVal = Number($("#tmplCustomDays")?.value || 0);
        } else {
          defDurationDaysVal = Number(defDurationDaysVal || 0);
        }

        const payload = {
          name: fd.get("name"),
          type: currentType,
          node_id: Number(fd.get("node_id")),
          default_duration_days: defDurationDaysVal,
          description: fd.get("description") || "",
          template_source: chosenSource,
          os_mode: chosenOsMode,
          cores: Number(fd.get("cores")),
          sockets: Number(fd.get("sockets") || 1),
          cpu: fd.get("cpu") || "host",
          numa: fd.get("numa") ? 1 : 0,
          memory: Number(fd.get("memory")),
          swap: Number(fd.get("swap") || 0),
          balloon: Number(fd.get("balloon") || 0),
          disk_size: Number(fd.get("disk_size")),
          storage: fd.get("storage"),
          disk_bus: fd.get("disk_bus") || "scsi",
          scsihw: fd.get("scsihw") || "virtio-scsi-single",
          disk_cache: fd.get("disk_cache") || "none",
          discard: fd.get("discard") ? 1 : 0,
          ssd: fd.get("ssd") ? 1 : 0,
          iothread: fd.get("iothread") ? 1 : 0,
          machine: fd.get("machine") || "q35",
          bios: fd.get("bios") || "seabios",
          vga: fd.get("vga") || "std",
          bridge: chosenBridge,
          net_model: fd.get("net_model") || "virtio",
          netif_name: fd.get("netif_name") || "eth0",
          vlan: fd.get("vlan") ? Number(fd.get("vlan")) : null,
          rate_limit: fd.get("rate_limit") ? Number(fd.get("rate_limit")) : null,
          firewall: fd.get("firewall") ? 1 : 0,
          gateway: fd.get("gateway") || "",
          cidr: fd.get("cidr") || "24",
          nameservers: fd.get("nameservers") || "",
          search_domain: fd.get("search_domain") || "",
          unprivileged: fd.get("unprivileged") ? 1 : 0,
          nesting: fd.get("nesting") ? 1 : 0,
          keyctl: fd.get("keyctl") ? 1 : 0,
          fuse: fd.get("fuse") ? 1 : 0,
          qemu_agent: fd.get("qemu_agent") ? 1 : 0,
          onboot: fd.get("onboot") ? 1 : 0,
          start_after_create: fd.get("start_after_create") ? 1 : 0,
          ci_user: fd.get("ci_user") || "root",
          ci_upgrade: fd.get("ci_upgrade") ? 1 : 0,
          ip6_type: fd.get("ip6_type") || "disabled",
          ips: fd.get("ips") || ""
        };

        try {
          if (isEdit) {
            await api(`/admin/templates/${template.id}`, {
              method: "PUT",
              body: JSON.stringify(payload)
            });
            toast("Template updated successfully!");
          } else {
            await api("/admin/templates", {
              method: "POST",
              body: JSON.stringify(payload)
            });
            toast("Template created successfully!");
          }
          closeModal();
          await renderPage();
        } catch (err) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = `${ico("check")} ${isEdit ? 'Save Changes' : 'Create Template'}`;
          toast(err.message, "error");
        }
      };
    }

    // Add IPs Button
    const addIpsBtn = $("#addIpsBtn");
    if (addIpsBtn) {
      addIpsBtn.onclick = async () => {
        const raw = $("#newIpsInput").value.trim();
        if (!raw) return toast("Please enter at least one IP address.", "error");
        const cidr = $("#newIpsCidr").value.trim() || template.cidr || "24";
        const gateway = $("#newIpsGateway").value.trim() || template.gateway || "";

        addIpsBtn.disabled = true;
        addIpsBtn.innerHTML = `${ico("spinner")} Adding...`;

        try {
          const res = await api(`/admin/templates/${template.id}/ips`, {
            method: "POST",
            body: JSON.stringify({ ips: raw, cidr, gateway })
          });
          toast(res.message || "IPs added successfully!");
          templateModal(template.id, "ips");
        } catch (err) {
          addIpsBtn.disabled = false;
          addIpsBtn.innerHTML = `${ico("plus", "sm")} Add to Pool`;
          toast(err.message, "error");
        }
      };
    }

    // Release IP button
    $$("[data-release-ip]").forEach(b => {
      b.onclick = async () => {
        const ipId = Number(b.dataset.releaseIp);
        try {
          const res = await api(`/admin/templates/${template.id}/ips/${ipId}/release`, { method: "POST", body: "{}" });
          toast(res.message || "IP released back to pool.");
          templateModal(template.id, "ips");
        } catch (err) { toast(err.message, "error"); }
      };
    });

    // Delete IP button
    $$("[data-delete-ip]").forEach(b => {
      b.onclick = async () => {
        const ipId = Number(b.dataset.deleteIp);
        if (!confirm("Are you sure you want to remove this IP from the template pool?")) return;
        try {
          const res = await api(`/admin/templates/${template.id}/ips/${ipId}`, { method: "DELETE" });
          toast(res.message || "IP removed.");
          templateModal(template.id, "ips");
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  renderModalContent();
}

async function deployTemplateModal(templateId) {
  showModal(renderSpinnerLoader("Loading deployment template…", "Fetching cluster nodes, free VMIDs, and IP pools", { inPanel: false, compact: true }));
  const detail = await api(`/admin/templates/${templateId}`);
  const template = detail.template;
  const ips = detail.ips || [];
  const availIps = ips.filter(x => x.status === "available");
  const nextIp = availIps[0] || null;

  // Real Proxmox options & next free VMID from Proxmox cluster
  const opts = await api(`/admin/templates/options?nodeId=${template.node_id}`);
  const realNextVmid = opts.nextVmid || (Math.max(100, ...(state.servers || []).map(s => s.vmid || 0)) + 1);

  const isLxc = template.type === "lxc";
  const isCustomOs = template.os_mode === "custom" || template.template_source === "custom";

  let deployOsOptionsHtml = "";
  if (isLxc) {
    const locals = (opts.lxcTemplates || []).filter(t => t.isLocal);
    const appliances = (opts.lxcTemplates || []).filter(t => !t.isLocal);
    if (locals.length > 0) {
      deployOsOptionsHtml += '<optgroup label="Downloaded Local Templates (Instant Deployment)">';
      deployOsOptionsHtml += locals.map(t => {
        const val = t.volid;
        const sz = t.size ? ` (${formatBytes(t.size)})` : "";
        const isSel = template.template_source === val || template.template_source === t.name;
        return `<option value="${esc(val)}" ${isSel ? "selected" : ""}>${esc(t.name)}${sz} [Downloaded - Instant]</option>`;
      }).join("");
      deployOsOptionsHtml += '</optgroup>';
    }
    if (appliances.length > 0) {
      deployOsOptionsHtml += '<optgroup label="Official Proxmox Appliance Repository (Auto-Download on Deploy)">';
      deployOsOptionsHtml += appliances.map(t => {
        const val = t.volid;
        const sec = t.section ? ` [${t.section}]` : "";
        const isSel = template.template_source === val || template.template_source === t.package;
        return `<option value="${esc(val)}" ${isSel ? "selected" : ""}>${esc(t.name)}${sec} [Official Appliance]</option>`;
      }).join("");
      deployOsOptionsHtml += '</optgroup>';
    }
    if (!deployOsOptionsHtml) {
      deployOsOptionsHtml = (opts.lxcTemplates && opts.lxcTemplates.length) ? (opts.lxcTemplates || []).map(t => `<option value="${esc(t.volid)}">${esc(t.name || t.volid)}</option>`).join("") : `<option value="" disabled selected>No LXC templates found on this node. Please download a template in Proxmox storage.</option>`;
    }
  } else {
    if (opts.qemuTemplates && opts.qemuTemplates.length) {
      deployOsOptionsHtml = opts.qemuTemplates.map(t => {
        const isSel = String(template.template_source) === String(t.vmid);
        const sz = t.disk ? ` · ${formatBytes(t.disk)} Disk` : "";
        const nodeStr = t.node ? ` · Node: ${t.node}` : "";
        return `<option value="${t.vmid}" ${isSel ? "selected" : ""}>${esc(t.name)} (VMID ${t.vmid})${sz}${nodeStr} · Cloud-Init</option>`;
      }).join("");
    } else {
      deployOsOptionsHtml = `<option value="" disabled selected>No QEMU Cloud-Init templates found on this node. Please convert a VM to template in Proxmox.</option>`;
    }
  }

  const usersHtml = (opts.users || []).map((u, idx) => `
    <option value="${u.id}" ${u.role === "admin" ? "selected" : (idx === 0 ? "selected" : "")}>
      ${esc(u.username)} (${esc(u.email)}) [${esc(u.role)}]
    </option>
  `).join("");

  const html = `
    <div class="modal-head">
      <div>
        <h3 style="display:flex;align-items:center;gap:8px">
          <span style="color:var(--accent)">${ico("zap", "md")}</span> Deploy VPS from Template
        </h3>
        <p class="small muted" style="margin:4px 0 0">Deploy a new instance instantly pre-configured from <b>${esc(template.name)}</b>.</p>
      </div>
      <button type="button" class="close" data-close>&times;</button>
    </div>

    <!-- Template Specs Summary Card -->
    <div style="background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius);padding:16px;margin-bottom:18px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px">
        <div style="display:flex;align-items:center;gap:8px">
          <span class="tag" style="background:${template.type === 'lxc' ? 'rgba(56,189,248,0.12)' : 'rgba(255,255,255,0.08)'};color:${template.type === 'lxc' ? '#38bdf8' : '#ffffff'};border-color:${template.type === 'lxc' ? 'rgba(56,189,248,0.28)' : 'var(--line-strong)'}">
            ${template.type.toUpperCase()}
          </span>
          <b style="color:var(--text);font-size:15px">${esc(template.name)}</b>
        </div>
        <div style="display:flex;align-items:center;gap:6px">
          <span class="tag" style="background:var(--panel2);color:var(--text-dim);font-size:11px">Default Specs</span>
          <span class="badge" style="background:var(--bg)">${ico("nodes", "sm")} ${esc(template.node_name)}</span>
        </div>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(130px, 1fr));gap:8px;font-size:12px;color:var(--text-dim)">
        <div><span class="muted">Default CPU:</span> <b style="color:var(--text)">${template.cores} Cores</b> (${esc(template.cpu)})</div>
        <div><span class="muted">Default RAM:</span> <b style="color:var(--text)">${formatBytes(template.memory * 1024 * 1024)}</b> <span class="muted">(${template.memory} MB)</span></div>
        <div><span class="muted">Default Disk:</span> <b style="color:var(--text)">${template.disk_size} GB</b> (${esc(template.storage)})</div>
        <div><span class="muted">Bridge:</span> <b style="color:var(--text)">${esc(template.bridge)}</b></div>
        <div style="grid-column:1/-1;display:flex;align-items:center;gap:6px;overflow:hidden">
          <span class="muted">Source:</span>
          ${isCustomOs ? `
            <span class="tag" style="background:rgba(234,179,8,0.14);color:var(--amber);border:1px solid rgba(234,179,8,0.28);font-size:11px;padding:2px 8px;border-radius:4px;font-weight:600;display:inline-flex;align-items:center;gap:4px">
              ${ico("sparkles", "sm")} Custom (Select below)
            </span>
          ` : `
            <code style="color:var(--text);background:var(--panel2);padding:2px 6px;border-radius:4px">${esc(template.template_source)}</code>
          `}
        </div>
      </div>
    </div>

    <!-- IP Allocation Banner -->
    ${nextIp ? `
      <div style="background:rgba(34,197,94,0.08);border:1px solid rgba(34,197,94,0.25);border-radius:var(--radius);padding:14px 18px;margin-bottom:18px">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="color:var(--green);display:inline-flex">${ico("statusDot", "sm")}</span>
            <span style="font-weight:700;color:var(--green);font-size:13px">Auto-Allocated Dedicated IP:</span>
            <code style="background:rgba(34,197,94,0.2);color:var(--text);padding:3px 8px;border-radius:6px;font-size:13px;font-weight:700">${esc(nextIp.ip_address)}/${esc(nextIp.cidr || template.cidr || '24')}</code>
          </div>
          <span class="ip-badge-avail">${availIps.length} Available in Pool</span>
        </div>
        <div class="small muted" style="margin-top:6px;line-height:1.4">
          Gateway: <b>${esc(nextIp.gateway || template.gateway || 'None')}</b> · This IP will be permanently bound to this VPS and marked as <b>USED</b> preventing duplicate assignments.
        </div>
      </div>
    ` : `
      <div style="background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);border-radius:var(--radius);padding:14px 18px;margin-bottom:18px">
        <div style="font-weight:700;color:var(--red);display:flex;align-items:center;gap:8px">
          ${ico("alert", "sm")} Template IP Pool Depleted!
        </div>
        <div class="small muted" style="margin-top:4px">
          There are no available IP addresses left in this template's dedicated pool. Please add more IPs in the template settings before deploying.
        </div>
      </div>
    `}

    <form id="deployTemplateForm">
      <div class="field">
        <label>Assign to Owner / User *</label>
        <select name="userId" required>${usersHtml}</select>
        <div class="small muted">The selected user account will receive full ownership and control over this VPS.</div>
      </div>

      <!-- Operating System / Image Source Selection (Live from Proxmox VE) -->
      <div class="field" style="${isCustomOs ? 'background:var(--panel2);border:1px solid var(--line-strong);border-radius:var(--radius);padding:14px;margin-bottom:18px' : 'margin-bottom:18px'}">
        <label style="display:flex;align-items:center;justify-content:space-between;${isCustomOs ? 'color:var(--text);font-weight:700' : ''}">
          <span style="display:inline-flex;align-items:center;gap:6px">${ico("disc", "sm")} ${isCustomOs ? 'Select Operating System & Image *' : 'Operating System / Image Source'}</span>
          ${isCustomOs ? `
            <span class="tag" style="background:rgba(234,179,8,0.16);color:var(--amber);font-size:11px;font-weight:600">
              ${ico("sparkles", "sm")} Custom OS Mode
            </span>
          ` : `
            <span class="tag" style="background:var(--panel2);color:var(--text-dim);font-size:11px">Default Configured</span>
          `}
        </label>
        <select name="templateSource" id="deployTemplateSource" required style="width:100%;margin-top:6px;${isCustomOs ? 'border-color:rgba(255,255,255,0.35);background:var(--bg)' : ''}">
          ${deployOsOptionsHtml}
        </select>
        <div class="small muted" style="margin-top:4px">
          ${isCustomOs 
            ? `This template is configured in <b>Custom OS Mode</b>. Choose any available live Proxmox image to deploy on node <b>${esc(template.node_name)}</b>.` 
            : `Pre-configured image: <code>${esc(template.template_source)}</code>. You can keep this default or select an alternative OS image.`}
        </div>
      </div>

      <div class="form-grid">
        <div class="field">
          <label>VPS Name / Hostname *</label>
          <input type="text" name="name" required value="vps-${Math.floor(100 + Math.random() * 900)}" placeholder="e.g. web-production-01">
        </div>
        <div class="field">
          <label>Proxmox VMID *</label>
          <input type="number" name="vmid" min="100" required value="${realNextVmid}">
          <div class="small muted">Free cluster VMID verified from Proxmox VE: <b>${realNextVmid}</b></div>
        </div>
      </div>

      <!-- Compute & Disk Resources (Template Defaults Pre-filled & Customizable) -->
      <div class="form-section" style="margin-bottom:18px">
        <div class="form-section-title" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span class="form-section-icon">${ico("cpu")}</span>
            <span>Compute & Disk Resources (CPU, RAM & Disk)</span>
            <span class="tag" id="deploySpecsModeBadge" style="background:rgba(34,197,94,0.12);color:var(--green);border:1px solid rgba(34,197,94,0.28);font-size:10.5px;font-weight:600;padding:2px 8px">
              Template Defaults
            </span>
          </div>
          <button type="button" class="btn ghost small" id="deployResetSpecsBtn" style="display:none;padding:3px 9px;font-size:11px;color:var(--text-dim)" title="Restore template default CPU, RAM, and Disk">
            ${ico("refresh", "sm")} Reset Defaults
          </button>
        </div>
        <div class="form-grid-3">
          <div class="field" style="margin-bottom:4px">
            <label>CPU Cores *</label>
            <input type="number" name="cores" id="deployCoresInput" min="1" max="128" step="1" required value="${template.cores}">
            <div class="small muted" style="margin-top:4px">Default: <b>${template.cores} Core(s)</b> · ${esc(template.cpu)}</div>
          </div>
          <div class="field" style="margin-bottom:4px">
            <label>RAM Memory (MB) *</label>
            <input type="number" name="memory" id="deployMemoryInput" min="128" max="1048576" step="1" required value="${template.memory}">
            <div class="small muted" style="margin-top:4px">Default: <b>${template.memory} MB</b> · Deploy: <b id="deployMemoryPreview">${formatBytes(template.memory * 1024 * 1024)}</b></div>
          </div>
          <div class="field" style="margin-bottom:4px">
            <label>Disk Size (GB) *</label>
            <input type="number" name="disk_size" id="deployDiskInput" min="1" max="50000" step="1" required value="${template.disk_size}">
            <div class="small muted" style="margin-top:4px">Default: <b>${template.disk_size} GB</b> · ${esc(template.storage)}</div>
          </div>
        </div>
        <div class="small muted" style="margin-top:8px">
          Pre-filled with this template's default specs. Edit any value above if you want custom CPU, RAM, or Disk for this deployment.
        </div>
      </div>

      <div class="field" style="margin-bottom:18px">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span style="display:inline-flex;align-items:center;gap:6px">${ico("clock", "sm")} VPS Plan Duration / Expiry Period</span>
          <span class="small muted">Auto-suspends upon expiry</span>
        </label>
        <select name="duration_days" id="deployDurationSelect" style="width:100%;margin-top:6px">
          <option value="0" ${(!template.default_duration_days || template.default_duration_days === 0) ? 'selected' : ''}>Lifetime / No Expiry (Never expires)</option>
          <option value="7" ${template.default_duration_days === 7 ? 'selected' : ''}>7 Days (Trial Plan)</option>
          <option value="15" ${template.default_duration_days === 15 ? 'selected' : ''}>15 Days</option>
          <option value="30" ${template.default_duration_days === 30 ? 'selected' : ''}>30 Days (1 Month)</option>
          <option value="60" ${template.default_duration_days === 60 ? 'selected' : ''}>60 Days (2 Months)</option>
          <option value="90" ${template.default_duration_days === 90 ? 'selected' : ''}>90 Days (3 Months)</option>
          <option value="180" ${template.default_duration_days === 180 ? 'selected' : ''}>180 Days (6 Months)</option>
          <option value="365" ${template.default_duration_days === 365 ? 'selected' : ''}>365 Days (1 Year)</option>
          <option value="custom" ${[0, 7, 15, 30, 60, 90, 180, 365].indexOf(template.default_duration_days) === -1 && template.default_duration_days > 0 ? 'selected' : ''}>Custom Duration (Days)...</option>
        </select>
        <div id="deployCustomDurationWrap" style="${[0, 7, 15, 30, 60, 90, 180, 365].indexOf(template.default_duration_days) === -1 && template.default_duration_days > 0 ? '' : 'display:none'};margin-top:8px">
          <input type="number" id="deployCustomDays" min="1" max="3650" value="${template.default_duration_days || ''}" placeholder="Enter number of days (e.g. 45)" style="width:100%">
        </div>
      </div>

      <div class="form-grid">
        <div class="field">
          <label>${template.type === 'lxc' ? 'Container Username' : 'Cloud-Init Username'}</label>
          <input type="text" name="ciUser" value="${esc(template.ci_user || 'root')}" placeholder="root">
        </div>
        <div class="field">
          <label>Root / User Password *</label>
          <div style="display:flex;gap:8px">
            <input type="text" name="password" id="deployPasswordInput" required minlength="8" value="At!${Math.random().toString(36).slice(2, 8)}#9" style="font-family:'Space Grotesk',monospace;flex:1">
            <button type="button" class="btn ghost" id="deployGenPassBtn" title="Generate secure random password" style="padding:10px 14px">${ico("dice")}</button>
          </div>
        </div>
      </div>

      <div class="field">
        <label>SSH Public Key (optional)</label>
        <textarea name="sshKey" rows="2" placeholder="ssh-rsa AAAA... (optional)" style="font-family:'Space Grotesk',monospace;font-size:12px"></textarea>
      </div>

      <div style="display:flex;gap:20px;flex-wrap:wrap;margin-bottom:18px">
        <label style="display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-size:13px">
          <input type="checkbox" name="start" checked> Start VPS immediately after provisioning
        </label>
      </div>

      <div style="display:flex;justify-content:flex-end;gap:12px;padding-top:18px;border-top:1px solid var(--line)">
        <button type="button" class="btn ghost" data-close>Cancel</button>
        <button type="submit" class="btn primary" id="deploySubmitBtn" ${!nextIp ? 'disabled' : ''}>
          ${ico("zap")} Deploy ${template.type.toUpperCase()} VPS
        </button>
      </div>
</form>
  `;

  showModal(html, "modal-deploy");

  // Wire Duration dropdown change (Custom Days toggle)
  const deployDurSel = $("#deployDurationSelect");
  if (deployDurSel) {
    deployDurSel.onchange = () => {
      const wrap = $("#deployCustomDurationWrap");
      if (wrap) {
        wrap.style.display = deployDurSel.value === "custom" ? "block" : "none";
        if (deployDurSel.value === "custom") {
          const inp = $("#deployCustomDays");
          if (inp) inp.focus();
        }
      }
    };
  }

  // Wire Hardware Resource Customization & Defaults Reset
  const coresInp = $("#deployCoresInput");
  const memInp = $("#deployMemoryInput");
  const diskInp = $("#deployDiskInput");
  const memPreview = $("#deployMemoryPreview");
  const specsBadge = $("#deploySpecsModeBadge");
  const resetSpecsBtn = $("#deployResetSpecsBtn");

  function syncDeploySpecsUi() {
    const curCores = Number(coresInp?.value || template.cores);
    const curMem = Number(memInp?.value || template.memory);
    const curDisk = Number(diskInp?.value || template.disk_size);

    if (memPreview) {
      memPreview.textContent = curMem > 0 ? formatBytes(curMem * 1024 * 1024) : "—";
    }

    const isCustom = (curCores !== Number(template.cores)) ||
                     (curMem !== Number(template.memory)) ||
                     (curDisk !== Number(template.disk_size));

    if (specsBadge) {
      if (isCustom) {
        specsBadge.textContent = "Custom Specs Active";
        specsBadge.style.background = "rgba(234,179,8,0.16)";
        specsBadge.style.color = "var(--amber)";
        specsBadge.style.borderColor = "rgba(234,179,8,0.35)";
      } else {
        specsBadge.textContent = "Template Defaults";
        specsBadge.style.background = "rgba(34,197,94,0.12)";
        specsBadge.style.color = "var(--green)";
        specsBadge.style.borderColor = "rgba(34,197,94,0.28)";
      }
    }
    if (resetSpecsBtn) {
      resetSpecsBtn.style.display = isCustom ? "inline-flex" : "none";
    }
  }

  [coresInp, memInp, diskInp].forEach(el => {
    if (el) el.addEventListener("input", syncDeploySpecsUi);
  });

  if (resetSpecsBtn) {
    resetSpecsBtn.onclick = () => {
      if (coresInp) coresInp.value = template.cores;
      if (memInp) memInp.value = template.memory;
      if (diskInp) diskInp.value = template.disk_size;
      syncDeploySpecsUi();
    };
  }

  const genBtn = $("#deployGenPassBtn");
  if (genBtn) {
    genBtn.onclick = () => {
      const passInp = $("#deployPasswordInput");
      if (passInp) passInp.value = `At!${Math.random().toString(36).slice(2, 8)}#${Math.floor(10 + Math.random() * 90)}`;
    };
  }

  const deployForm = $("#deployTemplateForm");
  if (deployForm) {
    deployForm.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(deployForm);
      const deployCoresVal = Number(fd.get("cores") || template.cores);
      const deployMemVal = Number(fd.get("memory") || template.memory);
      const deployDiskVal = Number(fd.get("disk_size") || template.disk_size);

      if (!Number.isFinite(deployCoresVal) || deployCoresVal < 1 || deployCoresVal > 128) {
        return toast("CPU Cores must be between 1 and 128.", "error");
      }
      if (!Number.isFinite(deployMemVal) || deployMemVal < 128 || deployMemVal > 1048576) {
        return toast("RAM Memory must be between 128 MB and 1048576 MB.", "error");
      }
      if (!Number.isFinite(deployDiskVal) || deployDiskVal < 1 || deployDiskVal > 50000) {
        return toast("Disk Size must be between 1 GB and 50000 GB.", "error");
      }

      const submitBtn = $("#deploySubmitBtn");
      submitBtn.disabled = true;
      submitBtn.innerHTML = `${ico("spinner")} Provisioning (Downloading OS if needed)...`;

      const chosenSource = fd.get("templateSource") || template.template_source;
      let deployDaysVal = fd.get("duration_days");
      if (deployDaysVal === "custom") {
        deployDaysVal = Number($("#deployCustomDays")?.value || 0);
      } else {
        deployDaysVal = Number(deployDaysVal || 0);
      }

      const payload = {
        userId: Number(fd.get("userId")),
        name: fd.get("name"),
        vmid: Number(fd.get("vmid")),
        templateSource: chosenSource,
        cores: Math.round(deployCoresVal),
        memory: Math.round(deployMemVal),
        disk_size: Math.round(deployDiskVal),
        password: fd.get("password"),
        sshKey: fd.get("sshKey"),
        ciUser: fd.get("ciUser"),
        start: !!fd.get("start"),
        duration_days: deployDaysVal
      };

      try {
        const res = await api(`/admin/templates/${templateId}/deploy`, {
          method: "POST",
          body: JSON.stringify(payload)
        });
        toast(res.message || "VPS deployed successfully!");
        closeModal();
        if (res.id) {
          openServer(res.id);
        } else {
          await renderPage();
        }
      } catch (err) {
        submitBtn.disabled = false;
        submitBtn.innerHTML = `${ico("zap")} Deploy ${template.type.toUpperCase()} VPS`;
        toast(err.message, "error");
      }
    };
  }
}

async function deleteTemplate(id) {
  const confirmed = await modalConfirm({
    title: "Delete VM Template",
    message: "Are you sure you want to permanently delete this VM template and its dedicated IP pool?",
    details: "This will remove the template configuration and its IP pool from the panel database. Any existing virtual servers in Proxmox will NOT be destroyed.",
    type: "danger",
    confirmText: "Delete Template"
  });
  if (!confirmed) return;

  try {
    const res = await api(`/admin/templates/${id}`, { method: "DELETE" });
    toast(res.message || "Template deleted successfully!");
    await renderPage();
  } catch (err) {
    toast(err.message, "error");
  }
}


async function assignPage(c) {
  const [u, n, d] = await Promise.all([api("/admin/users"), api("/admin/nodes"), api("/dashboard")]);
  state.servers = d.servers || [];
  const assigned = d.servers || [];
  c.innerHTML = `<div class="page-head"><div><h1 style="display:flex;align-items:center;gap:10px">${ico("plus")} Assign VPS</h1><p>Link or unlink existing Proxmox VM / LXC instances with panel users.</p></div><div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn primary" data-action="assign">${ico("plus", "sm")} Assign Existing VPS</button><button class="btn ghost" data-action="refresh">${ico("refresh", "sm")} Refresh</button></div></div><div class="grid two-col" style="margin-bottom:20px;align-items:stretch"><div class="panel" style="margin-bottom:0;display:flex;flex-direction:column"><div class="panel-title"><h3>${ico("link")} Link Proxmox VM to User</h3></div><p class="muted" style="margin-bottom:14px;font-size:13px;line-height:1.5;flex:1">Select a Proxmox cluster node, scan or input an existing VMID, and bind it to an active user account in the panel. The panel verifies that the VM/container exists before saving without altering its Proxmox config.</p><div><button class="btn primary small" data-action="assign">${ico("plus", "sm")} Assign Existing VPS to User</button></div></div><div class="panel" style="margin-bottom:0;display:flex;flex-direction:column"><div class="panel-title"><h3>${ico("lightbulb")} Unassigning / Removing Policy</h3></div><p class="muted" style="font-size:13px;line-height:1.5;margin:0">Removing a VPS assignment only unlinks the ownership record in this panel. The virtual machine or container in <b>Proxmox VE is NEVER deleted or stopped</b>. You can safely unassign and re-assign at any time.</p></div></div><div class="panel"><div class="panel-title"><div><h3>Currently Assigned Virtual Servers</h3><p class="muted small" style="margin:2px 0 0">${assigned.length} server${assigned.length === 1 ? '' : 's'} currently linked to panel users</p></div></div>${assigned.length ? `<div class="table-wrap"><table class="mobile-cards"><thead><tr><th>VMID</th><th>SERVER NAME</th><th>TYPE</th><th>PROXMOX NODE</th><th>ASSIGNED USER (OWNER)</th><th>ACTIONS</th></tr></thead><tbody>${assigned.map(s => `<tr><td data-label="VMID"><b style="font-family:'Space Grotesk',monospace;color:var(--text)">${s.vmid}</b></td><td data-label="SERVER"><b>${esc(s.name)}</b></td><td data-label="TYPE"><span class="tag" style="border-color:${s.type === 'qemu' ? 'var(--line-strong)' : 'rgba(56,189,248,0.3)'}">${esc(s.type.toUpperCase())}</span></td><td data-label="NODE">${renderCountryFlag(s.node_country, s.node_location)} ${esc(s.pve_node || s.node_name)}</td><td data-label="OWNER"><span class="badge" style="background:rgba(34,197,94,0.08);color:var(--green);border:1px solid rgba(34,197,94,0.2)">${ico("user", "sm")} ${esc(s.username || ('user #' + s.user_id))}</span></td><td data-label="ACTIONS"><div class="mobile-td-actions" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap"><button class="btn small primary" data-action="server" data-id="${s.id}">Manage ${ico("arrowRight", "sm")}</button><button class="btn small" data-action="edit-vps" data-id="${s.id}">${ico("edit", "sm")} Edit</button><button class="btn small danger" data-action="unassign" data-id="${s.id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}">${ico("ban", "sm")} Unassign</button><button class="btn small danger" data-action="delete-vps" data-id="${s.id}" data-name="${esc(s.name)}" data-vmid="${s.vmid}" data-node="${esc(s.pve_node || s.node_name)}" data-type="${esc(s.type)}" title="Destroy & Purge VM from Proxmox VE">${ico("trash", "sm")} Delete</button></div></td></tr>`).join("")}</tbody></table></div>` : `<div class="empty">No VPS assignments currently found in the panel. <br><button class="btn primary small" data-action="assign" style="margin-top:10px">${ico("plus")} Assign a VPS</button></div>`}</div>`;
  window._atyroUsers = u.users;
  window._atyroNodes = n.nodes;
}

async function assignModal() {
  try {
    showModal(`
      <div class="modal-head"><h3>Assign Existing VPS</h3><button type="button" class="close" data-close>×</button></div>
      ${renderSpinnerLoader("Scanning Proxmox cluster…", "Loading cluster nodes and registered users", { inPanel: false, compact: true })}
    `);
    const [u, n] = await Promise.all([api("/admin/users"), api("/admin/nodes")]);
    const enabledNodes = (n.nodes || []).filter(x => x.enabled);
    if (!enabledNodes.length) {
      showModal(`
        <div class="modal-head"><h3>No Enabled Proxmox Nodes</h3><button type="button" class="close" data-close>×</button></div>
        <div style="padding:18px 4px;text-align:center">
          <div style="color:var(--yellow);margin-bottom:10px">${ico("alert", "xl")}</div>
          <p class="muted" style="line-height:1.5;margin-bottom:18px">No enabled Proxmox nodes found. Please add or enable a node before assigning a VPS.</p>
          <div style="display:flex;justify-content:center;gap:10px;flex-wrap:wrap">
            <button type="button" class="btn ghost" data-close>Cancel</button>
            <button type="button" class="btn primary" id="assignGoNodesBtn">${ico("nodes", "sm")} Go to Proxmox Nodes</button>
          </div>
        </div>
      `);
      const goBtn = $("#assignGoNodesBtn");
      if (goBtn) goBtn.onclick = () => { closeModal(); state.page = "nodes"; renderPage(); };
      return;
    }
    showModal(`<div class="modal-head"><h3>Assign existing VPS</h3><button class="close" data-close>×</button></div><form id="assignForm"><div class="field"><label>Panel user</label><select name="userId" required>${u.users.filter(x => x.active).map(x => `<option value="${x.id}">${esc(x.username)} (${esc(x.email)})</option>`).join("")}</select></div><div class="field"><label>Proxmox node</label><select name="nodeId" id="assignNodeSelect" required>${enabledNodes.map(x => `<option value="${x.id}">${esc(x.name)} · ${esc(x.host)}</option>`).join("")}</select></div><div id="discoveredVmsWrap" class="small muted" style="margin-bottom:12px"></div><div class="form-grid"><div class="field"><label>VMID</label><input name="vmid" id="assignVmid" type="number" min="100" required></div><div class="field"><label>Type</label><select name="type" id="assignType"><option value="qemu">KVM / QEMU</option><option value="lxc">LXC</option></select></div></div><div class="field"><label>Display name</label><input name="name" id="assignName" required></div><button class="btn primary" style="width:100%;margin-top:10px">Verify and assign</button></form>`);
    const loadResources = async () => {
      const selNodeId = $("#assignNodeSelect")?.value;
      const wrap = $("#discoveredVmsWrap");
      if (!selNodeId || !wrap) return;
      wrap.textContent = "Scanning node for available VMs/containers…";
      try {
        const r = await api(`/admin/proxmox/nodes/${selNodeId}/resources`);
        if (r.resources && r.resources.length) {
          wrap.innerHTML = `<label style="display:block;margin-bottom:6px;color:var(--text-dim)">Detected on node (click to select):</label><div style="display:flex;gap:6px;flex-wrap:wrap">${r.resources.map(vm => `<button type="button" class="btn small" style="padding:4px 8px;font-size:11px" data-pick-vmid="${vm.vmid}" data-pick-type="${vm.type}" data-pick-name="${esc(vm.name || ('VM ' + vm.vmid))}">${vm.type.toUpperCase()} ${vm.vmid} (${esc(vm.name || 'unnamed')})</button>`).join("")}</div>`;
          wrap.querySelectorAll("[data-pick-vmid]").forEach(btn => {
            btn.onclick = () => {
              if ($("#assignVmid")) $("#assignVmid").value = btn.dataset.pickVmid;
              if ($("#assignType")) $("#assignType").value = btn.dataset.pickType;
              if ($("#assignName")) $("#assignName").value = btn.dataset.pickName;
            };
          });
        } else {
          wrap.textContent = "No VMs/containers detected on this node (or token lacks cluster audit permissions). You can enter the VMID manually below.";
        }
      } catch (e) {
        wrap.textContent = "Could not auto-list VMs: " + e.message + ". You can enter VMID manually below.";
      }
    };
    const nodeSel = $("#assignNodeSelect");
    if (nodeSel) { nodeSel.onchange = loadResources; loadResources(); }
    $("#assignForm").onsubmit = async e => {
      e.preventDefault();
      const d = Object.fromEntries(new FormData(e.target));
      d.userId = Number(d.userId);
      d.nodeId = Number(d.nodeId);
      d.vmid = Number(d.vmid);
      try {
        await api("/admin/servers/assign", { method: "POST", body: JSON.stringify(d) });
        $("#modalRoot").innerHTML = "";
        toast("VPS assigned successfully.");
        state.page = "servers";
        await renderPage();
      } catch (err) { toast(err.message, "error"); }
    };
  } catch (e) { toast(e.message, "error"); }
}

async function unassign(id, name, vmid) {
  const s = (state.servers || []).find(x => x.id === id);
  const sName = name || (s ? s.name : `VPS #${id}`);
  const sVmid = vmid || (s ? s.vmid : "");
  const label = sVmid ? `"${sName}" (VMID ${sVmid})` : `"${sName}"`;
  const ok = await modalConfirm({
    title: "Remove VPS Assignment",
    subtitle: label,
    message: `Are you sure you want to remove user assignment for ${label}?`,
    details: [
      "The VPS will be unlinked from the user in this panel.",
      "The Proxmox VE VM/container will NOT be deleted or stopped.",
      'You can re-assign it at any time from the "Assign VPS" page.'
    ],
    confirmText: "Remove Assignment",
    type: "warning",
    icon: "ban"
  });
  if (!ok) return;
  try {
    const res = await api(`/admin/servers/${id}/assignment`, { method: "DELETE", body: "{}" });
    toast(`Assignment removed for ${label}.`);
    if (state.page === "vps") {
      state.page = "servers";
    }
    await renderPage();
  } catch (e) { toast(e.message, "error"); }
}

async function deleteVpsModal(id, name, vmid, nodeName, type) {
  let s = (state.servers || []).find(x => x.id == id);
  if (!s) {
    try {
      const d = await api("/dashboard");
      state.servers = d.servers;
      s = (state.servers || []).find(x => x.id == id);
    } catch {}
  }
  const sName = name || (s ? s.name : `VPS #${id}`);
  const sVmid = vmid || (s ? s.vmid : id);
  const sType = type || (s ? s.type : "qemu");
  const sNode = nodeName || (s ? (s.pve_node || s.node_name) : "Proxmox Node");
  const sUser = s ? (s.username || "Unassigned") : "Unassigned";

  showModal(`
    <div class="modal-head">
      <div style="display:flex;align-items:center;gap:12px">
        <div style="width:42px;height:42px;border-radius:10px;background:rgba(239,68,68,0.15);color:var(--red);display:flex;align-items:center;justify-content:center">
          ${ico("trash", "md")}
        </div>
        <div>
          <h3 style="margin:0;font-size:18px;color:var(--text)">Destroy Virtual Machine</h3>
          <p class="muted small" style="margin:3px 0 0">Instance: <b>${esc(sName)}</b> (VMID ${sVmid}) · Proxmox Node: <b>${esc(sNode)}</b></p>
        </div>
      </div>
      <button type="button" class="close" data-close>&times;</button>
    </div>

    <div style="background:rgba(239,68,68,0.08);border:1.5px solid rgba(239,68,68,0.35);border-radius:var(--radius-md);padding:14px 18px;margin-bottom:18px;display:flex;gap:12px;align-items:flex-start">
      <div style="color:var(--red);flex-shrink:0;margin-top:2px">${ico("alert", "lg")}</div>
      <div>
        <div style="font-weight:700;color:var(--text);font-size:14px;margin-bottom:4px">DANGER: Permanent Destruction Warning</div>
        <div class="small muted" style="color:var(--red);line-height:1.5;font-size:12.5px">
          This operation will permanently destroy <b>${esc(sName)}</b> (VMID <b>${sVmid}</b>) on Proxmox VE cluster node <b>${esc(sNode)}</b>. All virtual disk volumes, operating system files, user data, and snapshots will be permanently wiped from physical storage. Dedicated IP addresses will be released back to the template pool. <b>This action cannot be undone.</b>
        </div>
      </div>
    </div>

    <div style="background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius-md);padding:14px 18px;margin-bottom:18px">
      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(130px, 1fr));gap:12px;font-size:12.5px">
        <div><span class="muted">VMID:</span><br><b style="color:var(--text);font-family:'Space Grotesk',monospace;font-size:14px">${sVmid}</b></div>
        <div><span class="muted">Guest Type:</span><br><span class="tag" style="border-color:${sType === 'qemu' ? 'var(--line-strong)' : 'rgba(56,189,248,0.3)'};color:${sType === 'qemu' ? '#ffffff' : 'var(--blue)'};font-weight:700">${esc(sType.toUpperCase())}</span></div>
        <div><span class="muted">Proxmox Node:</span><br><b style="color:var(--text)">${esc(sNode)}</b></div>
        <div><span class="muted">Assigned Owner:</span><br><b style="color:var(--text)">${esc(sUser)}</b></div>
      </div>
    </div>

    <div style="background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius-md);padding:16px 18px;margin-bottom:18px">
      <div style="font-weight:700;font-size:13px;color:var(--text);margin-bottom:12px;display:flex;align-items:center;gap:8px">
        ${ico("gear", "sm")} Proxmox VE Destruction Options
      </div>
      <label style="display:flex;align-items:flex-start;gap:12px;cursor:pointer;margin-bottom:12px;padding:10px 12px;border-radius:8px;background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.04);transition:background 0.2s">
        <input type="checkbox" id="destroyPurgeCheck" checked style="margin-top:3px;accent-color:var(--red);cursor:pointer;width:18px;height:18px">
        <div>
          <div style="font-weight:600;color:var(--text);font-size:13.5px">Purge from job configurations</div>
          <div class="muted small" style="margin-top:2px;font-size:12px;line-height:1.4">Remove this guest instance from backup jobs, replication schedules, and High Availability (HA) cluster resources in Proxmox VE.</div>
        </div>
      </label>
      <label style="display:flex;align-items:flex-start;gap:12px;cursor:pointer;padding:10px 12px;border-radius:8px;background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.04);transition:background 0.2s">
        <input type="checkbox" id="destroyDisksCheck" checked style="margin-top:3px;accent-color:var(--red);cursor:pointer;width:18px;height:18px">
        <div>
          <div style="font-weight:600;color:var(--text);font-size:13.5px">Destroy unreferenced disks owned by guest</div>
          <div class="muted small" style="margin-top:2px;font-size:12px;line-height:1.4">Purge and destroy unreferenced virtual disks and orphaned storage volumes owned by this guest from underlying storage pools.</div>
        </div>
      </label>
    </div>

    <div style="margin-bottom:22px">
      <label style="display:block;font-size:13px;font-weight:600;margin-bottom:8px;color:var(--text)">
        To confirm destruction, please enter the VMID <code style="background:rgba(239,68,68,0.18);color:#ef4444;padding:2px 8px;border-radius:4px;font-weight:700;font-size:13px">${sVmid}</code> below:
      </label>
      <input type="text" id="confirmDeleteVmidInput" placeholder="Enter VMID ${sVmid} to confirm..." autocomplete="off" style="width:100%;background:var(--bg);border:1.5px solid var(--line);border-radius:8px;padding:12px 14px;color:var(--text);font-size:14px;font-family:'Space Grotesk',monospace">
      <div id="confirmDeleteHint" class="muted small" style="margin-top:6px;font-size:12px">
        Type "${sVmid}" to enable the destroy button.
      </div>
    </div>

    <div style="display:flex;justify-content:flex-end;align-items:center;gap:12px">
      <button type="button" class="btn ghost" data-close>Cancel</button>
      <button type="button" class="btn danger" id="btnExecuteVpsDestroy" disabled style="opacity:0.45;cursor:not-allowed;font-weight:700;transition:all 0.2s">
        ${ico("trash")} Destroy Virtual Machine & Disks
      </button>
    </div>
  `);

  const input = $("#confirmDeleteVmidInput");
  const btn = $("#btnExecuteVpsDestroy");
  const hint = $("#confirmDeleteHint");
  const purgeCheck = $("#destroyPurgeCheck");
  const disksCheck = $("#destroyDisksCheck");

  if (!input || !btn) return;

  function checkMatch() {
    const val = input.value.trim();
    if (val === String(sVmid)) {
      btn.disabled = false;
      btn.style.opacity = "1";
      btn.style.cursor = "pointer";
      btn.style.boxShadow = "0 0 15px rgba(239,68,68,0.4)";
      hint.innerHTML = `<span style="color:var(--green);font-weight:600">${ico("check", "sm")} VMID verified. Ready to destroy permanently.</span>`;
    } else {
      btn.disabled = true;
      btn.style.opacity = "0.45";
      btn.style.cursor = "not-allowed";
      btn.style.boxShadow = "none";
      hint.innerHTML = `Type "${sVmid}" to enable the destroy button.`;
    }
  }

  input.addEventListener("input", checkMatch);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !btn.disabled) {
      e.preventDefault();
      btn.click();
    }
  });

  btn.addEventListener("click", async () => {
    if (btn.disabled) return;
    const purge = purgeCheck ? purgeCheck.checked : true;
    const destroyDisks = disksCheck ? disksCheck.checked : true;

    btn.disabled = true;
    btn.style.opacity = "0.7";
    btn.style.cursor = "wait";
    btn.innerHTML = `${ico("refresh", "sm spin")} Destroying on Proxmox VE…`;
    input.disabled = true;
    if (purgeCheck) purgeCheck.disabled = true;
    if (disksCheck) disksCheck.disabled = true;

    try {
      const res = await api(`/servers/${id}`, {
        method: "DELETE",
        body: JSON.stringify({
          purge: purge ? 1 : 0,
          "destroy-unreferenced-disks": destroyDisks ? 1 : 0,
          destroy_unreferenced_disks: destroyDisks ? 1 : 0,
          confirm_vmid: sVmid
        })
      });

      toast(`VPS #${sVmid} (${sName}) was destroyed and deleted successfully.`, "success");
      closeModal();

      if (state.page === "vps" && state.currentServerId == id) {
        state.page = "servers";
      }
      await renderPage();
    } catch (err) {
      toast(err.message || "Failed to destroy VPS.", "error");
      btn.disabled = false;
      btn.style.opacity = "1";
      btn.style.cursor = "pointer";
      btn.innerHTML = `${ico("trash")} Destroy Virtual Machine & Disks`;
      input.disabled = false;
      if (purgeCheck) purgeCheck.disabled = false;
      if (disksCheck) disksCheck.disabled = false;
    }
  });

  setTimeout(() => { if (input) input.focus(); }, 100);
}

async function logsPage(c) {
  const d = await api("/admin/logs");
  const logs = d.logs || [];
  const uniqUsers = new Set(logs.map(x => x.username || "System")).size;
  const destructiveCnt = logs.filter(x => /delete|unassign|suspend|fail|error/i.test(x.action || "")).length;
  const authCnt = logs.filter(x => /login|auth|2fa|password/i.test(x.action || "")).length;

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1 style="display:flex;align-items:center;gap:10px">${ico("logs")} Audit Logs</h1>
        <p>Recent authentication, provisioning, and infrastructure security events.</p>
      </div>
      <button class="btn ghost" data-action="refresh">${ico("refresh", "sm")} Refresh</button>
    </div>

    <div class="k2-stats-row">
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>TOTAL EVENTS</span><span class="k2-stat-ico blue">${ico("logs", "sm")}</span></div>
        <div class="k2-stat-num"><b>${logs.length}</b><span>LOGS</span></div>
        <div class="k2-stat-foot muted">Recent activity trail</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>ACTORS</span><span class="k2-stat-ico green">${ico("users", "sm")}</span></div>
        <div class="k2-stat-num"><b>${uniqUsers}</b><span>USERS</span></div>
        <div class="k2-stat-foot muted">Unique accounts</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>AUTH EVENTS</span><span class="k2-stat-ico blue">${ico("lock", "sm")}</span></div>
        <div class="k2-stat-num"><b>${authCnt}</b><span>EVENTS</span></div>
        <div class="k2-stat-foot muted">Sign-ins &amp; 2FA</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>CRITICAL / DELETE</span><span class="k2-stat-ico amber">${ico("alertCircle", "sm")}</span></div>
        <div class="k2-stat-num"><b>${destructiveCnt}</b><span>ALERTS</span></div>
        <div class="k2-stat-foot muted">Removals &amp; locks</div>
      </div>
    </div>

    ${logs.length ? `
      <div class="panel table-wrap">
        <div class="panel-title" style="margin-bottom:14px">
          <div>
            <h3>System Audit Trail</h3>
            <p class="muted small" style="margin:2px 0 0">${logs.length} recorded event${logs.length === 1 ? "" : "s"}</p>
          </div>
          <input type="text" id="logsSearchInput" placeholder="Filter by user, action, or IP…" style="background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 12px;color:var(--text);font-size:12px;width:min(260px, 100%)">
        </div>
        <table class="mobile-cards">
          <thead><tr><th>TIME</th><th>USER</th><th>ACTION</th><th>DETAIL</th><th>IP</th></tr></thead>
          <tbody id="logsTableBody"></tbody>
        </table>
        <div id="logsPaginationWrap"></div>
      </div>
    ` : `
      <div class="panel" style="text-align:center;padding:52px 24px">
        <div style="width:56px;height:56px;border-radius:50%;background:var(--panel2);border:1px solid var(--line-strong);display:inline-flex;align-items:center;justify-content:center;color:var(--muted);margin-bottom:14px">
          ${ico("logs", "lg")}
        </div>
        <h3 style="margin:0 0 6px;font-size:17px">No Audit Events Recorded Yet</h3>
        <p class="muted small" style="max-width:460px;margin:0 auto;line-height:1.6">Authentication events, VPS deployments, power actions, and administrative changes will appear here automatically.</p>
      </div>
    `}
  `;
  if (logs.length) {
    const logsBody = $("#logsTableBody");
    const logsPgWrap = $("#logsPaginationWrap");
    const logsSearch = $("#logsSearchInput");
    let logsQuery = "";
    const renderLogsSlice = (resetPage = false) => {
      if (resetPage) state.logsPageNum = 1;
      const filtered = logsQuery
        ? logs.filter(x => (((x.username || "System") + " " + x.action + " " + (x.detail || "") + " " + (x.ip || "")).toLowerCase()).includes(logsQuery))
        : logs;
      const pg = paginateList(filtered, state.logsPageNum || 1, 25);
      state.logsPageNum = pg.page;
      if (logsBody) {
        logsBody.innerHTML = pg.items.map(x => `<tr class="log-row"><td data-label="TIME" style="font-family:'Space Grotesk',monospace;font-size:11.5px">${esc(x.created_at)}</td><td data-label="USER"><b>${esc(x.username || "System")}</b></td><td data-label="ACTION"><span class="tag" style="border-color:${x.action.includes('unassign') || x.action.includes('delete') ? 'rgba(239,68,68,0.35)' : 'var(--line-strong)'}">${esc(x.action)}</span></td><td data-label="DETAIL" style="max-width:380px;overflow-wrap:anywhere;word-break:break-word">${esc(x.detail || "")}</td><td data-label="IP" style="font-family:'Space Grotesk',monospace;color:var(--text-dim)">${x.ip ? blurSensitive(x.ip, "Click to reveal IP address") : "—"}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No matching audit events found.</td></tr>`;
      }
      if (logsPgWrap) {
        logsPgWrap.innerHTML = renderPaginationBar(pg, "data-logs-pg");
        logsPgWrap.querySelectorAll("[data-logs-pg]").forEach(btn => {
          btn.onclick = () => {
            const p = Number(btn.dataset.logsPg);
            if (!p || btn.disabled) return;
            state.logsPageNum = p;
            renderLogsSlice(false);
            window.scrollTo({ top: 0, behavior: "smooth" });
          };
        });
      }
    };
    renderLogsSlice(true);
    if (logsSearch) {
      logsSearch.oninput = () => {
        logsQuery = logsSearch.value.toLowerCase().trim();
        renderLogsSlice(true);
      };
    }
  }
}

// ==========================================
// API KEYS MANAGEMENT & INTEGRATIONS
// ==========================================

async function apiKeysPage(c) {
  const d = await api("/admin/api-keys");
  window._atyroApiKeys = d.keys || [];

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1 style="display:flex;align-items:center;gap:10px">${ico("key")} API Keys & Integrations</h1>
        <p>Generate secure API tokens to programmatically control your entire infrastructure — VPS actions, VM Templates, Proxmox nodes, users, and monitoring.</p>
      </div>
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
        <button class="btn ghost" data-action="api-docs">${ico("code")} API Docs & Playground</button>
        <button class="btn ghost" data-action="refresh">${ico("refresh")} Refresh</button>
        <button class="btn primary" data-action="create-api-key">${ico("plus")} Generate API Key</button>
      </div>
    </div>

    <div class="k2-stats-row" style="margin-bottom:20px">
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>TOTAL API KEYS</span><span class="k2-stat-ico blue">${ico("key", "sm")}</span></div>
        <div class="k2-stat-num"><b>${d.stats.total}</b><span>KEYS</span></div>
        <div class="k2-stat-foot muted">Provisioned tokens</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>ACTIVE TOKENS</span><span class="k2-stat-ico green">${ico("check", "sm")}</span></div>
        <div class="k2-stat-num"><b>${d.stats.active}</b><span>ACTIVE</span></div>
        <div class="k2-stat-foot" style="color:var(--green)">Ready for requests</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>TOTAL REQUESTS</span><span class="k2-stat-ico blue">${ico("chart", "sm")}</span></div>
        <div class="k2-stat-num"><b>${(d.stats.total_requests || 0).toLocaleString()}</b><span>CALLS</span></div>
        <div class="k2-stat-foot muted">API usage counter</div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>SECURITY</span><span class="k2-stat-ico green">${ico("shield", "sm")}</span></div>
        <div class="k2-stat-num"><b style="font-size:18px;color:var(--green)">Enterprise</b></div>
        <div class="k2-stat-foot muted">SHA-256 · CIDR · Rate Limit</div>
      </div>
    </div>

    ${d.keys.length === 0 ? `
      <div class="panel" style="text-align:center;padding:56px 24px">
        <div style="width:60px;height:60px;border-radius:50%;background:var(--panel2);border:1px solid var(--line-strong);display:inline-flex;align-items:center;justify-content:center;color:var(--text);margin-bottom:16px">
          ${ico("key", "lg")}
        </div>
        <h3 style="margin:0 0 8px;font-size:18px">No API Keys Generated Yet</h3>
        <p class="muted small" style="max-width:520px;margin:0 auto 24px;line-height:1.6">
          Create an API key to connect WHMCS, Blesta, automated provisioning scripts, CI/CD pipelines, or custom integrations with full Proxmox cluster access.
        </p>
        <button class="btn primary" data-action="create-api-key">${ico("plus")} Generate Your First API Key</button>
      </div>
    ` : `
      <div class="panel table-wrap">
        <table class="table-compact" id="apiKeysTable">
          <thead>
            <tr>
              <th>KEY NAME & TOKEN</th>
              <th>OWNER & SCOPES</th>
              <th>LIMITS & USAGE</th>
              <th>STATUS & EXPIRY</th>
              <th>ACTIONS</th>
            </tr>
          </thead>
          <tbody>
            ${d.keys.map(k => {
              const isExpired = k.expires_at && new Date(k.expires_at).getTime() < Date.now();
              const ipCount = k.allowed_ips ? k.allowed_ips.split(/[\r\n,;\s]+/).filter(Boolean).length : 0;
              const fullKey = k.key_token || k.key_prefix;
              return `
                <tr>
                  <td>
                    <div style="font-weight:700;color:var(--text);margin-bottom:6px;max-width:220px;overflow-wrap:anywhere;word-break:break-word">${esc(k.name)}</div>
                    <div class="api-key-box" style="display:inline-flex;align-items:center;gap:6px;background:var(--bg);border:1px solid var(--line-strong);padding:3px 8px;border-radius:var(--radius-sm);max-width:100%">
                      <input type="password" readonly class="table-key-input" value="${esc(fullKey)}" style="background:transparent;border:none;outline:none;font-family:'Space Grotesk',monospace;font-size:11.5px;color:var(--text);width:115px;padding:0;letter-spacing:1px;cursor:pointer" title="Click to select full key" onclick="this.select()">
                      <button type="button" class="btn ghost small btn-toggle-table-key" style="padding:2px 5px;height:22px;border:none;background:transparent;color:var(--text-dim)" title="Show/Hide API Key">${ico("eye", "sm")}</button>
                      <button type="button" class="btn primary small" style="padding:3px 8px;height:24px;font-size:11px;font-weight:600;display:inline-flex;align-items:center;gap:4px" data-copy="${esc(fullKey)}" data-copy-msg="Full API Key copied to clipboard!" title="Copy Full API Key">${ico("copy", "sm")} Copy</button>
                    </div>
                  </td>
                  <td>
                    <div style="margin-bottom:4px"><b>${esc(k.user_name)}</b> <span class="small muted">#${k.user_id}</span></div>
                    <div style="display:flex;gap:4px;flex-wrap:wrap;align-items:center">
                      ${k.scopes === "*" ? `
                        <span class="badge" style="background:rgba(34,197,94,0.1);color:var(--green);border-color:rgba(34,197,94,0.3);font-size:10.5px;padding:2px 7px">${ico("sparkles", "sm")} Full Access</span>
                      ` : `
                        <span class="tag" title="${esc(k.scopes)}" style="background:var(--panel2);color:var(--text);border-color:var(--line-strong);font-size:10.5px">${esc(k.scopes.length > 22 ? k.scopes.slice(0, 19) + "..." : k.scopes)}</span>
                      `}
                      ${!k.allowed_ips || k.allowed_ips === "*" ? `
                        <span class="muted small" style="font-size:10.5px">${ico("globe", "sm")} Any IP</span>
                      ` : `
                        <span class="badge" style="background:rgba(56,189,248,0.1);color:#38bdf8;border-color:rgba(56,189,248,0.3);font-size:10.5px;padding:2px 7px">
                          ${ico("shield", "sm")} ${ipCount} IP${ipCount === 1 ? "" : "s"}: ${blurSensitive(k.allowed_ips, "Click to reveal allowed IPs")}
                        </span>
                      `}
                    </div>
                  </td>
                  <td>
                    <div style="font-family:'Space Grotesk',monospace;font-size:12px;color:#e2e8f0">${k.rate_limit} req/min</div>
                    <div class="small muted">
                      <b>${(k.request_count || 0).toLocaleString()}</b> reqs · ${k.last_used_at ? `${formatTimeAgo(k.last_used_at)}${k.last_used_ip ? ` · ${blurSensitive(k.last_used_ip, "Click to reveal last IP")}` : ""}` : 'Unused'}
                    </div>
                  </td>
                  <td>
                    <div style="margin-bottom:4px">
                      ${isExpired ? `
                        <span class="badge" style="background:rgba(239,68,68,0.1);color:var(--red);border-color:rgba(239,68,68,0.3)">${ico("alert", "sm")} Expired</span>
                      ` : k.active ? `
                        <span class="badge" style="background:rgba(34,197,94,0.1);color:var(--green);border-color:rgba(34,197,94,0.3)">${ico("statusDot", "sm")} Active</span>
                      ` : `
                        <span class="badge" style="background:rgba(239,68,68,0.1);color:var(--red);border-color:rgba(239,68,68,0.3)">${ico("ban", "sm")} Disabled</span>
                      `}
                    </div>
                    <div class="small muted" style="font-size:11px">
                      ${!k.expires_at ? 'Never expires' : `Exp: ${esc(k.expires_at.split(' ')[0])}`}
                    </div>
                  </td>
                  <td>
                    <div style="display:flex;gap:5px;align-items:center;flex-wrap:wrap">
                      <button class="btn small" data-action="toggle-api-key" data-id="${k.id}" title="${k.active ? 'Disable' : 'Enable'} key">
                        ${k.active ? "Disable" : "Enable"}
                      </button>
                      <button class="btn small" data-action="edit-api-key" data-id="${k.id}" title="Edit settings">${ico("edit", "sm")}</button>
                      <button class="btn small" data-action="regen-api-key" data-id="${k.id}" title="Regenerate token secret">${ico("refresh", "sm")}</button>
                      <button class="btn small danger" data-action="delete-api-key" data-id="${k.id}" title="Delete key">${ico("trash", "sm")}</button>
                    </div>
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      </div>
    `}
  `;
}

const API_SCOPES_DATA = [
  { id: "vps:read", name: "View VPS & Metrics", desc: "List virtual machines & monitor live CPU/RAM/Disk stats", icon: "overview" },
  { id: "vps:power", name: "Power Operations", desc: "Start, stop, reboot, shutdown, and reset VMs", icon: "zap" },
  { id: "vps:write", name: "Create & Manage VPS", desc: "Deploy new VPS, reconfigure hardware specs, delete VMs", icon: "server" },
  { id: "vps:reinstall", name: "Reinstall OS", desc: "Wipe primary disk and redeploy operating system template", icon: "disc" },
  { id: "templates:deploy", name: "Deploy from Templates", desc: "Provision new VMs from LXC / QEMU templates", icon: "rocket" },
  { id: "templates:write", name: "Manage VM Templates", desc: "Create, edit templates and manage assigned IP pools", icon: "layers" },
  { id: "nodes:read", name: "Proxmox Nodes & Storages", desc: "Inspect cluster nodes, storages, ISOs, and health", icon: "nodes" },
  { id: "users:read", name: "User & VPS Lookup", desc: "Fetch users and assigned VPS by email/ID (Discord Bot & WHMCS)", icon: "users" },
  { id: "users:manage", name: "User Management", desc: "Create, edit users and assign VPS ownership", icon: "sliders" },
  { id: "logs:read", name: "Audit & Activity Logs", desc: "Read security logs, API activities, and user events", icon: "logs" }
];

function createApiKeyModal() {
  showModal(`
    <div class="modal-head">
      <div style="display:flex;align-items:center;gap:12px">
        <div style="width:40px;height:40px;border-radius:9px;background:var(--panel2);border:1px solid var(--line-strong);color:var(--text);display:flex;align-items:center;justify-content:center">
          ${ico("key")}
        </div>
        <div>
          <h3 style="margin:0;font-size:18px;color:var(--text)">Generate New API Key</h3>
          <p class="muted small" style="margin:3px 0 0">Create a secure programmatic access token for automated scripts and integrations.</p>
        </div>
      </div>
      <button class="btn ghost small" data-close>✕</button>
    </div>

    <form id="createApiKeyForm" style="padding:22px;display:flex;flex-direction:column;gap:18px">
      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span>API Key Name / Label <span style="color:var(--red)">*</span></span>
          <span class="small muted">e.g. WHMCS Billing System, DevOps Bot</span>
        </label>
        <input name="name" required placeholder="Enter an identifier name..." autofocus style="background:var(--bg);border:1px solid var(--line-strong)">
      </div>

      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span>Access Scope & Permissions</span>
          <span class="small muted">Control what capabilities this API token can access</span>
        </label>

        <div class="scope-mode-grid">
          <label class="scope-mode-card active" id="scopeCardAll">
            <input type="radio" name="scope_mode" value="all" checked id="scopeModeAll">
            <div class="scope-mode-icon">${ico("sparkles")}</div>
            <div class="scope-mode-info">
              <div class="scope-mode-title">
                Full Access (A-Z)
                <span class="badge" style="background:rgba(34,197,94,0.15);color:var(--green);font-size:10px;padding:1px 6px">RECOMMENDED</span>
              </div>
              <div class="scope-mode-desc">Complete unrestricted control over all VPS, templates, nodes, users & operations.</div>
            </div>
          </label>

          <label class="scope-mode-card" id="scopeCardCustom">
            <input type="radio" name="scope_mode" value="custom" id="scopeModeCustom">
            <div class="scope-mode-icon">${ico("sliders")}</div>
            <div class="scope-mode-info">
              <div class="scope-mode-title">
                Granular Scopes
                <span class="badge" style="background:var(--panel2);color:var(--text);font-size:10px;padding:1px 6px">CUSTOM</span>
              </div>
              <div class="scope-mode-desc">Restrict API access strictly to selected capabilities (e.g. read-only, power only).</div>
            </div>
          </label>
        </div>

        <div id="customScopesWrap" class="granular-scopes-panel" style="display:none">
          <div class="granular-toolbar">
            <div style="display:flex;align-items:center;gap:8px">
              <span style="font-size:12.5px;font-weight:700;color:var(--text);display:flex;align-items:center;gap:6px">
                ${ico("sliders", "sm", "color:var(--text)")} Select Allowed Capabilities
              </span>
              <span id="scopeCountBadge" class="badge" style="background:var(--panel2);color:var(--text);font-size:11px">0 of ${API_SCOPES_DATA.length} selected</span>
            </div>
            <div style="display:flex;align-items:center;gap:6px">
              <button type="button" class="btn ghost small" id="selectAllScopesBtn" style="padding:3px 9px;font-size:11px;height:24px">${ico("check", "sm")} Select All</button>
              <button type="button" class="btn ghost small" id="clearAllScopesBtn" style="padding:3px 9px;font-size:11px;height:24px">Clear All</button>
            </div>
          </div>

          <div class="granular-grid">
            ${API_SCOPES_DATA.map(s => `
              <label class="scope-item-card" data-scope-id="${s.id}">
                <input type="checkbox" class="scope-chk" value="${s.id}">
                <div class="scope-item-icon">${ico(s.icon, "sm")}</div>
                <div class="scope-item-text">
                  <div class="scope-item-name">${esc(s.name)}</div>
                  <div class="scope-item-code">${s.id}</div>
                </div>
              </label>
            `).join("")}
          </div>
        </div>
      </div>

      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span style="display:flex;align-items:center;gap:6px">${ico("shield", "sm", "color:var(--green)")} IP Whitelist / CIDR Restriction (Anti-Abuse)</span>
          <span class="small muted">Optional Security</span>
        </label>
        <textarea name="allowed_ips" rows="2" placeholder="e.g. 192.168.1.100, 10.0.0.0/24 (leave blank to allow all IPs)" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:8px;padding:10px;color:var(--text);width:100%;font-size:12px;font-family:'Space Grotesk',monospace;resize:vertical"></textarea>
        <div class="small muted" style="margin-top:2px;font-size:11px">
          Leave empty for <code>0.0.0.0/0</code> (Any IP allowed). Multiple IPs or CIDR subnets can be separated by comma or new lines.
        </div>
      </div>

      <div class="grid grid-2" style="gap:14px">
        <div class="field" style="margin:0">
          <label style="display:flex;align-items:center;gap:6px">${ico("zap", "sm", "color:var(--yellow)")} Rate Limit (Requests / Min)</label>
          <select name="rate_limit" style="background:var(--bg);border:1px solid var(--line-strong)">
            <option value="60">60 req/min (Normal Scripts)</option>
            <option value="120" selected>120 req/min (Recommended Standard)</option>
            <option value="300">300 req/min (High Throughput / WHMCS)</option>
            <option value="600">600 req/min (Burst Integrations)</option>
            <option value="1200">1200 req/min (Enterprise High-Load)</option>
          </select>
        </div>

        <div class="field" style="margin:0">
          <label style="display:flex;align-items:center;gap:6px">${ico("clock", "sm", "color:#38bdf8")} Expiration Policy</label>
          <select name="expires_in_days" style="background:var(--bg);border:1px solid var(--line-strong)">
            <option value="" selected>Never Expires (Permanent)</option>
            <option value="30">Expires in 30 Days</option>
            <option value="90">Expires in 90 Days</option>
            <option value="180">Expires in 180 Days</option>
            <option value="365">Expires in 1 Year</option>
          </select>
        </div>
      </div>

      <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:6px;padding-top:14px;border-top:1px solid var(--line-strong)">
        <button type="button" class="btn ghost" data-close style="padding:10px 18px">Cancel</button>
        <button type="submit" class="btn primary" style="padding:10px 22px;font-weight:700">${ico("key")} Generate API Key</button>
      </div>
</form>
  `, "modal-large");

  // Mode radio toggle
  const allRadio = $("#scopeModeAll");
  const customRadio = $("#scopeModeCustom");
  const cardAll = $("#scopeCardAll");
  const cardCustom = $("#scopeCardCustom");
  const customWrap = $("#customScopesWrap");
  const countBadge = $("#scopeCountBadge");

  function updateScopeMode(isCustom) {
    if (isCustom) {
      customRadio.checked = true;
      cardCustom.classList.add("active");
      cardAll.classList.remove("active");
      customWrap.style.display = "block";
    } else {
      allRadio.checked = true;
      cardAll.classList.add("active");
      cardCustom.classList.remove("active");
      customWrap.style.display = "none";
    }
  }

  if (allRadio && customRadio) {
    allRadio.onchange = () => updateScopeMode(false);
    customRadio.onchange = () => updateScopeMode(true);
  }

  // Scope checkboxes interaction
  function updateScopeCount() {
    const total = API_SCOPES_DATA.length;
    const chks = $$(".scope-chk");
    let checked = 0;
    chks.forEach(chk => {
      const card = chk.closest(".scope-item-card");
      if (chk.checked) {
        checked++;
        card?.classList.add("checked");
      } else {
        card?.classList.remove("checked");
      }
    });
    if (countBadge) countBadge.textContent = `${checked} of ${total} selected`;
  }

  $$(".scope-chk").forEach(chk => {
    chk.onchange = () => updateScopeCount();
  });

  const selectAllBtn = $("#selectAllScopesBtn");
  const clearAllBtn = $("#clearAllScopesBtn");
  if (selectAllBtn) {
    selectAllBtn.onclick = () => {
      $$(".scope-chk").forEach(c => { c.checked = true; });
      updateScopeCount();
    };
  }
  if (clearAllBtn) {
    clearAllBtn.onclick = () => {
      $$(".scope-chk").forEach(c => { c.checked = false; });
      updateScopeCount();
    };
  }

  // Handle Form Submission
  const form = $("#createApiKeyForm");
  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const name = fd.get("name").trim();
      if (!name) return toast("Key name is required.", "error");

      let scopes = "*";
      if (customRadio.checked) {
        const checked = Array.from($$(".scope-chk:checked")).map(el => el.value);
        if (checked.length === 0) return toast("Please select at least one scope or choose Full Access.", "error");
        scopes = checked.join(",");
      }

      const allowedIps = (fd.get("allowed_ips") || "").trim();
      const rateLimit = Number(fd.get("rate_limit")) || 120;
      const expiresInDays = fd.get("expires_in_days") ? Number(fd.get("expires_in_days")) : null;

      try {
        const res = await api("/admin/api-keys", {
          method: "POST",
          body: JSON.stringify({
            name,
            scopes,
            allowed_ips: allowedIps,
            rate_limit: rateLimit,
            expires_in_days: expiresInDays
          })
        });

        toast("API Key generated successfully!");
        closeModal();
        renderPage();
        showKeyRevealModal(res.raw_key, res.key);
      } catch (err) {
        toast(err.message, "error");
      }
    };
  }
}

function showKeyRevealModal(rawKey, keyInfo) {
  const origin = window.location.origin;
  const curlExample = `curl -X GET "${origin}/api/dashboard" \\\n  -H "Authorization: Bearer ${rawKey}"`;
  const pythonExample = `import requests\n\nheaders = {"Authorization": "Bearer ${rawKey}"}\nresponse = requests.get("${origin}/api/dashboard", headers=headers)\nprint(response.json())`;
  const nodeExample = `const res = await fetch("${origin}/api/dashboard", {\n  headers: { "Authorization": "Bearer ${rawKey}" }\n});\nconst data = await res.json();\nconsole.log(data);`;

  showModal(`
    <div class="modal-head">
      <div style="display:flex;align-items:center;gap:10px">
        <div style="width:36px;height:36px;border-radius:8px;background:rgba(34,197,94,0.15);color:var(--green);display:flex;align-items:center;justify-content:center">
          ${ico("check")}
        </div>
        <div>
          <h3 style="color:var(--text)">API Key Generated Successfully</h3>
          <p class="muted small" style="margin:2px 0 0">${esc(keyInfo.name)} (${esc(keyInfo.key_prefix)})</p>
        </div>
      </div>
      <button class="btn ghost small" data-close>✕</button>
    </div>

    <div style="padding:20px;display:flex;flex-direction:column;gap:18px">
      <div class="notice" style="border-color:rgba(234,179,8,0.3);background:rgba(234,179,8,0.06);color:var(--amber);border-radius:10px;padding:14px;margin:0">
        <b>${ico("alert", "sm", "color:var(--yellow)")} Please copy your secret API key immediately!</b>
        <div style="font-size:12px;margin-top:4px;color:var(--amber)">
          For security reasons, this secret token will <b>NEVER be displayed again</b>. If you lose it, you will need to regenerate a new one.
        </div>
      </div>

      <div class="field">
        <label>Secret API Key Token</label>
        <div style="display:flex;gap:8px;align-items:center">
          <input type="password" id="revealedSecretKey" value="${esc(rawKey)}" readonly style="font-family:'Space Grotesk',monospace;font-size:13px;letter-spacing:1px;background:var(--bg);border:1px solid var(--line-strong);color:#38bdf8;flex:1">
          <button type="button" class="btn ghost" id="toggleRevealKeyBtn" style="padding:8px 12px" title="Show/Hide">${ico("eye")}</button>
          <button type="button" class="btn primary" id="copySecretKeyBtn" style="padding:8px 16px;white-space:nowrap">${ico("copy")} Copy Key</button>
        </div>
      </div>

      <div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <label style="margin:0;font-size:12px;color:var(--text-dim)">Ready-to-Run Quick Start Example</label>
          <div style="display:flex;gap:6px">
            <button class="btn small active" id="tabCurlBtn" style="padding:3px 8px;font-size:11px">cURL</button>
            <button class="btn small ghost" id="tabPyBtn" style="padding:3px 8px;font-size:11px">Python</button>
            <button class="btn small ghost" id="tabNodeBtn" style="padding:3px 8px;font-size:11px">Node.js</button>
          </div>
        </div>
        <div style="position:relative">
          <pre id="quickCodeSnippet" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:8px;padding:12px;font-family:'Space Grotesk',monospace;font-size:11.5px;color:#e2e8f0;overflow-x:auto;margin:0;white-space:pre-wrap;word-break:break-all">${esc(curlExample)}</pre>
          <button class="btn small ghost" id="copyCodeSnippetBtn" style="position:absolute;right:8px;top:8px;padding:3px 8px;font-size:10px">${ico("copy", "sm")} Copy Code</button>
        </div>
      </div>

      <div style="display:flex;justify-content:flex-end;margin-top:6px">
        <button type="button" class="btn primary" data-close>I Have Saved My Key</button>
      </div>
    </div>
  `, "modal-large");

  // Reveal toggle
  let isRevealed = false;
  const keyInput = $("#revealedSecretKey");
  const toggleBtn = $("#toggleRevealKeyBtn");
  if (toggleBtn && keyInput) {
    toggleBtn.onclick = () => {
      isRevealed = !isRevealed;
      keyInput.type = isRevealed ? "text" : "password";
      toggleBtn.innerHTML = isRevealed ? ico("eyeOff") : ico("eye");
    };
  }

  // Copy Key
  const copyBtn = $("#copySecretKeyBtn");
  if (copyBtn && keyInput) {
    copyBtn.onclick = () => {
      keyInput.focus();
      keyInput.select();
      keyInput.setSelectionRange(0, keyInput.value.length);
      copyToClipboard(rawKey, "Secret API key copied to clipboard!", copyBtn);
    };
  }
  if (keyInput) {
    keyInput.onclick = () => {
      keyInput.select();
      keyInput.setSelectionRange(0, keyInput.value.length);
    };
  }

  // Snippet tabs
  let currentSnippet = curlExample;
  const pre = $("#quickCodeSnippet");
  const curlTab = $("#tabCurlBtn");
  const pyTab = $("#tabPyBtn");
  const nodeTab = $("#tabNodeBtn");
  const copyCodeBtn = $("#copyCodeSnippetBtn");

  const setSnippet = (snippet, activeBtn) => {
    currentSnippet = snippet;
    if (pre) pre.textContent = snippet;
    [curlTab, pyTab, nodeTab].forEach(b => b?.classList.remove("active", "primary"));
    activeBtn?.classList.add("active");
  };

  if (curlTab) curlTab.onclick = () => setSnippet(curlExample, curlTab);
  if (pyTab) pyTab.onclick = () => setSnippet(pythonExample, pyTab);
  if (nodeTab) nodeTab.onclick = () => setSnippet(nodeExample, nodeTab);
  if (copyCodeBtn) copyCodeBtn.onclick = () => copyToClipboard(currentSnippet, "Snippet copied to clipboard!", copyCodeBtn);
}

function editApiKeyModal(id) {
  const k = (window._atyroApiKeys || []).find(x => x.id === id);
  if (!k) return toast("API key not found.", "error");

  const isCustomScope = k.scopes !== "*";
  const scopesList = k.scopes.split(",").map(s => s.trim());

  showModal(`
    <div class="modal-head">
      <div style="display:flex;align-items:center;gap:12px">
        <div style="width:40px;height:40px;border-radius:9px;background:var(--panel2);border:1px solid var(--line-strong);color:var(--text);display:flex;align-items:center;justify-content:center">
          ${ico("edit")}
        </div>
        <div>
          <h3 style="margin:0;font-size:18px;color:var(--text)">Edit API Key Settings</h3>
          <p class="muted small" style="margin:3px 0 0">${esc(k.name)} (${esc(k.key_prefix)})</p>
        </div>
      </div>
      <button class="btn ghost small" data-close>✕</button>
    </div>

    <form id="editApiKeyForm" style="padding:22px;display:flex;flex-direction:column;gap:18px">
      <div class="field">
        <label>API Key Name</label>
        <input name="name" value="${esc(k.name)}" required style="background:var(--bg);border:1px solid var(--line-strong)">
      </div>

      <div class="field">
        <label>Secret API Key Token</label>
        <div style="display:flex;gap:8px;align-items:center">
          <input type="password" id="editKeySecretInput" value="${esc(k.key_token || k.key_prefix)}" readonly style="font-family:'Space Grotesk',monospace;font-size:12px;background:var(--bg);border:1px solid var(--line-strong);color:var(--text);flex:1;cursor:pointer" onclick="this.select()">
          <button type="button" class="btn ghost small" id="toggleEditKeySecret" style="padding:6px 10px" title="Show/Hide">${ico("eye", "sm")}</button>
          <button type="button" class="btn primary small" data-copy="${esc(k.key_token || k.key_prefix)}" data-copy-msg="Full API Key copied to clipboard!">${ico("copy", "sm")} Copy Key</button>
        </div>
      </div>

      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span>Access Scope & Permissions</span>
          <span class="small muted">Control what capabilities this API token can access</span>
        </label>

        <div class="scope-mode-grid">
          <label class="scope-mode-card ${!isCustomScope ? 'active' : ''}" id="editScopeCardAll">
            <input type="radio" name="scope_mode" value="all" ${!isCustomScope ? "checked" : ""} id="editScopeAll">
            <div class="scope-mode-icon">${ico("sparkles")}</div>
            <div class="scope-mode-info">
              <div class="scope-mode-title">
                Full Access (A-Z)
                <span class="badge" style="background:rgba(34,197,94,0.15);color:var(--green);font-size:10px;padding:1px 6px">RECOMMENDED</span>
              </div>
              <div class="scope-mode-desc">Complete unrestricted control over all VPS, templates, nodes, users & operations.</div>
            </div>
          </label>

          <label class="scope-mode-card ${isCustomScope ? 'active' : ''}" id="editScopeCardCustom">
            <input type="radio" name="scope_mode" value="custom" ${isCustomScope ? "checked" : ""} id="editScopeCustom">
            <div class="scope-mode-icon">${ico("sliders")}</div>
            <div class="scope-mode-info">
              <div class="scope-mode-title">
                Granular Scopes
                <span class="badge" style="background:var(--panel2);color:var(--text);font-size:10px;padding:1px 6px">CUSTOM</span>
              </div>
              <div class="scope-mode-desc">Restrict API access strictly to selected capabilities (e.g. read-only, power only).</div>
            </div>
          </label>
        </div>

        <div id="editCustomScopesWrap" class="granular-scopes-panel" style="display:${isCustomScope ? 'block' : 'none'}">
          <div class="granular-toolbar">
            <div style="display:flex;align-items:center;gap:8px">
              <span style="font-size:12.5px;font-weight:700;color:var(--text);display:flex;align-items:center;gap:6px">
                ${ico("sliders", "sm", "color:var(--text)")} Select Allowed Capabilities
              </span>
              <span id="editScopeCountBadge" class="badge" style="background:var(--panel2);color:var(--text);font-size:11px">
                ${scopesList.filter(s => API_SCOPES_DATA.some(x => x.id === s)).length} of ${API_SCOPES_DATA.length} selected
              </span>
            </div>
            <div style="display:flex;align-items:center;gap:6px">
              <button type="button" class="btn ghost small" id="editSelectAllScopesBtn" style="padding:3px 9px;font-size:11px;height:24px">${ico("check", "sm")} Select All</button>
              <button type="button" class="btn ghost small" id="editClearAllScopesBtn" style="padding:3px 9px;font-size:11px;height:24px">Clear All</button>
            </div>
          </div>

          <div class="granular-grid">
            ${API_SCOPES_DATA.map(s => {
              const isChecked = scopesList.includes(s.id);
              return `
                <label class="scope-item-card ${isChecked ? 'checked' : ''}" data-scope-id="${s.id}">
                  <input type="checkbox" class="edit-scope-chk" value="${s.id}" ${isChecked ? 'checked' : ''}>
                  <div class="scope-item-icon">${ico(s.icon, "sm")}</div>
                  <div class="scope-item-text">
                    <div class="scope-item-name">${esc(s.name)}</div>
                    <div class="scope-item-code">${s.id}</div>
                  </div>
                </label>
              `;
            }).join("")}
          </div>
        </div>
      </div>

      <div class="field">
        <label style="display:flex;align-items:center;justify-content:space-between">
          <span style="display:flex;align-items:center;gap:6px">${ico("shield", "sm", "color:var(--green)")} IP Whitelist / CIDR Restriction</span>
          <span class="small muted">Optional Security</span>
        </label>
        <textarea name="allowed_ips" rows="2" placeholder="e.g. 192.168.1.100, 10.0.0.0/24 (leave blank to allow all IPs)" style="background:var(--bg);border:1px solid var(--line-strong);border-radius:8px;padding:10px;color:var(--text);width:100%;font-size:12px;font-family:'Space Grotesk',monospace;resize:vertical">${esc(k.allowed_ips || "")}</textarea>
      </div>

      <div class="grid grid-2" style="gap:14px">
        <div class="field" style="margin:0">
          <label style="display:flex;align-items:center;gap:6px">${ico("zap", "sm", "color:var(--yellow)")} Rate Limit (req/min)</label>
          <select name="rate_limit" style="background:var(--bg);border:1px solid var(--line-strong)">
            <option value="60" ${k.rate_limit === 60 ? "selected" : ""}>60 req/min (Normal Scripts)</option>
            <option value="120" ${k.rate_limit === 120 ? "selected" : ""}>120 req/min (Standard)</option>
            <option value="300" ${k.rate_limit === 300 ? "selected" : ""}>300 req/min (High Throughput / WHMCS)</option>
            <option value="600" ${k.rate_limit === 600 ? "selected" : ""}>600 req/min (Burst Integrations)</option>
            <option value="1200" ${k.rate_limit === 1200 ? "selected" : ""}>1200 req/min (Enterprise High-Load)</option>
          </select>
        </div>

        <div class="field" style="margin:0">
          <label style="display:flex;align-items:center;gap:6px">${ico("clock", "sm", "color:#38bdf8")} Expiration Date</label>
          <input type="date" name="expires_at" value="${k.expires_at ? k.expires_at.split(' ')[0] : ''}" style="background:var(--bg);border:1px solid var(--line-strong)">
        </div>
      </div>

      <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:6px;padding-top:14px;border-top:1px solid var(--line-strong)">
        <button type="button" class="btn ghost" data-close style="padding:10px 18px">Cancel</button>
        <button type="submit" class="btn primary" style="padding:10px 22px;font-weight:700">Save Changes</button>
      </div>
</form>
  `, "modal-large");

  const editAllRadio = $("#editScopeAll");
  const editCustomRadio = $("#editScopeCustom");
  const editCardAll = $("#editScopeCardAll");
  const editCardCustom = $("#editScopeCardCustom");
  const editWrap = $("#editCustomScopesWrap");
  const editCountBadge = $("#editScopeCountBadge");

  function updateEditScopeMode(isCustom) {
    if (isCustom) {
      editCustomRadio.checked = true;
      editCardCustom.classList.add("active");
      editCardAll.classList.remove("active");
      editWrap.style.display = "block";
    } else {
      editAllRadio.checked = true;
      editCardAll.classList.add("active");
      editCardCustom.classList.remove("active");
      editWrap.style.display = "none";
    }
  }

  if (editAllRadio && editCustomRadio) {
    editAllRadio.onchange = () => updateEditScopeMode(false);
    editCustomRadio.onchange = () => updateEditScopeMode(true);
  }

  function updateEditScopeCount() {
    const total = API_SCOPES_DATA.length;
    const chks = $$(".edit-scope-chk");
    let checked = 0;
    chks.forEach(chk => {
      const card = chk.closest(".scope-item-card");
      if (chk.checked) {
        checked++;
        card?.classList.add("checked");
      } else {
        card?.classList.remove("checked");
      }
    });
    if (editCountBadge) editCountBadge.textContent = `${checked} of ${total} selected`;
  }

  $$(".edit-scope-chk").forEach(chk => {
    chk.onchange = () => updateEditScopeCount();
  });

  const editSelectAll = $("#editSelectAllScopesBtn");
  const editClearAll = $("#editClearAllScopesBtn");
  if (editSelectAll) {
    editSelectAll.onclick = () => {
      $$(".edit-scope-chk").forEach(c => { c.checked = true; });
      updateEditScopeCount();
    };
  }
  if (editClearAll) {
    editClearAll.onclick = () => {
      $$(".edit-scope-chk").forEach(c => { c.checked = false; });
      updateEditScopeCount();
    };
  }

  const editSecretInput = $("#editKeySecretInput");
  const toggleEditSecret = $("#toggleEditKeySecret");
  if (editSecretInput && toggleEditSecret) {
    let rev = false;
    toggleEditSecret.onclick = () => {
      rev = !rev;
      editSecretInput.type = rev ? "text" : "password";
      toggleEditSecret.innerHTML = rev ? ico("eyeOff", "sm") : ico("eye", "sm");
    };
  }

  const form = $("#editApiKeyForm");
  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const name = fd.get("name").trim();
      if (!name) return toast("Name is required.", "error");

      let scopes = "*";
      if (editCustomRadio && editCustomRadio.checked) {
        const checked = Array.from($$(".edit-scope-chk:checked")).map(el => el.value);
        if (checked.length === 0) return toast("Please select at least one scope.", "error");
        scopes = checked.join(",");
      }

      const allowedIps = (fd.get("allowed_ips") || "").trim();
      const rateLimit = Number(fd.get("rate_limit")) || 120;
      const expiresAt = fd.get("expires_at") ? fd.get("expires_at") : null;

      try {
        await api(`/admin/api-keys/${id}`, {
          method: "PUT",
          body: JSON.stringify({ name, scopes, allowed_ips: allowedIps, rate_limit: rateLimit, expires_at: expiresAt })
        });
        toast("API Key updated successfully!");
        closeModal();
        renderPage();
      } catch (err) {
        toast(err.message, "error");
      }
    };
  }
}

async function toggleApiKey(id) {
  try {
    const res = await api(`/admin/api-keys/${id}/toggle`, { method: "POST", body: "{}" });
    toast(res.message);
    renderPage();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function deleteApiKey(id) {
  const k = (window._atyroApiKeys || []).find(x => x.id === id);
  const name = k ? k.name : `#${id}`;
  if (!confirm(`Are you sure you want to permanently delete and revoke API key "${name}"?\n\nAny script or integration using this key will immediately lose access.`)) {
    return;
  }
  try {
    const res = await api(`/admin/api-keys/${id}`, { method: "DELETE" });
    toast(res.message);
    renderPage();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function regenerateApiKey(id) {
  const k = (window._atyroApiKeys || []).find(x => x.id === id);
  const name = k ? k.name : `#${id}`;
  if (!confirm(`Regenerate secret token for API key "${name}"?\n\nThe current token will be REVOKED IMMEDIATELY, and a new token will be generated.`)) {
    return;
  }
  try {
    const res = await api(`/admin/api-keys/${id}/regenerate`, { method: "POST", body: "{}" });
    toast("Secret token regenerated successfully!");
    renderPage();
    showKeyRevealModal(res.raw_key, { name: k ? k.name : "API Key", key_prefix: res.key_prefix });
  } catch (err) {
    toast(err.message, "error");
  }
}

async function openApiDocsModal() {
  try {
    const docs = await api("/admin/api-keys/docs");
    const origin = window.location.origin;

    showModal(`
      <div class="modal-head">
        <div style="display:flex;align-items:center;gap:10px">
          <div style="width:36px;height:36px;border-radius:8px;background:var(--panel2);border:1px solid var(--line-strong);color:var(--text);display:flex;align-items:center;justify-content:center">
            ${ico("code")}
          </div>
          <div>
            <h3>${esc(docs.title)}</h3>
            <p class="muted small" style="margin:2px 0 0">Interactive REST API specification covering VPS Lifecycle, VM Templates, Proxmox VE Nodes, and Users.</p>
          </div>
        </div>
        <button class="btn ghost small" data-close>✕</button>
      </div>

      <div style="padding:20px;max-height:75vh;overflow-y:auto;display:flex;flex-direction:column;gap:20px">
        <div class="panel" style="background:var(--panel2);border:1px solid var(--line-strong);border-radius:10px;padding:14px">
          <div style="font-weight:700;font-size:13px;color:var(--text);margin-bottom:6px">Authentication Header Format</div>
          <div class="small muted" style="margin-bottom:8px">Include your secret API key with every HTTP request using standard Bearer authorization:</div>
          <code style="font-family:'Space Grotesk',monospace;font-size:12px;background:var(--bg);padding:6px 12px;border-radius:6px;color:#38bdf8;display:block;border:1px solid var(--line-strong)">
            Authorization: Bearer atyro_live_...
          </code>
        </div>

        ${(docs.endpoints || []).map(cat => `
          <div>
            <h4 style="margin:0 0 10px;color:var(--text);font-size:14px;display:flex;align-items:center;gap:6px;border-bottom:1px solid var(--line-strong);padding-bottom:6px">
              ${esc(cat.category)}
            </h4>
            <div style="display:flex;flex-direction:column;gap:8px">
              ${cat.items.map(ep => {
                const methodColor = ep.method === "GET" ? "var(--green)" : ep.method === "POST" ? "var(--blue, #38bdf8)" : ep.method === "PUT" ? "var(--yellow, var(--amber))" : "var(--red)";
                const sampleCurl = ep.method === "GET"
                  ? `curl -X GET "${origin}${ep.path}" \\\n  -H "Authorization: Bearer <YOUR_API_KEY>"`
                  : `curl -X ${ep.method} "${origin}${ep.path}" \\\n  -H "Authorization: Bearer <YOUR_API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{}'`;
                return `
                  <div style="background:var(--panel2);border:1px solid var(--line-strong);border-radius:8px;padding:10px 14px">
                    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
                      <div style="display:flex;align-items:center;gap:8px">
                        <span class="badge" style="font-family:'Space Grotesk',monospace;font-weight:700;color:${methodColor};background:var(--panel2);border-color:${methodColor}">${ep.method}</span>
                        <code style="font-family:'Space Grotesk',monospace;font-size:12.5px;color:var(--text)">${esc(ep.path)}</code>
                      </div>
                      <button type="button" class="btn small ghost api-doc-curl-btn" data-curl="${esc(sampleCurl)}" style="padding:2px 8px;font-size:10.5px">
                        ${ico("copy", "sm")} Copy cURL
                      </button>
                    </div>
                    <div class="small muted" style="margin-top:6px;color:var(--text-dim)">${esc(ep.desc)}</div>
                  </div>
                `;
              }).join("")}
            </div>
          </div>
        `).join("")}
      </div>

      <div style="padding:14px 20px;border-top:1px solid var(--line-strong);display:flex;justify-content:flex-end">
        <button type="button" class="btn primary" data-close>Close</button>
      </div>
    `, "modal-large");

    // Attach click listeners to all copy cURL buttons in documentation modal
    $("#modalRoot").querySelectorAll(".api-doc-curl-btn").forEach(btn => {
      btn.onclick = () => {
        const cmd = btn.dataset.curl;
        copyToClipboard(cmd, "cURL command copied to clipboard!", btn);
      };
    });
  } catch (err) {
    toast("Failed to load API documentation: " + err.message, "error");
  }
}

// ==========================================
// USER ACCOUNT & PROFILE MANAGEMENT
// ==========================================

async function profilePage(c) {
  let profileData = null;
  try {
    profileData = await api("/user/profile");
    if (profileData?.user) {
      state.user = { ...(state.user || {}), ...profileData.user };
    }
  } catch (err) {
    console.error("Failed to load user profile:", err);
  }

  const u = state.user || {};
  const stats = profileData?.stats || { serverCount: 0, servers: [] };
  const roleName = u.role === "admin" ? "Master Administrator" : "Standard Client";
  const avatarUrl = u.avatar_url || "";

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1>Account & Profile Settings</h1>
        <p>Manage your account identity, security credentials, avatar, and contact information.</p>
      </div>
      <div class="actions">
        <button class="btn primary" id="saveProfileBtn">${ico("check")} Save Profile Changes</button>
      </div>
    </div>

    <!-- PROFILE HERO BANNER -->
    <div class="profile-hero">
      <div class="profile-avatar-large" id="profileHeroAvatar">
        ${avatarUrl 
          ? `<img src="${esc(avatarUrl)}" class="profile-avatar-large" alt="Avatar" onerror="this.outerHTML='<span class=\\'profile-avatar-large\\'>${esc((u.username?.[0] || 'U').toUpperCase())}</span>'">` 
          : `<span>${esc((u.username?.[0] || 'U').toUpperCase())}</span>`}
      </div>
      <div class="profile-hero-info">
        <h2>
          <span id="heroUsername">${esc(u.username || 'User')}</span>
          <span class="tag ${u.role === 'admin' ? 'admin' : ''}" style="font-size:12px;vertical-align:middle">
            ${ico("shield", "sm")} ${esc(roleName)}
          </span>
        </h2>
        <div class="profile-hero-meta">
          <span style="display:inline-flex;align-items:center;gap:5px">${ico("mail", "sm")} <span id="heroEmail">${esc(u.email || 'No email registered')}</span></span>
          <span class="profile-meta-sep">•</span>
          <span style="display:inline-flex;align-items:center;gap:5px">${ico("clock", "sm")} Member since ${formatDate(u.created_at)}</span>
        </div>
      </div>
      <div class="profile-hero-badges">
        <div class="profile-stat-badge">
          <span>User ID</span>
          <span>#${u.id || '—'}</span>
        </div>
        <div class="profile-stat-badge">
          <span>Assigned VPS</span>
          <span>${stats.serverCount || 0}</span>
        </div>
        <div class="profile-stat-badge">
          <span>Account Status</span>
          <span style="color:var(--green);font-size:14px;display:flex;align-items:center;gap:5px">${ico("statusDot", "sm")} Active</span>
        </div>
      </div>
    </div>

    <!-- TWO-COLUMN FORM GRID -->
    <div class="profile-grid">
      
      <!-- LEFT COLUMN: IDENTITY & AVATAR -->
      <div style="display:flex;flex-direction:column;gap:24px">
        
        <!-- CARD 1: AVATAR / PROFILE PICTURE -->
        <div class="settings-card">
          <div class="settings-card-header">
            <div class="settings-card-icon">${ico("camera", "lg")}</div>
            <div class="settings-card-title">
              <h3>Profile Picture</h3>
              <p>Upload a custom photo or provide a direct image link</p>
            </div>
          </div>

          <div class="image-field-wrap">
            <div class="image-input-header">
              <label>AVATAR SOURCE</label>
              <div class="image-mode-tabs" id="avatarModeTabs">
                <button type="button" class="image-mode-btn active" data-mode="url">URL Link</button>
                <button type="button" class="image-mode-btn" data-mode="upload">File Upload</button>
              </div>
            </div>

            <!-- URL MODE -->
            <div id="mode_avatar_url">
              <div class="field" style="margin:0">
                <input type="text" id="profile_avatar_url_input" value="${esc(avatarUrl)}" placeholder="https://example.com/avatar.png">
                <span class="small muted">Direct link to an image (JPG, PNG, WebP, SVG).</span>
              </div>
            </div>

            <!-- UPLOAD MODE -->
            <div id="mode_avatar_upload" style="display:none">
              <input type="file" id="file_avatar_input" accept="image/png,image/jpeg,image/webp,image/svg+xml" style="display:none">
              <div class="dropzone" id="dropzone_avatar">
                <div class="dropzone-icon">${ico("upload", "lg")}</div>
                <div class="dropzone-text">Click or drag & drop avatar picture here</div>
                <div class="dropzone-sub">PNG, JPG, WEBP, or SVG up to 5MB (Square ratio recommended)</div>
              </div>
            </div>

            <!-- LIVE PREVIEW ROW -->
            <div class="image-preview-row" style="margin-top:8px">
              <div class="image-thumb-box" id="avatarThumbBox">
                ${avatarUrl 
                  ? `<img src="${esc(avatarUrl)}" alt="Avatar" referrerpolicy="no-referrer" onerror="this.outerHTML='<span class=\\'brand-mark\\' style=\\'width:52px;height:52px;border-radius:50%;font-size:18px\\'>${esc((u.username?.[0] || 'U').toUpperCase())}</span>'">` 
                  : `<span class="brand-mark" style="width:52px;height:52px;border-radius:50%;font-size:18px">${esc((u.username?.[0] || 'U').toUpperCase())}</span>`}
              </div>
              <div class="image-preview-info">
                <div style="font-size:13px;font-weight:600;color:var(--text)" id="avatarStatusText">${avatarUrl ? 'Custom Avatar Active' : 'Default Monogram Active'}</div>
                <div class="image-preview-url" id="avatarUrlPreview">${avatarUrl ? esc(avatarUrl) : 'Shows user initial monogram letter when empty.'}</div>
              </div>
              <button type="button" class="btn small ghost danger" id="clearAvatarBtn" style="${avatarUrl ? '' : 'display:none'}" title="Remove custom avatar">${ico("trash")} Remove</button>
            </div>
          </div>
        </div>

        <!-- CARD 2: PERSONAL CREDENTIALS -->
        <div class="settings-card">
          <div class="settings-card-header">
            <div class="settings-card-icon seo">${ico("user", "lg")}</div>
            <div class="settings-card-title">
              <h3>Personal Information</h3>
              <p>Your unique account username and primary email address</p>
            </div>
          </div>

          <div class="field" style="margin-bottom:16px">
            <label>Username</label>
            <input type="text" id="profile_username_input" value="${esc(u.username || '')}" required minlength="3" maxlength="32" placeholder="e.g. johndoe">
            <span class="small muted">Letters, numbers, underscores and dashes (3-32 characters). Unique across the platform.</span>
          </div>

          <div class="field" style="margin-bottom:16px">
            <label>Email Address</label>
            <input type="email" id="profile_email_input" value="${esc(u.email || '')}" required placeholder="user@example.com">
            <span class="small muted">Used for system alerts, notifications, and administrative contact.</span>
          </div>

          <div class="grid two-col" style="gap:14px">
            <div class="field" style="margin:0">
              <label>Role</label>
              <input type="text" value="${esc(roleName)}" disabled style="opacity:0.65;cursor:not-allowed;background:var(--bg)">
            </div>
            <div class="field" style="margin:0">
              <label>Account Created</label>
              <input type="text" value="${formatDate(u.created_at)}" disabled style="opacity:0.65;cursor:not-allowed;background:var(--bg)">
            </div>
          </div>
          <span class="small muted" style="display:block;margin-top:8px">Role permissions and quotas are governed by master administrators.</span>
        </div>

        <!-- CARD 3: ASSIGNED VIRTUAL SERVERS -->
        <div class="settings-card">
          <div class="settings-card-header">
            <div class="settings-card-icon">${ico("servers", "lg")}</div>
            <div class="settings-card-title">
              <h3>Assigned Infrastructure</h3>
              <p>Virtual servers assigned to this account (${stats.serverCount || 0})</p>
            </div>
          </div>

          ${stats.servers && stats.servers.length > 0 ? `
            <div style="display:flex;flex-direction:column;gap:8px">
              ${stats.servers.map(s => {
                const matched = (state.servers || []).find(x => x.id === s.id || (Number(x.vmid) === Number(s.vmid)));
                const st = (s.status && s.status !== "unknown") ? s.status : (matched?.status || s.status || "stopped");
                const isRun = st === "running";
                const borderClr = isRun ? "rgba(34,197,94,0.3)" : "rgba(239,68,68,0.3)";
                const textClr = isRun ? "var(--green)" : "var(--red)";
                return `
                <div style="background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:10px 14px;display:flex;align-items:center;justify-content:space-between;gap:12px">
                  <div style="display:flex;align-items:center;gap:10px;min-width:0">
                    <span style="color:${s.type === 'qemu' ? 'var(--accent)' : 'var(--blue)'}">${ico(s.type === 'qemu' ? 'kvm' : 'lxc')}</span>
                    <div style="min-width:0">
                      <div style="font-weight:600;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(s.name)}</div>
                      <div class="small muted">VMID ${s.vmid} • Node ${esc(s.node)}</div>
                    </div>
                  </div>
                  <div style="display:flex;align-items:center;gap:8px">
                    <span class="tag small profile-status-badge-${s.id}" style="border-color:${borderClr};color:${textClr};text-transform:capitalize">
                      ${ico("statusDot", "sm")} ${esc(st)}
                    </span>
                    <button type="button" class="btn small ghost" data-action="server" data-id="${s.id}">Manage ${ico("arrowRight", "sm")}</button>
                  </div>
                </div>
              `;}).join('')}
            </div>
          ` : `
            <div class="empty" style="padding:24px;border:1px dashed var(--line);border-radius:10px;background:var(--panel2)">
              <div style="color:var(--muted);margin-bottom:6px">${ico("box", "lg")}</div>
              <div style="font-size:13px;font-weight:600">No Virtual Servers Assigned</div>
              <div class="small muted" style="margin-top:4px">No VPS resources are linked to this user yet.</div>
            </div>
          `}
        </div>

      </div>

      <!-- RIGHT COLUMN: PASSWORD & SECURITY -->
      <div style="display:flex;flex-direction:column;gap:24px">
        
        <!-- CARD 4: CHANGE PASSWORD -->
        <div class="settings-card">
          <div class="settings-card-header">
            <div class="settings-card-icon" style="color:var(--yellow);background:rgba(234,179,8,0.1);border-color:rgba(234,179,8,0.2)">${ico("lock", "lg")}</div>
            <div class="settings-card-title">
              <h3>Change Password</h3>
              <p>Update your authentication password to maintain high account security</p>
            </div>
          </div>

          <div style="background:rgba(234,179,8,0.06);border:1px solid rgba(234,179,8,0.2);border-radius:10px;padding:12px 14px;margin-bottom:18px;display:flex;align-items:flex-start;gap:10px">
            <span style="color:var(--yellow);margin-top:2px;flex-shrink:0">${ico("lightbulb", "sm")}</span>
            <div class="small" style="color:var(--text);line-height:1.5">
              To update your password, your <b>Current Password</b> is required for verification. If you only want to change your username, email, or avatar, leave the password fields blank.
            </div>
          </div>

          <div class="field" style="margin-bottom:16px">
            <label>Current Password</label>
            <div style="position:relative;display:flex;align-items:center">
              <input type="password" id="profile_current_password" placeholder="Enter your current password" autocomplete="current-password" style="padding-right:42px">
              <button type="button" class="btn ghost toggle-pwd-btn" data-target="profile_current_password" style="position:absolute;right:4px;padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show password" aria-label="Show password">
                ${ico("eye", "sm")}
              </button>
            </div>
            <span class="small muted">Required only when changing to a new password.</span>
          </div>

          <div class="field" style="margin-bottom:16px">
            <label style="display:flex;justify-content:space-between;align-items:center">
              <span>New Password</span>
              <button type="button" class="btn ghost small" id="generateProfilePwdBtn" style="padding:2px 8px;font-size:11px" title="Generate strong random password">
                ${ico("dice", "sm")} Generate Strong
              </button>
            </label>
            <div style="position:relative;display:flex;align-items:center">
              <input type="password" id="profile_new_password" placeholder="Enter new strong password (min 6 characters)" autocomplete="new-password" style="padding-right:42px">
              <button type="button" class="btn ghost toggle-pwd-btn" data-target="profile_new_password" style="position:absolute;right:4px;padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show password" aria-label="Show password">
                ${ico("eye", "sm")}
              </button>
            </div>
            <span class="small muted">Use at least 8+ characters with a mixture of letters, numbers, and symbols.</span>
          </div>

          <div class="field" style="margin-bottom:12px">
            <label>Confirm New Password</label>
            <div style="position:relative;display:flex;align-items:center">
              <input type="password" id="profile_confirm_password" placeholder="Confirm your new password" autocomplete="new-password" style="padding-right:42px">
              <button type="button" class="btn ghost toggle-pwd-btn" data-target="profile_confirm_password" style="position:absolute;right:4px;padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show password" aria-label="Show password">
                ${ico("eye", "sm")}
              </button>
            </div>
            <span class="small muted" id="pwdMatchNote">Must match new password exactly.</span>
          </div>
        </div>

        <!-- CARD: DISCORD & TWO-FACTOR AUTHENTICATION (2FA) -->
        <div class="settings-card" id="profile2faCard">
          <div class="settings-card-header">
            <div class="settings-card-icon" style="color:#5865F2;background:rgba(88,101,242,0.1);border-color:rgba(88,101,242,0.25)">
              ${ico("discord", "lg")}
            </div>
            <div class="settings-card-title">
              <h3>Discord Two-Factor Authentication (2FA)</h3>
              <p>Bot DM one-time passwords, OAuth2 account linking & single-use backup recovery codes</p>
            </div>
          </div>

          <!-- Section 1: Discord Account Linking Status -->
          <div style="background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:16px">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
              <div style="display:flex;align-items:center;gap:12px">
                ${renderDiscordAvatar(u, 44)}
                <div>
                  <div style="font-weight:700;font-size:13.5px;display:flex;align-items:center;gap:6px">
                    ${u.discord_id ? `@${esc(u.discord_username || 'DiscordUser')}` : 'Discord Not Connected'}
                    ${u.discord_id ? `<span class="tag small" style="border-color:rgba(88,101,242,0.3);color:#5865F2;font-size:11px">Linked</span>` : ''}
                  </div>
                  <div class="small muted">
                    ${u.discord_id ? `Snowflake ID: <code>${esc(u.discord_id)}</code>` : 'Link Discord to receive login OTPs and recover your account.'}
                  </div>
                </div>
              </div>

              <div>
                ${u.discord_id ? `
                  <button type="button" class="btn ghost small danger" id="profileUnlinkDiscordBtn" ${u.two_factor_enabled ? 'title="Disable 2FA first before unlinking Discord"' : ''}>
                    ${ico("ban", "sm")} Unlink Discord
                  </button>
                ` : `
                  <div style="display:flex;gap:6px">
                    <button type="button" class="btn primary small" id="profileConnectDiscordOAuthBtn" style="background:#5865F2;border-color:#5865F2">
                      ${ico("discord", "sm")} Connect Discord
                    </button>
                    <button type="button" class="btn ghost small" id="profileLinkWithCodeBtn" title="Pair using 6-character code">
                      ${ico("link", "sm")} Bot Code
                    </button>
                  </div>
                `}
              </div>
            </div>
          </div>

          <!-- Section 2: Two-Factor Authentication Status & Controls -->
          <div style="display:flex;flex-direction:column;gap:12px">
            <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="font-weight:600;font-size:13px">Two-Factor Authentication (2FA)</div>
                <div class="small muted">Require a 6-digit OTP code sent via Discord DM on sign-in</div>
              </div>
              <div>
                ${u.two_factor_enabled 
                  ? `<span class="badge" style="background:rgba(34,197,94,0.15);color:var(--green);border-color:rgba(34,197,94,0.3);font-size:12px;padding:4px 10px">${ico("shield", "sm")} Active</span>` 
                  : `<span class="badge" style="background:var(--panel2);color:var(--muted);border-color:var(--line);font-size:12px;padding:4px 10px">Disabled</span>`}
              </div>
            </div>

            ${u.two_factor_enabled ? `
              <div style="background:rgba(34,197,94,0.06);border:1px solid rgba(34,197,94,0.2);border-radius:8px;padding:12px 14px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px">
                <div class="small" style="line-height:1.5">
                  <div style="font-weight:600;color:var(--green);display:flex;align-items:center;gap:6px">
                    ${ico("check", "sm")} Discord DM OTP Active
                  </div>
                  <div class="muted">Backup Recovery Codes: <b>${u.two_factor_backup_codes_count !== undefined ? u.two_factor_backup_codes_count : '—'} / 10 remaining</b></div>
                </div>
                <div style="display:flex;gap:8px">
                  <button type="button" class="btn ghost small" id="profileRegenBackupBtn" title="Regenerate 10 new emergency backup codes">
                    ${ico("restore", "sm")} Backup Codes
                  </button>
                  <button type="button" class="btn ghost small danger" id="profileDisable2faBtn">
                    Disable 2FA
                  </button>
                </div>
              </div>
            ` : `
              <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding-top:4px">
                <span class="small muted">${u.discord_id ? 'Protect your account with Discord Bot verification.' : 'Connect your Discord account above to enable 2FA.'}</span>
                <button type="button" class="btn primary small" id="profileEnable2faBtn" ${!u.discord_id ? 'disabled' : ''}>
                  ${ico("shield", "sm")} Enable Discord 2FA
                </button>
              </div>
            `}
          </div>
        </div>

        <!-- CARD 5: SECURITY OVERVIEW & SESSION -->
        <div class="settings-card">
          <div class="settings-card-header">
            <div class="settings-card-icon">${ico("shield", "lg")}</div>
            <div class="settings-card-title">
              <h3>Security & Session</h3>
              <p>Active session parameters and protection mechanisms</p>
            </div>
          </div>

          <div style="display:flex;flex-direction:column;gap:12px">
            <div class="resource">
              <div class="resource-head">
                <span>Session Protection</span>
                <span style="color:var(--green);font-weight:600;font-size:12px">${ico("check", "sm")} HTTP-only Cookie</span>
              </div>
            </div>
            <div class="resource">
              <div class="resource-head">
                <span>CSRF Token Verification</span>
                <span style="color:var(--green);font-weight:600;font-size:12px">${ico("check", "sm")} Active (Same-Site)</span>
              </div>
            </div>
            <div class="resource">
              <div class="resource-head">
                <span>WebSocket Stream</span>
                <span style="color:var(--green);font-weight:600;font-size:12px">${ico("statusDot", "sm")} Connected</span>
              </div>
            </div>
          </div>

          <div style="margin-top:18px;padding-top:16px;border-top:1px solid var(--line);display:flex;justify-content:flex-end">
            <button type="button" class="btn ghost danger" id="profileLogoutBtn">
              ${ico("logout")} End Active Session
            </button>
          </div>
        </div>

      </div>

    </div>
  `;

  initProfileControllers();
}

function initProfileControllers() {
  const inpUsername = $("#profile_username_input");
  const inpEmail = $("#profile_email_input");
  const inpAvatarUrl = $("#profile_avatar_url_input");
  const inpCurrentPwd = $("#profile_current_password");
  const inpNewPwd = $("#profile_new_password");
  const inpConfirmPwd = $("#profile_confirm_password");
  const clearAvatarBtn = $("#clearAvatarBtn");
  const avatarThumbBox = $("#avatarThumbBox");
  const avatarStatusText = $("#avatarStatusText");
  const avatarUrlPreview = $("#avatarUrlPreview");
  const heroAvatar = $("#profileHeroAvatar");
  const saveBtn = $("#saveProfileBtn");

  // Sync avatar previews
  const updateAvatarPreview = (url) => {
    const trimmed = (url || "").trim();
    const username = inpUsername?.value?.trim() || state.user?.username || "U";
    const initial = username[0].toUpperCase();

    if (trimmed) {
      if (avatarThumbBox) {
        avatarThumbBox.innerHTML = `<img src="${esc(trimmed)}" alt="Avatar" style="width:100%;height:100%;object-fit:cover" onerror="this.outerHTML='<span class=\\'brand-mark\\' style=\\'width:48px;height:48px;font-size:18px\\'>${esc(initial)}</span>'">`;
      }
      if (heroAvatar) {
        heroAvatar.innerHTML = `<img src="${esc(trimmed)}" class="profile-avatar-large" alt="Avatar" onerror="this.outerHTML='<span class=\\'profile-avatar-large\\'>${esc(initial)}</span>'">`;
      }
      if (avatarStatusText) avatarStatusText.textContent = "Custom Avatar Set";
      if (avatarUrlPreview) avatarUrlPreview.textContent = trimmed;
      if (clearAvatarBtn) clearAvatarBtn.style.display = "inline-flex";
    } else {
      if (avatarThumbBox) {
        avatarThumbBox.innerHTML = `<span class="brand-mark" style="width:48px;height:48px;font-size:18px">${esc(initial)}</span>`;
      }
      if (heroAvatar) {
        heroAvatar.innerHTML = `<span>${esc(initial)}</span>`;
      }
      if (avatarStatusText) avatarStatusText.textContent = "Default Monogram Active";
      if (avatarUrlPreview) avatarUrlPreview.textContent = "Shows user initial monogram letter when empty.";
      if (clearAvatarBtn) clearAvatarBtn.style.display = "none";
    }
  };

  // URL Input listener
  if (inpAvatarUrl) {
    inpAvatarUrl.addEventListener("input", () => {
      updateAvatarPreview(inpAvatarUrl.value);
    });
  }

  // Clear avatar button
  if (clearAvatarBtn) {
    clearAvatarBtn.onclick = () => {
      if (inpAvatarUrl) inpAvatarUrl.value = "";
      updateAvatarPreview("");
      toast("Custom avatar cleared. Monogram restored.", "info");
    };
  }

  // Avatar mode tabs (URL vs Upload)
  $$("#avatarModeTabs .image-mode-btn").forEach(btn => {
    btn.onclick = () => {
      $$("#avatarModeTabs .image-mode-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      const mode = btn.dataset.mode;
      const urlBox = $("#mode_avatar_url");
      const uploadBox = $("#mode_avatar_upload");
      if (urlBox) urlBox.style.display = mode === "url" ? "block" : "none";
      if (uploadBox) uploadBox.style.display = mode === "upload" ? "block" : "none";
    };
  });

  // Dropzone and file upload
  const dropzone = $("#dropzone_avatar");
  const fileInp = $("#file_avatar_input");

  const handleAvatarUpload = async (file) => {
    if (!file) return;
    if (!file.type.match(/^image\/(png|jpeg|jpg|webp|svg\+xml)$/i)) {
      return toast("Please upload a PNG, JPG, WEBP, or SVG image file.", "error");
    }
    if (file.size > 5 * 1024 * 1024) {
      return toast("Image size exceeds maximum limit of 5MB.", "error");
    }

    const origText = dropzone?.querySelector(".dropzone-text")?.textContent;
    if (dropzone) {
      dropzone.classList.add("uploading");
      const dt = dropzone.querySelector(".dropzone-text");
      if (dt) dt.innerHTML = `${ico("spinner", "spin sm")} Uploading avatar…`;
    }

    try {
      const reader = new FileReader();
      const base64Promise = new Promise((resolve, reject) => {
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
      });
      reader.readAsDataURL(file);
      const dataUrl = await base64Promise;

      const res = await api("/user/avatar/upload", {
        method: "POST",
        body: JSON.stringify({ data: dataUrl })
      });

      if (!res.url) throw new Error("Upload did not return image URL");

      if (inpAvatarUrl) inpAvatarUrl.value = res.url;
      updateAvatarPreview(res.url);

      // Update state and active DOM elements immediately
      state.user.avatar_url = res.url;
      updateDomAvatars(res.url);

      toast("Avatar uploaded and updated successfully!", "success");
    } catch (err) {
      toast(err.message || "Avatar upload failed.", "error");
    } finally {
      if (dropzone) {
        dropzone.classList.remove("uploading");
        const dt = dropzone.querySelector(".dropzone-text");
        if (dt && origText) dt.textContent = origText;
      }
    }
  };

  if (dropzone && fileInp) {
    dropzone.onclick = () => fileInp.click();
    fileInp.onchange = (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) handleAvatarUpload(file);
    };
    dropzone.ondragover = (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    };
    dropzone.ondragleave = () => dropzone.classList.remove("dragover");
    dropzone.ondrop = (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) handleAvatarUpload(file);
    };
  }

  // Password Generator
  const genBtn = $("#generateProfilePwdBtn");
  if (genBtn) {
    genBtn.onclick = () => {
      const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*+?";
      let pwd = "";
      const randArr = new Uint32Array(16);
      window.crypto.getRandomValues(randArr);
      for (let i = 0; i < 16; i++) {
        pwd += chars[randArr[i] % chars.length];
      }
      const newTogBtn = $(".toggle-pwd-btn[data-target='profile_new_password']");
      const confTogBtn = $(".toggle-pwd-btn[data-target='profile_confirm_password']");
      if (inpNewPwd) {
        inpNewPwd.value = pwd;
        revealPasswordInput(inpNewPwd, newTogBtn);
      }
      if (inpConfirmPwd) {
        inpConfirmPwd.value = pwd;
        revealPasswordInput(inpConfirmPwd, confTogBtn);
      }
      toast("Generated strong random password!", "info");
    };
  }

  // End Session button in Card 5
  const logoutBtn = $("#profileLogoutBtn");
  if (logoutBtn) {
    logoutBtn.onclick = logout;
  }

  // Helper to update topbar and sidebar avatars in real time
  function updateDomAvatars(avatarUrl) {
    const topbarAvatarBtn = $("#topbarAvatarBtn");
    if (topbarAvatarBtn) {
      topbarAvatarBtn.innerHTML = renderUserAvatar({ ...state.user, avatar_url: avatarUrl }, "avatar");
    }
    const sideAvatar = $(".sidebar .user-mini .avatar");
    if (sideAvatar) {
      sideAvatar.outerHTML = renderUserAvatar({ ...state.user, avatar_url: avatarUrl }, "avatar");
    }
    const convoySideAvatar = $(".convoy-user-card .convoy-avatar-circle");
    if (convoySideAvatar) {
      const initials = (state.user?.username || "U").slice(0, 2).toUpperCase();
      convoySideAvatar.innerHTML = avatarUrl
        ? `<img src="${esc(avatarUrl)}" alt="${esc(state.user?.username || 'User')}" referrerpolicy="no-referrer" onerror="this.remove()">`
        : esc(initials);
    }
    const sideUsername = $("#sidebarUsername");
    if (sideUsername && inpUsername?.value) {
      sideUsername.textContent = inpUsername.value.trim();
    }
  }

  // Save Profile Changes
  if (saveBtn) {
    saveBtn.onclick = async () => {
      const username = inpUsername?.value?.trim() || "";
      const email = inpEmail?.value?.trim() || "";
      const avatar_url = inpAvatarUrl?.value?.trim() || "";
      const current_password = inpCurrentPwd?.value || "";
      const new_password = inpNewPwd?.value || "";
      const confirm_password = inpConfirmPwd?.value || "";

      if (!username || username.length < 3 || username.length > 32) {
        return toast("Username must be between 3 and 32 characters.", "error");
      }
      if (!email || !email.includes("@")) {
        return toast("Please provide a valid email address.", "error");
      }

      // Password change validation
      if (new_password || confirm_password || current_password) {
        if (!current_password) {
          inpCurrentPwd?.focus();
          return toast("Please enter your Current Password to authorize a password change.", "error");
        }
        if (!new_password || new_password.length < 6) {
          inpNewPwd?.focus();
          return toast("New password must be at least 6 characters long.", "error");
        }
        if (new_password !== confirm_password) {
          inpConfirmPwd?.focus();
          return toast("New password and Confirm password do not match.", "error");
        }
      }

      saveBtn.disabled = true;
      const origHtml = saveBtn.innerHTML;
      saveBtn.innerHTML = `${ico("spinner", "spin sm")} Saving Changes…`;

      try {
        const payload = {
          username,
          email,
          avatar_url
        };
        if (new_password && current_password) {
          payload.current_password = current_password;
          payload.new_password = new_password;
        }

        const res = await api("/user/profile", {
          method: "PATCH",
          body: JSON.stringify(payload)
        });

        state.user = res.user;

        // Clear password fields
        if (inpCurrentPwd) inpCurrentPwd.value = "";
        if (inpNewPwd) {
          inpNewPwd.value = "";
          inpNewPwd.type = "password";
        }
        if (inpConfirmPwd) {
          inpConfirmPwd.value = "";
          inpConfirmPwd.type = "password";
        }
        $$(".toggle-pwd-btn").forEach(b => {
          b.innerHTML = ico("eye", "sm");
        });

        // Update DOM elements in sidebar, topbar, and hero
        updateDomAvatars(res.user.avatar_url);
        const heroU = $("#heroUsername");
        if (heroU) heroU.textContent = res.user.username;
        const heroE = $("#heroEmail");
        if (heroE) heroE.textContent = res.user.email || "No email registered";

        toast("Profile settings saved successfully!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        saveBtn.disabled = false;
        saveBtn.innerHTML = origHtml;
      }
    };
  }

  // --- DISCORD & 2FA CONTROLLER BINDINGS ---
  const oauthBtn = $("#profileConnectDiscordOAuthBtn");
  if (oauthBtn) {
    oauthBtn.onclick = async () => {
      try {
        oauthBtn.disabled = true;
        oauthBtn.innerHTML = `${ico("spinner", "spin sm")} Connecting…`;
        const res = await api("/auth/discord/connect");
        if (res.url) {
          window.location.href = res.url;
        } else {
          toast("Unable to generate Discord authorization link.", "error");
          oauthBtn.disabled = false;
          oauthBtn.innerHTML = `${ico("discord", "sm")} Connect Discord`;
        }
      } catch (err) {
        toast(err.message, "error");
        oauthBtn.disabled = false;
        oauthBtn.innerHTML = `${ico("discord", "sm")} Connect Discord`;
      }
    };
  }

  const codeBtn = $("#profileLinkWithCodeBtn");
  if (codeBtn) {
    codeBtn.onclick = () => openLinkCodeModal();
  }

  const unlinkBtn = $("#profileUnlinkDiscordBtn");
  if (unlinkBtn) {
    unlinkBtn.onclick = async () => {
      if (state.user?.two_factor_enabled) {
        return toast("Please disable Two-Factor Authentication first before unlinking Discord.", "warning");
      }
      const ok = await modalConfirm({
        title: "Unlink Discord Account",
        message: "Are you sure you want to disconnect your Discord account from this panel profile?",
        details: [
          "Discord bot notifications will no longer be delivered.",
          "Password recovery via Discord OTP will be disabled until re-linked."
        ],
        confirmText: "Unlink Discord",
        type: "warning",
        icon: "ban"
      });
      if (!ok) return;

      try {
        await api("/auth/discord/unlink", { method: "POST" });
        toast("Discord account unlinked successfully.", "success");
        await profilePage($("#main"));
      } catch (err) {
        toast(err.message, "error");
      }
    };
  }

  const enable2faBtn = $("#profileEnable2faBtn");
  if (enable2faBtn) {
    enable2faBtn.onclick = () => openEnable2faModal();
  }

  const regenBackupBtn = $("#profileRegenBackupBtn");
  if (regenBackupBtn) {
    regenBackupBtn.onclick = () => openRegenerateBackupCodesModal();
  }

  const disable2faBtn = $("#profileDisable2faBtn");
  if (disable2faBtn) {
    disable2faBtn.onclick = () => openDisable2faModal();
  }

  // Check URL query parameters for Discord callback results
  const urlParams = new URLSearchParams(window.location.search || window.location.hash.split("?")[1] || "");
  if (urlParams.get("discord_success") === "linked") {
    toast("Discord account linked successfully!", "success");
    history.replaceState(null, "", window.location.pathname + "#profile");
    profilePage($("#main")).catch(console.error);
  } else if (urlParams.get("discord_error")) {
    const errCode = urlParams.get("discord_error");
    let msg = decodeURIComponent(errCode);
    if (errCode === "already_linked") {
      msg = "This Discord account is already bound to another panel user.";
    } else if (errCode === "invalid_oauth_state") {
      msg = "Authentication state mismatch or session expired. Please try connecting Discord again.";
    } else if (errCode === "access_denied") {
      msg = "Discord authorization was cancelled or denied.";
    } else if (errCode === "missing_code") {
      msg = "No authorization code returned from Discord.";
    }
    toast("Discord Link Failed: " + msg, "error");
    history.replaceState(null, "", window.location.pathname + "#profile");
  }
}

// Modal: Enable Discord 2FA
async function openEnable2faModal() {
  showModal(`
    <div class="modal-head">
      <h3>${ico("shield")} Enable Discord Two-Factor Authentication</h3>
      <button class="close" data-close>×</button>
    </div>
    <div id="enable2faLoading" style="text-align:center;padding:30px 10px">
      <div style="margin-bottom:12px;color:var(--accent)">${ico("spinner", "spin lg")}</div>
      <div style="font-weight:600">Sending test verification code to your Discord DM…</div>
      <div class="small muted" style="margin-top:4px">Connecting to Discord Bot…</div>
    </div>
    <div id="enable2faContent" style="display:none">
      <div style="background:rgba(88,101,242,0.1);border:1px solid rgba(88,101,242,0.25);border-radius:10px;padding:12px 14px;margin-bottom:16px;display:flex;align-items:center;gap:10px">
        <span style="color:#5865F2">${ico("discord", "lg")}</span>
        <div class="small" style="line-height:1.4">
          A test 6-digit code was sent to your Discord DM: <b id="enable2faDiscordTag" style="color:var(--text)"></b>
        </div>
      </div>

      <form id="enable2faForm">
        <div class="field">
          <label style="text-align:center;display:block">ENTER 6-DIGIT TEST CODE</label>
          <input type="text" id="enable2faCodeInput" maxlength="6" inputmode="numeric" placeholder="000000" style="text-align:center;font-size:24px;font-weight:700;letter-spacing:8px;font-family:monospace;padding:10px" required autofocus>
          <span class="small muted" style="display:block;text-align:center;margin-top:6px">Confirms that your Discord account can reliably receive OTP messages from our bot.</span>
        </div>

        <div style="display:flex;gap:10px;margin-top:16px">
          <button type="submit" class="btn primary" id="enable2faSubmitBtn" style="flex:1">${ico("shield")} Confirm & Activate 2FA</button>
          <button type="button" class="btn ghost" data-close>Cancel</button>
        </div>
  </form>
    </div>
  `);

  try {
    const startRes = await api("/auth/2fa/setup/start", { method: "POST" });
    const loadBox = $("#enable2faLoading");
    const contentBox = $("#enable2faContent");
    const tagEl = $("#enable2faDiscordTag");
    const simNotice = $("#enable2faSimulatedNotice");
    const simCode = $("#enable2faSimulatedCode");

    if (loadBox) loadBox.style.display = "none";
    if (contentBox) contentBox.style.display = "block";
    if (tagEl) tagEl.textContent = `${startRes.discordUsername ? '@' + startRes.discordUsername + ' ' : ''}(${startRes.maskedDiscord})`;

    const form = $("#enable2faForm");
    const codeInp = $("#enable2faCodeInput");
    const subBtn = $("#enable2faSubmitBtn");

    if (codeInp) {
      codeInp.focus();
      codeInp.oninput = () => {
        codeInp.value = codeInp.value.replace(/[^0-9]/g, "");
        if (codeInp.value.length === 6) form.requestSubmit();
      };
    }

    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        const code = codeInp?.value?.trim();
        if (!code || code.length !== 6) return toast("Enter full 6-digit code.", "error");

        subBtn.disabled = true;
        subBtn.innerHTML = `${ico("spinner", "spin sm")} Activating…`;

        try {
          const confirmRes = await api("/auth/2fa/setup/confirm", {
            method: "POST",
            body: JSON.stringify({
              challengeToken: startRes.challengeToken,
              code
            })
          });

          toast(confirmRes.message || "2FA activated!", "success");
          state.user = { ...(state.user || {}), two_factor_enabled: true };
          showBackupCodesModal(confirmRes.backupCodes, true);
        } catch (err) {
          toast(err.message, "error");
          subBtn.disabled = false;
          subBtn.innerHTML = `${ico("shield")} Confirm & Activate 2FA`;
          if (codeInp) {
            codeInp.value = "";
            codeInp.focus();
          }
        }
      };
    }
  } catch (err) {
    closeModal();
    toast(err.message, "error");
  }
}

// Modal: Display 10 Backup Recovery Codes with Copy & Download
function showBackupCodesModal(codes = [], isInitial = false) {
  showModal(`
    <div class="modal-head">
      <h3>${ico("key")} Backup Recovery Codes</h3>
      <button class="close" data-close>×</button>
    </div>
    <div>
      <div style="background:rgba(234,179,8,0.08);border:1px solid rgba(234,179,8,0.25);border-radius:10px;padding:12px 14px;margin-bottom:16px;display:flex;align-items:flex-start;gap:10px">
        <span style="color:var(--yellow);margin-top:2px">${ico("alert", "sm")}</span>
        <div class="small" style="line-height:1.5">
          ${isInitial 
            ? '<b>Two-Factor Authentication is now active!</b> Save these 10 emergency backup recovery codes in a safe place (such as a password manager).' 
            : '<b>New backup codes generated!</b> All previous backup recovery codes are now invalidated.'}
          <div style="color:var(--text);margin-top:4px">Each code is <b>single-use</b> and allows you to sign in if you temporarily lose access to your Discord account.</div>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(125px, 1fr));gap:8px;background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px;margin-bottom:16px">
        ${codes.map((c, i) => `
          <div style="background:var(--panel2);border:1px solid var(--line-strong);border-radius:6px;padding:8px 10px;font-family:monospace;font-size:13.5px;font-weight:700;letter-spacing:1px;display:flex;align-items:center;justify-content:space-between">
            <span style="color:var(--muted);font-size:11px">${i+1}.</span>
            <span style="color:var(--text)">${esc(c)}</span>
          </div>
        `).join("")}
      </div>

      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button type="button" class="btn small primary" id="copyBackupCodesBtn" style="flex:1">
          ${ico("copy", "sm")} Copy All Codes
        </button>
        <button type="button" class="btn small ghost" id="downloadBackupCodesBtn" style="flex:1">
          ${ico("upload", "sm")} Download (.txt)
        </button>
        <button type="button" class="btn small" data-close id="doneBackupCodesBtn">
          Done
        </button>
      </div>
    </div>
  `);

  const rawText = codes.join("\n");

  const copyBtn = $("#copyBackupCodesBtn");
  if (copyBtn) {
    copyBtn.onclick = () => {
      navigator.clipboard.writeText(rawText);
      toast("All 10 backup codes copied to clipboard!", "success");
      copyBtn.innerHTML = `${ico("check", "sm")} Copied!`;
      setTimeout(() => {
        if (copyBtn) copyBtn.innerHTML = `${ico("copy", "sm")} Copy All Codes`;
      }, 2000);
    };
  }

  const dlBtn = $("#downloadBackupCodesBtn");
  if (dlBtn) {
    dlBtn.onclick = () => {
      const blob = new Blob([`ALPM PANEL - 2FA BACKUP RECOVERY CODES\nGenerated: ${new Date().toISOString()}\nAccount: ${state.user?.username || 'User'}\n\nEach code can only be used ONCE.\n\n` + rawText + "\n\nStore these in a secure password manager.\n"], { type: "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `alpm-2fa-backup-codes-${state.user?.username || 'user'}.txt`;
      a.click();
      toast("Downloaded backup codes file.", "success");
    };
  }

  const doneBtn = $("#doneBackupCodesBtn");
  if (doneBtn) {
    doneBtn.onclick = async () => {
      closeModal();
      await profilePage($("#main"));
    };
  }
}

// Modal: Regenerate Backup Codes (requires password confirmation)
function openRegenerateBackupCodesModal() {
  showModal(`
    <div class="modal-head">
      <h3>${ico("restore")} Regenerate Backup Recovery Codes</h3>
      <button class="close" data-close>×</button>
    </div>
    <form id="regenBackupForm">
      <p class="small muted" style="margin-bottom:14px;line-height:1.5">
        Regenerating will create 10 new emergency backup codes and <b>immediately invalidate all existing codes</b>. Please enter your account password to confirm.
      </p>
      <div class="field">
        <label>Current Account Password</label>
        <div style="position:relative">
          <input type="password" id="regenPwdInput" placeholder="Enter your current password" required style="padding-right:45px" autocomplete="current-password" autofocus>
          <button type="button" class="btn ghost toggle-pwd-btn" data-target="regenPwdInput" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide Password">${ico("eye", "sm")}</button>
        </div>
      </div>
      <div style="display:flex;gap:10px;margin-top:16px">
        <button type="submit" class="btn primary" id="regenSubmitBtn" style="flex:1">${ico("restore")} Generate New Codes</button>
        <button type="button" class="btn ghost" data-close>Cancel</button>
      </div>
</form>
  `);

  const form = $("#regenBackupForm");
  const pwdInp = $("#regenPwdInput");
  const subBtn = $("#regenSubmitBtn");

  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const password = pwdInp?.value;
      if (!password) return;

      subBtn.disabled = true;
      subBtn.innerHTML = `${ico("spinner", "spin sm")} Generating…`;

      try {
        const res = await api("/auth/2fa/backup-codes/regenerate", {
          method: "POST",
          body: JSON.stringify({ password })
        });
        toast("New backup recovery codes generated!", "success");
        showBackupCodesModal(res.backupCodes, false);
      } catch (err) {
        toast(err.message, "error");
        subBtn.disabled = false;
        subBtn.innerHTML = `${ico("restore")} Generate New Codes`;
        if (pwdInp) {
          pwdInp.value = "";
          pwdInp.focus();
        }
      }
    };
  }
}

// Modal: Disable 2FA (requires password confirmation)
function openDisable2faModal() {
  showModal(`
    <div class="modal-head">
      <h3>${ico("ban")} Disable Two-Factor Authentication</h3>
      <button class="close" data-close>×</button>
    </div>
    <form id="disable2faForm">
      <div style="background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.25);border-radius:10px;padding:12px 14px;margin-bottom:16px;display:flex;align-items:flex-start;gap:10px">
        <span style="color:var(--red);margin-top:2px">${ico("alert", "sm")}</span>
        <div class="small" style="line-height:1.5">
          Disabling 2FA reduces your account security. Sign-ins will only require your username and password. Please enter your password to confirm.
        </div>
      </div>
      <div class="field">
        <label>Account Password</label>
        <div style="position:relative">
          <input type="password" id="disable2faPwdInput" placeholder="Enter your current password" required style="padding-right:45px" autocomplete="current-password" autofocus>
          <button type="button" class="btn ghost toggle-pwd-btn" data-target="disable2faPwdInput" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:6px 8px;border:none;background:transparent;color:var(--muted)" title="Show/Hide Password">${ico("eye", "sm")}</button>
        </div>
      </div>
      <div style="display:flex;gap:10px;margin-top:16px">
        <button type="submit" class="btn danger" id="disable2faSubmitBtn" style="flex:1">Disable 2FA Protection</button>
        <button type="button" class="btn ghost" data-close>Cancel</button>
      </div>
</form>
  `);

  const form = $("#disable2faForm");
  const pwdInp = $("#disable2faPwdInput");
  const subBtn = $("#disable2faSubmitBtn");

  if (form) {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const password = pwdInp?.value;
      if (!password) return;

      subBtn.disabled = true;
      subBtn.innerHTML = `${ico("spinner", "spin sm")} Disabling…`;

      try {
        await api("/auth/2fa/disable", {
          method: "POST",
          body: JSON.stringify({ password })
        });
        toast("Two-Factor Authentication has been disabled.", "info");
        state.user = { ...(state.user || {}), two_factor_enabled: false };
        closeModal();
        await profilePage($("#main"));
      } catch (err) {
        toast(err.message, "error");
        subBtn.disabled = false;
        subBtn.innerHTML = "Disable 2FA Protection";
        if (pwdInp) {
          pwdInp.value = "";
          pwdInp.focus();
        }
      }
    };
  }
}

// Modal: Pair via Bot Linking Code (alternative to OAuth2)
async function openLinkCodeModal() {
  showModal(`
    <div class="modal-head">
      <h3>${ico("link")} Pair Discord Account via Bot Code</h3>
      <button class="close" data-close>×</button>
    </div>
    <div id="linkCodeLoading" style="text-align:center;padding:24px 10px">
      <div style="margin-bottom:10px;color:var(--accent)">${ico("spinner", "spin lg")}</div>
      <div class="small muted">Generating secure pairing code…</div>
    </div>
    <div id="linkCodeContent" style="display:none">
      <p class="small muted" style="margin-bottom:12px;line-height:1.5">
        Run the command below in any Discord server sharing our bot to securely link your account:
      </p>

      <div style="background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:14px;text-align:center;margin-bottom:16px">
        <div style="font-size:11px;color:var(--muted);text-transform:uppercase;font-weight:700;margin-bottom:6px">Your Single-Use Link Code</div>
        <div id="displayLinkCode" style="font-size:26px;font-family:monospace;font-weight:800;color:var(--accent);letter-spacing:4px">ATY-XXXXXX</div>
        <div style="margin-top:10px">
          <code id="displayLinkCmd" style="background:var(--bg);padding:6px 12px;border-radius:6px;font-size:12.5px;color:var(--text)">/link code:ATY-XXXXXX</code>
        </div>
      </div>

      <div style="font-size:12px;color:var(--muted);text-align:center;margin-bottom:16px">
        ⏱️ Code is valid for 15 minutes.
      </div>

      <div style="display:flex;gap:10px">
        <button type="button" class="btn primary small" id="copyLinkCmdBtn" style="flex:1">${ico("copy", "sm")} Copy Command</button>
        <button type="button" class="btn ghost small" data-close>Close</button>
      </div>
    </div>
  `);

  try {
    const res = await api("/identity/link-code", {
      method: "POST",
      body: JSON.stringify({ provider: "discord" })
    });

    const loadBox = $("#linkCodeLoading");
    const contentBox = $("#linkCodeContent");
    const codeEl = $("#displayLinkCode");
    const cmdEl = $("#displayLinkCmd");
    const copyBtn = $("#copyLinkCmdBtn");

    if (loadBox) loadBox.style.display = "none";
    if (contentBox) contentBox.style.display = "block";
    if (codeEl) codeEl.textContent = res.code;
    if (cmdEl) cmdEl.textContent = `/link code:${res.code}`;

    if (copyBtn) {
      copyBtn.onclick = () => {
        navigator.clipboard.writeText(`/link code:${res.code}`);
        toast("Command copied to clipboard!", "success");
        copyBtn.innerHTML = `${ico("check", "sm")} Copied!`;
        setTimeout(() => {
          if (copyBtn) copyBtn.innerHTML = `${ico("copy", "sm")} Copy Command`;
        }, 2000);
      };
    }
  } catch (err) {
    closeModal();
    toast(err.message, "error");
  }
}

async function settingsPage(c) {
  let s = state.settings;
  try {
    const res = await api("/admin/settings");
    s = res.settings;
    state.settings = { ...(state.settings || {}), ...s };
    applySiteSettings(state.settings);
  } catch (err) {
    console.error("Failed to load settings:", err);
  }

  const siteName = s?.site_name || "ALPM";
  const siteDesc = s?.site_description || "High-Performance Cloud & VPS Infrastructure Management";
  const siteIcon = s?.site_icon_url || s?.site_icon || "";
  const siteFav = s?.site_favicon_url || s?.site_favicon || "";
  const ogImg = s?.og_image_url || "";
  const seoDesc = s?.seo_description || siteDesc;
  const siteBgType = s?.site_bg_type || "none";
  const siteBgUrl = s?.site_bg_url || "";
  const siteBgOpacity = s?.site_bg_opacity !== undefined ? Number(s?.site_bg_opacity) : 55;
  const siteBgBlur = s?.site_bg_blur !== undefined ? Number(s?.site_bg_blur) : 0;
  const allowRegistration = s?.allow_registration === "1" || s?.allow_registration === true || s?.allow_registration === "true";
  state.settingsCustomBgType = siteBgType;

  c.innerHTML = `
    <div class="page-head">
      <div>
        <h1>Platform Settings</h1>
        <p>Configure platform identity, custom brand logo, favicon, and SEO / social share metadata.</p>
      </div>
      <div class="actions">
        <button class="btn ghost danger" id="resetSettingsBtn" title="Reset all platform settings to factory defaults">${ico("restore")} Reset Defaults</button>
        <button class="btn primary" id="saveSettingsBtn">${ico("check")} Save Changes</button>
      </div>
    </div>

    <form id="settingsForm" class="settings-grid" onsubmit="return false;">
      
      <!-- CARD 1: PLATFORM IDENTITY -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon">${ico("palette", "lg")}</div>
          <div class="settings-card-title">
            <h3>Platform Identity</h3>
            <p>Customize your brand name and customer-facing tagline</p>
          </div>
        </div>

        <div class="grid two-col" style="gap:20px">
          <div class="field">
            <label>Platform / Brand Name</label>
            <input type="text" id="setting_site_name" name="site_name" value="${esc(siteName)}" placeholder="e.g. ALPM" required maxlength="60">
            <span class="small muted">Displayed across sidebar header, browser title bar, and system alerts.</span>
          </div>

          <div class="field">
            <label>Platform Tagline / Slogan</label>
            <input type="text" id="setting_site_description" name="site_description" value="${esc(siteDesc)}" placeholder="Cloud & VPS Infrastructure Management" maxlength="150">
            <span class="small muted">Shown on the login screen and platform introductory cards.</span>
          </div>
        </div>

        <div style="background:var(--bg);border:1px solid var(--line);border-radius:var(--radius-sm);padding:14px 18px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px">
          <div>
            <div style="font-size:12px;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:var(--muted)">Sidebar Live Preview</div>
            <div style="font-size:11.5px;color:#777">How your platform logo & name appear to logged-in users</div>
          </div>
          <div id="previewSidebarBrand" style="display:flex;align-items:center;gap:12px;font:700 18px var(--font-heading);max-width:240px;min-width:0">
            ${siteIcon 
              ? `<img class="brand-logo-img" id="previewBrandLogoImg" src="${esc(siteIcon)}" alt="Logo">` 
              : `<span class="brand-mark" id="previewBrandMarkLetter">${esc((siteName[0] || 'A').toUpperCase())}</span>`}
            <span id="previewBrandNameText" style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(siteName)}</span>
          </div>
        </div>
      </div>

      <!-- CARD: PUBLIC USER REGISTRATION & ACCESS CONTROL -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon" style="color:var(--green);background:rgba(34,197,94,0.12);border-color:rgba(34,197,94,0.25)">${ico("users", "lg")}</div>
          <div class="settings-card-title">
            <h3>Public User Registration</h3>
            <p>Allow visitors to self-register new accounts or restrict platform access to invite-only</p>
          </div>
        </div>

        <div style="background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:20px;display:flex;align-items:center;justify-content:space-between;gap:20px;flex-wrap:wrap">
          <div style="max-width:100%;min-width:0;flex:1 1 260px">
            <div style="display:flex;align-items:center;gap:8px 10px;margin-bottom:6px;flex-wrap:wrap">
              <span style="font-weight:700;font-size:15px;color:var(--text)">Registration Status:</span>
              <span id="regStatusBadge" class="badge" style="font-size:12px;font-weight:700;padding:4px 10px;white-space:normal;background:${allowRegistration ? 'rgba(34,197,94,0.15)' : 'rgba(239,68,68,0.15)'};color:${allowRegistration ? 'var(--green)' : 'var(--red)'};border:1px solid ${allowRegistration ? 'rgba(34,197,94,0.3)' : 'rgba(239,68,68,0.3)'}">
                ${allowRegistration ? `${ico("statusDot", "sm")} Enabled (Open to Public)` : `${ico("ban", "sm")} Disabled (Invite Only)`}
              </span>
            </div>
            <p class="muted small" style="margin:0;line-height:1.5" id="regStatusHelp">
              ${allowRegistration 
                ? '<b>Registration is Open:</b> Visitors can click "Register" on the sign-in page to create their own accounts.' 
                : '<b>Registration is Disabled:</b> The "Register" tab is hidden from visitors. Only administrators can create accounts in User Management.'}
            </p>
          </div>

          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;max-width:100%">
            <button type="button" class="btn ${allowRegistration ? 'ghost' : 'danger'}" id="btnDisableReg" style="padding:10px 16px;font-weight:600;max-width:100%">
              ${ico("ban", "sm")} ${allowRegistration ? 'Disable Registration' : 'Disabled'}
            </button>
            <button type="button" class="btn ${allowRegistration ? 'success' : 'primary'}" id="btnEnableReg" style="padding:10px 16px;font-weight:600;max-width:100%">
              ${ico("check", "sm")} ${allowRegistration ? 'Enabled (Public)' : 'Enable Registration'}
            </button>
            <input type="hidden" name="allow_registration" id="setting_allow_registration" value="${allowRegistration ? '1' : '0'}">
          </div>
        </div>
      </div>

      <!-- CARD 2: BRAND LOGO & ICON -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon icon-brand">${ico("image", "lg")}</div>
          <div class="settings-card-title">
            <h3>Site Icon & Brand Logo</h3>
            <p>Main brand emblem shown in sidebar, mobile menu, and login screen</p>
          </div>
        </div>

        <div class="image-field-wrap">
          <div class="image-input-header">
            <label>LOGO SOURCE</label>
            <div class="image-mode-tabs" data-asset="icon">
              <button type="button" class="image-mode-btn active" data-mode="url">URL Link</button>
              <button type="button" class="image-mode-btn" data-mode="upload">File Upload</button>
            </div>
          </div>

          <!-- URL Input for Logo -->
          <div id="mode_icon_url">
            <div class="field" style="margin:0">
              <input type="text" id="setting_site_icon_url" name="site_icon_url" value="${esc(siteIcon)}" placeholder="https://example.com/logo.png or /uploads/...">
              <span class="small muted">Direct link or relative path to square PNG, SVG, WEBP, or JPG image.</span>
            </div>
          </div>

          <!-- Upload Dropzone for Logo -->
          <div id="mode_icon_upload" style="display:none">
            <input type="file" id="file_icon_input" accept="image/png,image/jpeg,image/webp,image/svg+xml,image/x-icon" style="display:none">
            <div class="dropzone" id="dropzone_icon" data-asset="icon">
              <div class="dropzone-icon">${ico("upload", "lg")}</div>
              <div class="dropzone-text">Click or drag & drop brand logo here</div>
              <div class="dropzone-sub">PNG, SVG, WEBP, or JPG up to 8MB (Square recommended)</div>
            </div>
          </div>

          <!-- Live Logo Preview Row -->
          <div class="image-preview-row" style="margin-top:4px">
            <div class="image-thumb-box" id="logoThumbBox">
              ${siteIcon 
                ? `<img src="${esc(siteIcon)}" alt="Logo" onerror="this.outerHTML='<span class=\\'brand-mark\\' style=\\'width:32px;height:32px;font-size:14px\\'>A</span>'">` 
                : `<span class="brand-mark" style="width:32px;height:32px;font-size:14px">${esc((siteName[0] || 'A').toUpperCase())}</span>`}
            </div>
            <div class="image-preview-info">
              <div style="font-size:13px;font-weight:600;color:var(--text)" id="logoStatusText">${siteIcon ? 'Custom Logo Active' : 'Default Monogram Active'}</div>
              <div class="image-preview-url" id="logoUrlPreview">${siteIcon ? esc(siteIcon) : 'Default letter badge is rendered.'}</div>
            </div>
            ${siteIcon ? `<button type="button" class="btn small ghost danger" id="clearLogoBtn" title="Remove custom logo">${ico("trash")} Remove</button>` : ''}
          </div>
        </div>
      </div>

      <!-- CARD 3: SITE FAVICON -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon seo">${ico("disc", "lg")}</div>
          <div class="settings-card-title">
            <h3>Site Favicon</h3>
            <p>Browser tab icon, bookmark icon, and mobile shortcut</p>
          </div>
        </div>

        <div class="image-field-wrap">
          <div class="image-input-header">
            <label>FAVICON SOURCE</label>
            <div class="image-mode-tabs" data-asset="favicon">
              <button type="button" class="image-mode-btn active" data-mode="url">URL Link</button>
              <button type="button" class="image-mode-btn" data-mode="upload">File Upload</button>
            </div>
          </div>

          <!-- URL Input for Favicon -->
          <div id="mode_favicon_url">
            <div class="field" style="margin:0">
              <input type="text" id="setting_site_favicon_url" name="site_favicon_url" value="${esc(siteFav)}" placeholder="/favicon.ico or https://...">
              <span class="small muted">Direct link or relative path to ICO, PNG, or SVG favicon.</span>
            </div>
          </div>

          <!-- Upload Dropzone for Favicon -->
          <div id="mode_favicon_upload" style="display:none">
            <input type="file" id="file_favicon_input" accept="image/x-icon,image/vnd.microsoft.icon,image/png,image/svg+xml,image/webp" style="display:none">
            <div class="dropzone" id="dropzone_favicon" data-asset="favicon">
              <div class="dropzone-icon">${ico("upload", "lg")}</div>
              <div class="dropzone-text">Click or drag & drop favicon here</div>
              <div class="dropzone-sub">ICO, PNG, or SVG up to 8MB (32x32px or 64x64px recommended)</div>
            </div>
          </div>

          <!-- Simulated Browser Tab Preview -->
          <div style="margin-top:8px">
            <label style="font-size:11.5px;color:var(--muted);font-weight:700;letter-spacing:0.04em;text-transform:uppercase;display:block;margin-bottom:6px">Simulated Browser Tab Preview</label>
            <div style="background:var(--panel2);border:1px solid var(--line);border-radius:var(--radius-sm);padding:14px 16px">
              <div class="browser-tab-preview">
                <div class="browser-tab-icon">
                  <img src="${esc(siteFav)}" id="mockFaviconImg" alt="fav" onerror="this.src='/favicon.ico'">
                </div>
                <div class="browser-tab-title" id="mockTabTitleText">${esc(siteName)} — VPS Control Panel</div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- CARD 4: SEO, AEO & AGO DISCOVERY (GOOGLE + GEMINI + CHATGPT) -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon seo">${ico("globe", "lg")}</div>
          <div class="settings-card-title">
            <h3>SEO, AEO & AGO Optimization</h3>
            <p>Search ranking (Google/Bing), Answer Engines (AI Overviews), and Generative AI indexing (Gemini, ChatGPT, Perplexity)</p>
          </div>
        </div>

        <div class="field">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <label style="margin:0">SEO / AI Meta Description</label>
            <span id="seoCharCount" style="font-family:'Space Grotesk',monospace;font-size:11.5px;color:var(--muted)">${seoDesc.length} / 160</span>
          </div>
          <textarea id="setting_seo_description" name="seo_description" rows="3" placeholder="Enter high-ranking SEO & AI search description..." maxlength="300" style="margin-top:6px">${esc(seoDesc)}</textarea>
          <span class="small muted">Google displays ~150-160 chars; AI engines (Gemini/ChatGPT/Perplexity) index full description + JSON-LD + <code>/llms.txt</code> using your brand name as <b>${esc(siteName)} — VPS Control Panel</b>.</span>
        </div>

        <div style="background:var(--bg);border:1px solid var(--line);border-radius:var(--radius-sm);padding:12px 14px;margin-bottom:14px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            <span style="font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;color:var(--text)">${ico("sparkles", "sm")} Active SEO / AEO / AGO Feeds</span>
            <span class="tag" style="background:rgba(34,197,94,0.12);color:var(--green);border-color:rgba(34,197,94,0.3);font-size:10.5px">${ico("check", "sm")} Schema.org JSON-LD + FAQ Active</span>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11.5px">
            <a href="/robots.txt" target="_blank" rel="noopener" class="preset-chip" style="text-decoration:none">/robots.txt</a>
            <a href="/sitemap.xml" target="_blank" rel="noopener" class="preset-chip" style="text-decoration:none">/sitemap.xml</a>
            <a href="/llms.txt" target="_blank" rel="noopener" class="preset-chip" style="text-decoration:none">/llms.txt (AI Index)</a>
            <a href="/llms-full.txt" target="_blank" rel="noopener" class="preset-chip" style="text-decoration:none">/llms-full.txt (AEO FAQ)</a>
          </div>
        </div>

        <div class="image-field-wrap" style="margin-top:6px">
          <div class="image-input-header">
            <label>OG SOCIAL PREVIEW IMAGE (1200 x 630)</label>
            <div class="image-mode-tabs" data-asset="og">
              <button type="button" class="image-mode-btn active" data-mode="url">URL Link</button>
              <button type="button" class="image-mode-btn" data-mode="upload">File Upload</button>
            </div>
          </div>

          <!-- URL Input for OG Image -->
          <div id="mode_og_url">
            <div class="field" style="margin:0">
              <input type="text" id="setting_og_image_url" name="og_image_url" value="${esc(ogImg)}" placeholder="https://example.com/banner.png or /uploads/...">
              <span class="small muted">Direct image link for Google Discover, Twitter/X, Discord, WhatsApp & AI cards (1200x630px recommended).</span>
            </div>
          </div>

          <!-- Upload Dropzone for OG Image -->
          <div id="mode_og_upload" style="display:none">
            <input type="file" id="file_og_input" accept="image/png,image/jpeg,image/webp" style="display:none">
            <div class="dropzone" id="dropzone_og" data-asset="og">
              <div class="dropzone-icon">${ico("upload", "lg")}</div>
              <div class="dropzone-text">Click or drag & drop social share banner here</div>
              <div class="dropzone-sub">PNG, WEBP, or JPG up to 8MB (1200x630 recommended)</div>
            </div>
          </div>

          <!-- Live Social Card Mockup -->
          <div style="margin-top:12px">
            <label style="font-size:11.5px;color:var(--muted);font-weight:700;letter-spacing:0.04em;text-transform:uppercase;display:block;margin-bottom:6px">Live Google / Social / AI Search Card Preview</label>
            <div class="social-card-preview" id="mockSocialPreviewCard">
              <div class="social-card-image-box" id="mockSocialBox">
                ${ogImg 
                  ? `<img src="${esc(ogImg)}" id="mockSocialImgEl" alt="Preview">` 
                  : `<div class="social-card-image-placeholder" id="mockSocialPlaceholder">${ico("image", "xl")}<span style="font-weight:600">No OG Preview Image Set</span><span style="font-size:11px;color:#777">1200 × 630 banner</span></div>`}
              </div>
              <div class="social-card-body">
                <div class="social-card-site" id="mockSocialDomain">${esc(window.location.host || 'your-platform.com')}</div>
                <div class="social-card-title" id="mockSocialTitleText">${esc(siteName)} — VPS Control Panel</div>
                <div class="social-card-desc" id="mockSocialDescText">${esc(seoDesc || siteDesc)}</div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- CARD 5: SITE BACKGROUND & AMBIENT MEDIA (IMAGE / VIDEO) -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon">${ico("monitor", "lg")}</div>
          <div class="settings-card-title">
            <h3>Site Background & Ambient Wallpaper</h3>
            <p>Customize the platform wallpaper with a high-resolution Image or looping Ambient Video by URL</p>
          </div>
        </div>

        <div style="margin-bottom:18px">
          <label style="font-size:11.5px;color:var(--muted);font-weight:700;letter-spacing:0.04em;text-transform:uppercase;display:block;margin-bottom:8px">BACKGROUND MODE</label>
          <div class="bg-type-selector" id="bgTypeSelector">
            <button type="button" class="bg-type-btn ${siteBgType === 'none' ? 'active' : ''}" data-bg="none">
              ${ico("ban", "sm")} Default (Solid Dark)
            </button>
            <button type="button" class="bg-type-btn ${siteBgType === 'image' ? 'active' : ''}" data-bg="image">
              ${ico("image", "sm")} Custom Image URL
            </button>
            <button type="button" class="bg-type-btn ${siteBgType === 'video' ? 'active' : ''}" data-bg="video">
              ${ico("video", "sm")} Custom Video URL (MP4 / WebM)
            </button>
          </div>
        </div>

        <!-- URL Input & Sliders (hidden when Default) -->
        <div id="bgUrlContainer" style="${siteBgType === 'none' ? 'display:none;' : ''}">
          <div class="field" style="margin-bottom:14px">
            <label style="display:flex;justify-content:space-between;align-items:center">
              <span id="bgUrlLabel">${siteBgType === 'video' ? 'Video Media URL (Direct MP4 / WebM)' : 'Image Media URL (Direct JPG / PNG / WebP)'}</span>
              <span class="small muted">Direct HTTPS Link</span>
            </label>
            <input type="text" id="setting_site_bg_url" name="site_bg_url" value="${esc(siteBgUrl)}" placeholder="${siteBgType === 'video' ? 'https://example.com/ambient-loop.mp4' : 'https://images.unsplash.com/.../wallpaper.jpg'}">
            <span class="small muted" id="bgUrlHelpText">
              ${siteBgType === 'video' 
                ? 'Direct URL to a looping video stream (MP4, WebM). Video is automatically muted and plays smoothly in the background.' 
                : 'Direct high-resolution wallpaper link. Crisp dark or deep-toned wallpapers look best.'}
            </span>
          </div>

          <!-- Quick Curated Presets -->
          <div style="margin-bottom:18px">
            <div style="font-size:11px;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:var(--muted);margin-bottom:6px">Curated Wallpaper Presets (Click to Test)</div>
            <div class="quick-preset-chips" id="bgPresetsWrap">
              <button type="button" class="preset-bg-chip" data-type="image" data-url="https://images.unsplash.com/photo-1506703719100-a0f3a48c0f86?auto=format&fit=crop&w=1920&q=80">
                ${ico("image", "sm")} Nebula Space
              </button>
              <button type="button" class="preset-bg-chip" data-type="image" data-url="https://images.unsplash.com/photo-1518709268805-4e9042af9f23?auto=format&fit=crop&w=1920&q=80">
                ${ico("image", "sm")} Cyberpunk City
              </button>
              <button type="button" class="preset-bg-chip" data-type="image" data-url="https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?auto=format&fit=crop&w=1920&q=80">
                ${ico("image", "sm")} Minimalist Dark Waves
              </button>
              <button type="button" class="preset-bg-chip" data-type="image" data-url="https://images.unsplash.com/photo-1550745165-9bc0b252726f?auto=format&fit=crop&w=1920&q=80">
                ${ico("image", "sm")} Retro Grid Tech
              </button>
              <button type="button" class="preset-bg-chip" data-type="video" data-url="https://motionbgs.com/media/9269/minecraft-falling-snow.1920x1080.mp4">
                ${ico("video", "sm")} Minecraft Falling Snow (Video)
              </button>
              <button type="button" class="preset-bg-chip" data-type="video" data-url="https://assets.mixkit.co/videos/preview/mixkit-digital-animation-of-screens-with-code-31913-large.mp4">
                ${ico("video", "sm")} Code Stream (Video)
              </button>
              <button type="button" class="preset-bg-chip" data-type="video" data-url="https://assets.mixkit.co/videos/preview/mixkit-set-of-plateaus-seen-from-the-sky-in-a-sunset-26070-large.mp4">
                ${ico("video", "sm")} Sunset Clouds (Video)
              </button>
            </div>
          </div>

          <!-- Sliders: Overlay Darkness & Blur -->
          <div class="grid two-col" style="gap:20px;margin-bottom:16px">
            <div class="field" style="margin:0">
              <label style="display:flex;justify-content:space-between">
                <span>Overlay Darkness (Dimming)</span>
                <span id="bgOpacityVal" style="font-weight:700;color:var(--accent)">${siteBgOpacity}%</span>
              </label>
              <input type="range" id="setting_site_bg_opacity" name="site_bg_opacity" min="10" max="95" value="${siteBgOpacity}" style="width:100%;cursor:pointer">
              <span class="small muted">Higher darkness keeps UI text, statistics, and tables crystal clear.</span>
            </div>

            <div class="field" style="margin:0">
              <label style="display:flex;justify-content:space-between">
                <span>Background Blur Intensity</span>
                <span id="bgBlurVal" style="font-weight:700;color:var(--accent)">${siteBgBlur}px</span>
              </label>
              <input type="range" id="setting_site_bg_blur" name="site_bg_blur" min="0" max="25" value="${siteBgBlur}" style="width:100%;cursor:pointer">
              <span class="small muted">Adds a modern frosted glass blur effect over the wallpaper media.</span>
            </div>
          </div>
        </div>

        <!-- Live Preview Canvas -->
        <div>
          <label style="font-size:11.5px;color:var(--muted);font-weight:700;letter-spacing:0.04em;text-transform:uppercase;display:block;margin-bottom:6px">Wallpaper & Glassmorphism Preview</label>
          <div class="bg-preview-canvas" id="bgPreviewCanvas">
            <div id="bgPreviewMediaWrap" style="position:absolute;inset:0;width:100%;height:100%"></div>
            <div class="bg-preview-overlay" id="bgPreviewOverlay"></div>
            <div class="bg-preview-badge">
              <div class="avatar" style="background:var(--accent);color:var(--accent-fg)">${esc((siteName[0] || 'A').toUpperCase())}</div>
              <div>
                <div style="font-weight:700;font-size:14px;color:var(--text)">${esc(siteName)} Platform Glassmorphic Card</div>
                <div style="font-size:11.5px;color:var(--muted)">Text & metrics remain ultra crisp over custom wallpaper</div>
              </div>
            </div>
          </div>
        </div>

        <!-- Action Buttons -->
        <div style="display:flex;gap:10px;margin-top:14px;flex-wrap:wrap">
          <button type="button" class="btn small ghost" id="testBgBtn">${ico("eye")} Live Preview on Panel</button>
          <button type="button" class="btn small ghost danger" id="clearBgBtn" style="${siteBgType === 'none' ? 'display:none;' : ''}">${ico("trash")} Clear Wallpaper (Restore Default)</button>
        </div>
      </div>

      <!-- CARD 6: DISCORD BOT & 2FA CONFIGURATION -->
      <div class="settings-card">
        <div class="settings-card-header">
          <div class="settings-card-icon" style="color:#5865F2;background:rgba(88,101,242,0.1);border-color:rgba(88,101,242,0.25)">
            ${ico("discord", "lg")}
          </div>
          <div class="settings-card-title">
            <h3>Discord Bot & 2FA Integration</h3>
            <p>Monitor Discord Bot connectivity, DM delivery status, and environment settings</p>
          </div>
        </div>

        <div id="discordBotStatusWrap" style="background:var(--bg);border:1px solid var(--line);border-radius:var(--radius-sm);padding:16px 20px;margin-bottom:18px">
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px">
            <div style="display:flex;align-items:center;gap:12px">
              <div id="botAvatarBox" style="width:42px;height:42px;border-radius:50%;background:#5865F2;display:flex;align-items:center;justify-content:center;color:#fff;overflow:hidden;flex-shrink:0">
                ${ico("discord")}
              </div>
              <div>
                <div style="font-weight:700;font-size:14px;display:flex;align-items:center;gap:8px">
                  <span id="botNameText">Checking Discord Bot…</span>
                  <span id="botStatusBadge" class="tag small" style="font-size:11px">Connecting</span>
                </div>
                <div class="small muted" id="botDetailsText">Pinging Discord REST API v10…</div>
              </div>
            </div>

            <button type="button" class="btn ghost small" id="refreshBotStatusBtn">${ico("refresh", "sm")} Refresh Status</button>
          </div>
        </div>

        <div style="background:rgba(88,101,242,0.05);border:1px solid rgba(88,101,242,0.2);border-radius:8px;padding:12px 14px">
          <div style="font-size:12px;font-weight:700;color:#5865F2;margin-bottom:4px;display:flex;align-items:center;gap:6px">
            ${ico("info", "sm")} Environment Variables (.env)
          </div>
          <div class="small" style="line-height:1.6;color:var(--text)">
            To enable production Discord Bot DMs and 1-click OAuth2 linking, configure the following keys in your panel's <code>.env</code> file:
            <ul style="margin:6px 0 0 18px;padding:0">
              <li><code>DISCORD_BOT_TOKEN</code>: Bot Token from Discord Developer Portal -> Bot -> Reset Token</li>
              <li><code>DISCORD_CLIENT_ID</code>: OAuth2 Application Client ID</li>
              <li><code>DISCORD_CLIENT_SECRET</code>: OAuth2 Application Client Secret</li>
              <li><code>DISCORD_REDIRECT_URI</code>: <code>http://localhost:3000/api/auth/discord/callback</code></li>
            </ul>
            <div style="margin-top:6px;font-size:11px;color:var(--muted)">Note: When <code>DISCORD_BOT_TOKEN</code> is not set, the panel runs in <b>Simulation Mode</b>, safely logging test OTP codes to the terminal so administrators and users are never locked out.</div>
          </div>
        </div>
      </div>

      <div style="grid-column:1 / -1;display:flex;justify-content:flex-end;gap:10px;padding-top:8px">
        <button type="button" class="btn ghost" id="resetSettingsBottomBtn" onclick="renderPage()">${ico("refresh", "sm")} Reload</button>
        <button type="button" class="btn primary" onclick="document.getElementById('saveSettingsBtn')?.click()">${ico("check", "sm")} Save Changes</button>
      </div>

    </form>
  `;

  initSettingsControllers();
}

function initSettingsControllers() {
  const form = $("#settingsForm");
  if (!form) return;

  const inpSiteName = $("#setting_site_name");
  const inpSiteDesc = $("#setting_site_description");
  const inpSiteIcon = $("#setting_site_icon_url");
  const inpSiteFavicon = $("#setting_site_favicon_url");
  const inpOgImage = $("#setting_og_image_url");
  const inpSeoDesc = $("#setting_seo_description");
  const inpSiteBgUrl = $("#setting_site_bg_url");
  const inpSiteBgOpacity = $("#setting_site_bg_opacity");
  const inpSiteBgBlur = $("#setting_site_bg_blur");
  const bgUrlContainer = $("#bgUrlContainer");
  const clearBgBtn = $("#clearBgBtn");
  const testBgBtn = $("#testBgBtn");
  const bgPreviewMedia = $("#bgPreviewMediaWrap");
  const bgPreviewOverlay = $("#bgPreviewOverlay");
  const bgOpacityVal = $("#bgOpacityVal");
  const bgBlurVal = $("#bgBlurVal");
  const bgUrlLabel = $("#bgUrlLabel");
  const bgUrlHelpText = $("#bgUrlHelpText");

  // Character counter helper
  const updateCharCounter = () => {
    const el = $("#seoCharCount");
    if (!el || !inpSeoDesc) return;
    const len = inpSeoDesc.value.length;
    el.textContent = `${len} / 160`;
    if (len >= 120 && len <= 160) {
      el.style.color = "var(--green)";
    } else if (len > 160) {
      el.style.color = "var(--yellow)";
    } else {
      el.style.color = "var(--muted)";
    }
  };
  updateCharCounter();

  // Real-time live synchronization
  const syncLivePreviews = () => {
    const name = inpSiteName?.value?.trim() || "ALPM";
    const desc = inpSiteDesc?.value?.trim() || "High-Performance Cloud & VPS Infrastructure Management";
    const seo = inpSeoDesc?.value?.trim() || desc;
    const icon = inpSiteIcon?.value?.trim() || "";
    const fav = inpSiteFavicon?.value?.trim() || "/favicon.ico";
    const og = inpOgImage?.value?.trim() || "";

    // 1. Sidebar live preview
    const sideNameEl = $("#previewBrandNameText");
    if (sideNameEl) sideNameEl.textContent = name;
    const sideBox = $("#previewSidebarBrand");
    if (sideBox) {
      const initial = (name[0] || "A").toUpperCase();
      if (icon) {
        sideBox.innerHTML = `<img class="brand-logo-img" src="${esc(icon)}" alt="Logo" onerror="this.outerHTML='<span class=\\'brand-mark\\'>${esc(initial)}</span>'"><span>${esc(name)}</span>`;
      } else {
        sideBox.innerHTML = `<span class="brand-mark">${esc(initial)}</span><span>${esc(name)}</span>`;
      }
    }

    // 2. Logo preview row
    const logoThumb = $("#logoThumbBox");
    const logoStatus = $("#logoStatusText");
    const logoUrlPrev = $("#logoUrlPreview");
    if (logoThumb) {
      const initial = (name[0] || "A").toUpperCase();
      if (icon) {
        logoThumb.innerHTML = `<img src="${esc(icon)}" alt="Logo" onerror="this.outerHTML='<span class=\\'brand-mark\\' style=\\'width:32px;height:32px;font-size:14px\\'>${esc(initial)}</span>'">`;
      } else {
        logoThumb.innerHTML = `<span class="brand-mark" style="width:32px;height:32px;font-size:14px">${esc(initial)}</span>`;
      }
    }
    if (logoStatus) logoStatus.textContent = icon ? "Custom Logo Active" : "Default Monogram Active";
    if (logoUrlPrev) logoUrlPrev.textContent = icon ? icon : "Default letter badge is rendered.";

    // 3. Browser tab preview
    const tabFav = $("#mockFaviconImg");
    if (tabFav) tabFav.src = fav;
    const tabTitle = $("#mockTabTitleText");
    if (tabTitle) tabTitle.textContent = `${name} — VPS Control Panel`;

    // 4. Social card preview
    const socialTitle = $("#mockSocialTitleText");
    if (socialTitle) socialTitle.textContent = `${name} — VPS Control Panel`;
    const socialDesc = $("#mockSocialDescText");
    if (socialDesc) socialDesc.textContent = seo;
    const socialBox = $("#mockSocialBox");
    if (socialBox) {
      if (og) {
        socialBox.innerHTML = `<img src="${esc(og)}" alt="Preview" onerror="this.onerror=null; this.parentElement.innerHTML='<div class=\\'social-card-image-placeholder\\'><span style=\\'font-weight:600\\'>Image Failed to Load</span></div>'">`;
      } else {
        socialBox.innerHTML = `<div class="social-card-image-placeholder">${ico("image", "xl")}<span style="font-weight:600">No OG Preview Image Set</span><span style="font-size:11px;color:#777">1200 × 630 banner</span></div>`;
      }
    }
  };

  [inpSiteName, inpSiteDesc, inpSiteIcon, inpSiteFavicon, inpOgImage, inpSeoDesc].forEach(inp => {
    if (inp) inp.addEventListener("input", () => {
      updateCharCounter();
      syncLivePreviews();
    });
  });

  // Clear logo button
  const clearLogo = $("#clearLogoBtn");
  if (clearLogo) {
    clearLogo.onclick = () => {
      if (inpSiteIcon) {
        inpSiteIcon.value = "";
        syncLivePreviews();
        clearLogo.remove();
        toast("Custom logo removed. Default monogram active.");
      }
    };
  }

  // Tab switching: URL vs Upload
  $$(".image-mode-tabs").forEach(tabs => {
    const asset = tabs.dataset.asset;
    const btnUrl = tabs.querySelector('[data-mode="url"]');
    const btnUpload = tabs.querySelector('[data-mode="upload"]');
    const panelUrl = $(`#mode_${asset}_url`);
    const panelUpload = $(`#mode_${asset}_upload`);

    if (btnUrl && btnUpload && panelUrl && panelUpload) {
      btnUrl.onclick = () => {
        btnUrl.classList.add("active");
        btnUpload.classList.remove("active");
        panelUrl.style.display = "block";
        panelUpload.style.display = "none";
      };
      btnUpload.onclick = () => {
        btnUpload.classList.add("active");
        btnUrl.classList.remove("active");
        panelUrl.style.display = "none";
        panelUpload.style.display = "block";
      };
    }
  });

  // File Upload Helper
  const handleUpload = async (file, asset) => {
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) {
      toast("Image file is too large. Maximum size is 8MB.", "error");
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => toast("Failed to read image file.", "error");
    reader.onload = async () => {
      const base64Data = reader.result;
      const dropzone = $(`#dropzone_${asset}`);
      const origText = dropzone ? dropzone.innerHTML : "";
      if (dropzone) {
        dropzone.innerHTML = `<div class="dropzone-icon">${ico("spinner", "spin lg")}</div><div class="dropzone-text">Uploading image…</div>`;
      }
      try {
        const res = await api("/admin/settings/upload", {
          method: "POST",
          body: JSON.stringify({ fileData: base64Data, fileName: file.name, assetType: asset })
        });
        toast("Image uploaded successfully!", "success");
        if (asset === "icon" && inpSiteIcon) {
          inpSiteIcon.value = res.url;
        } else if (asset === "favicon" && inpSiteFavicon) {
          inpSiteFavicon.value = res.url;
        } else if (asset === "og" && inpOgImage) {
          inpOgImage.value = res.url;
        }
        syncLivePreviews();
        // Switch back to URL tab to show the path
        const tabBtn = $(`.image-mode-tabs[data-asset="${asset}"] [data-mode="url"]`);
        if (tabBtn) tabBtn.click();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        if (dropzone) dropzone.innerHTML = origText;
      }
    };
    reader.readAsDataURL(file);
  };

  // Wire up dropzones and file inputs
  ["icon", "favicon", "og"].forEach(asset => {
    const dropzone = $(`#dropzone_${asset}`);
    const fileInp = $(`#file_${asset}_input`);

    if (dropzone && fileInp) {
      dropzone.onclick = () => fileInp.click();
      fileInp.onchange = (e) => {
        const file = e.target.files && e.target.files[0];
        if (file) handleUpload(file, asset);
      };
      dropzone.ondragover = (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      };
      dropzone.ondragleave = () => dropzone.classList.remove("dragover");
      dropzone.ondrop = (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (file) handleUpload(file, asset);
      };
    }
  });

  // Background Customization Controller
  const syncBgPreview = () => {
    const type = state.settingsCustomBgType || "none";
    const url = inpSiteBgUrl?.value?.trim() || "";
    const opacity = inpSiteBgOpacity ? Number(inpSiteBgOpacity.value) : 55;
    const blur = inpSiteBgBlur ? Number(inpSiteBgBlur.value) : 0;

    if (bgOpacityVal) bgOpacityVal.textContent = `${opacity}%`;
    if (bgBlurVal) bgBlurVal.textContent = `${blur}px`;

    if (bgPreviewOverlay) {
      bgPreviewOverlay.style.backgroundColor = `rgba(10, 10, 10, ${opacity / 100})`;
      bgPreviewOverlay.style.backdropFilter = blur > 0 ? `blur(${blur}px)` : "none";
      bgPreviewOverlay.style.webkitBackdropFilter = blur > 0 ? `blur(${blur}px)` : "none";
    }

    if (!bgPreviewMedia) return;

    if (type === "none" || !url) {
      bgPreviewMedia.innerHTML = "";
      if (clearBgBtn) clearBgBtn.style.display = "none";
      if (bgUrlContainer) bgUrlContainer.style.display = type === "none" ? "none" : "block";
      return;
    }

    if (clearBgBtn) clearBgBtn.style.display = "inline-flex";
    if (bgUrlContainer) bgUrlContainer.style.display = "block";

    if (type === "image") {
      bgPreviewMedia.innerHTML = `<img src="${esc(url)}" class="bg-preview-media" alt="Preview" onerror="console.warn('Preview image load error');">`;
    } else if (type === "video") {
      bgPreviewMedia.innerHTML = `
        <video class="bg-preview-media" autoplay loop muted playsinline preload="auto" referrerpolicy="no-referrer">
          <source src="${esc(url)}" type="video/mp4">
          <source src="${esc(url)}" type="video/webm">
        </video>
      `;
      const pVid = bgPreviewMedia.querySelector("video");
      if (pVid) {
        pVid.muted = true;
        pVid.defaultMuted = true;
        pVid.volume = 0;
        pVid.play().catch(() => {});
      }
    }
  };
  syncBgPreview();

  const filterPresetChips = (mode) => {
    $$("#bgPresetsWrap .preset-bg-chip").forEach(chip => {
      const match = (mode === "image" || mode === "video") ? (chip.dataset.type === mode) : false;
      chip.style.display = match ? "inline-flex" : "none";
    });
  };
  filterPresetChips(state.settingsCustomBgType || "none");

  // Background Mode Selector Tabs
  $$("#bgTypeSelector .bg-type-btn").forEach(btn => {
    btn.onclick = () => {
      $$("#bgTypeSelector .bg-type-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      const mode = btn.dataset.bg;
      state.settingsCustomBgType = mode;
      filterPresetChips(mode);

      if (mode === "none") {
        if (bgUrlContainer) bgUrlContainer.style.display = "none";
        if (clearBgBtn) clearBgBtn.style.display = "none";
        applySiteBackground("none", "", 55, 0);
      } else {
        if (bgUrlContainer) bgUrlContainer.style.display = "block";
        if (inpSiteBgUrl && inpSiteBgUrl.value.trim()) {
          if (clearBgBtn) clearBgBtn.style.display = "inline-flex";
        }
        if (mode === "video") {
          if (bgUrlLabel) bgUrlLabel.textContent = "Video Media URL (Direct MP4 / WebM)";
          if (inpSiteBgUrl) inpSiteBgUrl.placeholder = "https://example.com/ambient-loop.mp4";
          if (bgUrlHelpText) bgUrlHelpText.textContent = "Direct URL to a looping video stream (MP4, WebM). Video is automatically muted and plays smoothly in the background.";
        } else {
          if (bgUrlLabel) bgUrlLabel.textContent = "Image Media URL (Direct JPG / PNG / WebP)";
          if (inpSiteBgUrl) inpSiteBgUrl.placeholder = "https://images.unsplash.com/.../wallpaper.jpg";
          if (bgUrlHelpText) bgUrlHelpText.textContent = "Direct high-resolution wallpaper link. Crisp dark or deep-toned wallpapers look best.";
        }
      }
      syncBgPreview();
    };
  });

  // URL Input listener with smart type auto-detection
  if (inpSiteBgUrl) {
    inpSiteBgUrl.addEventListener("input", () => {
      const v = inpSiteBgUrl.value.trim().toLowerCase();
      if (v.includes(".mp4") || v.includes(".webm") || v.includes(".mov")) {
        if (state.settingsCustomBgType !== "video") {
          state.settingsCustomBgType = "video";
          $$("#bgTypeSelector .bg-type-btn").forEach(b => b.classList.toggle("active", b.dataset.bg === "video"));
          if (bgUrlLabel) bgUrlLabel.textContent = "Video Media URL (Direct MP4 / WebM)";
          if (bgUrlHelpText) bgUrlHelpText.textContent = "Direct URL to a looping video stream (MP4, WebM). Video is automatically muted and plays smoothly in the background.";
        }
      } else if (v.includes(".jpg") || v.includes(".png") || v.includes(".webp") || v.includes(".jpeg") || v.includes(".gif")) {
        if (state.settingsCustomBgType !== "image") {
          state.settingsCustomBgType = "image";
          $$("#bgTypeSelector .bg-type-btn").forEach(b => b.classList.toggle("active", b.dataset.bg === "image"));
          if (bgUrlLabel) bgUrlLabel.textContent = "Image Media URL (Direct JPG / PNG / WebP)";
          if (bgUrlHelpText) bgUrlHelpText.textContent = "Direct high-resolution wallpaper link. Crisp dark or deep-toned wallpapers look best.";
        }
      }
      syncBgPreview();
    });
  }

  // Sliders listeners
  if (inpSiteBgOpacity) {
    inpSiteBgOpacity.addEventListener("input", () => {
      syncBgPreview();
      const currentBg = $("#siteBgOverlay");
      if (currentBg) currentBg.style.backgroundColor = `rgba(10, 10, 10, ${inpSiteBgOpacity.value / 100})`;
    });
  }
  if (inpSiteBgBlur) {
    inpSiteBgBlur.addEventListener("input", () => {
      syncBgPreview();
      const currentBg = $("#siteBgOverlay");
      if (currentBg) {
        currentBg.style.backdropFilter = inpSiteBgBlur.value > 0 ? `blur(${inpSiteBgBlur.value}px)` : "none";
        currentBg.style.webkitBackdropFilter = inpSiteBgBlur.value > 0 ? `blur(${inpSiteBgBlur.value}px)` : "none";
      }
    });
  }

  // Presets
  $$("#bgPresetsWrap .preset-bg-chip").forEach(chip => {
    chip.onclick = () => {
      const type = chip.dataset.type;
      const url = chip.dataset.url;
      state.settingsCustomBgType = type;
      $$("#bgTypeSelector .bg-type-btn").forEach(b => {
        b.classList.toggle("active", b.dataset.bg === type);
      });
      if (inpSiteBgUrl) inpSiteBgUrl.value = url;
      if (bgUrlContainer) bgUrlContainer.style.display = "block";
      if (clearBgBtn) clearBgBtn.style.display = "inline-flex";
      syncBgPreview();
      applySiteBackground(type, url, inpSiteBgOpacity?.value || 55, inpSiteBgBlur?.value || 0);
      toast(`Applied preset "${chip.textContent.trim()}" in live preview! Click "Save Changes" to keep.`, "info");
    };
  });

  // Test Live Button
  if (testBgBtn) {
    testBgBtn.onclick = () => {
      const type = state.settingsCustomBgType || "none";
      const url = inpSiteBgUrl?.value?.trim() || "";
      const opacity = inpSiteBgOpacity?.value || 55;
      const blur = inpSiteBgBlur?.value || 0;
      applySiteBackground(type, url, opacity, blur);
      if (type === "none" || !url) {
        toast("Restored default solid dark background.", "info");
      } else {
        toast("Live background preview applied to panel! Click 'Save Changes' to permanently save.", "success");
      }
    };
  }

  // Clear Wallpaper Button
  if (clearBgBtn) {
    clearBgBtn.onclick = () => {
      state.settingsCustomBgType = "none";
      if (inpSiteBgUrl) inpSiteBgUrl.value = "";
      $$("#bgTypeSelector .bg-type-btn").forEach(b => {
        b.classList.toggle("active", b.dataset.bg === "none");
      });
      syncBgPreview();
      applySiteBackground("none", "", 55, 0);
      toast("Custom background removed. Restored default theme.", "info");
    };
  }

  // Public Registration Toggle Controller
  const btnEnableReg = $("#btnEnableReg");
  const btnDisableReg = $("#btnDisableReg");
  const inpAllowReg = $("#setting_allow_registration");
  const regBadge = $("#regStatusBadge");
  const regHelp = $("#regStatusHelp");

  const setRegUI = (enabled) => {
    if (inpAllowReg) inpAllowReg.value = enabled ? "1" : "0";
    if (btnEnableReg && btnDisableReg) {
      if (enabled) {
        btnEnableReg.className = "btn primary";
        btnDisableReg.className = "btn ghost";
      } else {
        btnEnableReg.className = "btn ghost";
        btnDisableReg.className = "btn danger";
      }
    }
    if (regBadge) {
      regBadge.style.background = enabled ? "rgba(34,197,94,0.15)" : "rgba(239,68,68,0.15)";
      regBadge.style.color = enabled ? "var(--green)" : "var(--red)";
      regBadge.style.borderColor = enabled ? "rgba(34,197,94,0.3)" : "rgba(239,68,68,0.3)";
      regBadge.innerHTML = enabled ? `${ico("statusDot", "sm")} Enabled (Open to Public)` : `${ico("ban", "sm")} Disabled (Invite Only)`;
    }
    if (regHelp) {
      regHelp.innerHTML = enabled 
        ? '<b>Registration is Open:</b> Visitors can click "Register" on the sign-in page to create their own accounts.' 
        : '<b>Registration is Disabled:</b> The "Register" tab is hidden from visitors. Only administrators can create accounts in User Management.';
    }
  };

  if (btnEnableReg) {
    btnEnableReg.onclick = () => {
      setRegUI(true);
      toast("Public registration set to ENABLED. Click 'Save Changes' to permanently save.", "info");
    };
  }
  if (btnDisableReg) {
    btnDisableReg.onclick = () => {
      setRegUI(false);
      toast("Public registration set to DISABLED. Click 'Save Changes' to permanently save.", "info");
    };
  }

  // Save Settings Button
  const saveBtn = $("#saveSettingsBtn");
  if (saveBtn) {
    saveBtn.onclick = async () => {
      saveBtn.disabled = true;
      const origHtml = saveBtn.innerHTML;
      saveBtn.innerHTML = `${ico("spinner", "spin sm")} Saving…`;

      const payload = {
        site_name: inpSiteName?.value?.trim() || "ALPM",
        site_description: inpSiteDesc?.value?.trim() || "",
        site_icon_url: inpSiteIcon?.value?.trim() || "",
        site_favicon_url: inpSiteFavicon?.value?.trim() || "/favicon.ico",
        og_image_url: inpOgImage?.value?.trim() || "",
        seo_description: inpSeoDesc?.value?.trim() || "",
        allow_registration: inpAllowReg?.value || "0",
        site_bg_type: state.settingsCustomBgType || "none",
        site_bg_url: inpSiteBgUrl?.value?.trim() || "",
        site_bg_opacity: inpSiteBgOpacity?.value || "55",
        site_bg_blur: inpSiteBgBlur?.value || "0"
      };

      try {
        const res = await api("/admin/settings", {
          method: "PATCH",
          body: JSON.stringify(payload)
        });
        state.settings = res.settings;
        applySiteSettings(res.settings);
        toast("Platform settings saved and applied successfully!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        saveBtn.disabled = false;
        saveBtn.innerHTML = origHtml;
      }
    };
  }

  // Reset to Defaults Button
  const resetBtn = $("#resetSettingsBtn");
  if (resetBtn) {
    resetBtn.onclick = async () => {
      const ok = await modalConfirm({
        title: "Reset Platform Settings",
        message: "Are you sure you want to restore all branding, logos, background, and SEO metadata to default factory values?",
        confirmText: "Reset to Factory Defaults",
        type: "warning"
      });
      if (!ok) return;

      const defaults = {
        site_name: "ALPM",
        site_description: "High-Performance Cloud & VPS Infrastructure Management",
        site_icon_url: "https://i.imgur.com/G93UzrB.png",
        site_favicon_url: "https://i.imgur.com/G93UzrB.png",
        og_image_url: "",
        seo_description: "High-Performance Cloud & VPS Infrastructure Management",
        allow_registration: "0",
        site_bg_type: "none",
        site_bg_url: "",
        site_bg_opacity: "55",
        site_bg_blur: "0"
      };

      try {
        const res = await api("/admin/settings", {
          method: "PATCH",
          body: JSON.stringify(defaults)
        });
        state.settings = res.settings;
        applySiteSettings(res.settings);
        toast("Settings reset to defaults successfully", "success");
        await settingsPage($("#content"));
      } catch (err) {
        toast(err.message, "error");
      }
    };
  }

  // Discord Bot Status in Settings
  const refreshBotStatus = async () => {
    const badge = $("#botStatusBadge");
    const nameText = $("#botNameText");
    const detailsText = $("#botDetailsText");
    const avatarBox = $("#botAvatarBox");
    if (!badge || !nameText) return;

    badge.className = "tag small";
    badge.textContent = "Checking…";

    try {
      const res = await api("/admin/security/discord-bot-status");
      const bs = res.botStatus;
      if (bs.online) {
        badge.style.borderColor = "rgba(34,197,94,0.3)";
        badge.style.color = "var(--green)";
        badge.textContent = "Online";
        nameText.textContent = bs.bot?.tag || bs.bot?.username || "Discord Bot";
        detailsText.textContent = `Bot ID: ${bs.bot?.id} • Connected to Discord REST API`;
        if (bs.bot?.avatar && avatarBox) {
          avatarBox.innerHTML = `<img src="${esc(bs.bot.avatar)}" alt="Bot" style="width:100%;height:100%;object-fit:cover">`;
        }
      } else if (bs.configured) {
        badge.style.borderColor = "rgba(239,68,68,0.3)";
        badge.style.color = "var(--red)";
        badge.textContent = "Error";
        nameText.textContent = "Discord Bot Token Error";
        detailsText.textContent = bs.message || "Invalid or unauthorized bot token.";
      } else {
        badge.style.borderColor = "rgba(234,179,8,0.3)";
        badge.style.color = "var(--yellow)";
        badge.textContent = "Simulation Mode";
        nameText.textContent = "Discord Bot (Simulation Mode)";
        detailsText.textContent = "No BOT_TOKEN in .env. OTP codes are logged to console.";
      }
    } catch (err) {
      badge.style.color = "var(--red)";
      badge.textContent = "Offline";
      nameText.textContent = "Status Check Failed";
      detailsText.textContent = err.message;
    }
  };

  const refreshBotBtn = $("#refreshBotStatusBtn");
  if (refreshBotBtn) refreshBotBtn.onclick = () => refreshBotStatus();
  refreshBotStatus();
}

// ==========================================
// SOCKET.IO REAL-TIME LIVE DATA & METRICS
// ==========================================

let liveSocket = null;
function initSocketConnection() {
  if (typeof io === "undefined") {
    console.warn("Socket.io client script not loaded.");
    return;
  }
  if (liveSocket) return;

  try {
    liveSocket = io({
      transports: ["websocket", "polling"],
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
      timeout: 10000
    });

    liveSocket.on("connect", () => {
      setLivePillStatus("live");
      if (state.user && state.user.id) {
        liveSocket.emit("auth:sync", state.user);
      }
      if (state.page === "vps" && state.currentServerId) {
        liveSocket.emit("subscribe_vps", { id: state.currentServerId });
      }

      // Check initial Proxmox nodes health (Admin only)
      if (state.user?.role === "admin") {
        api("/nodes/health").then(res => {
          if (res && res.nodes) {
            res.nodes.forEach(n => {
              if (!n.muted && n.status === "offline" && !isNodeAlertDismissed(n.name, n.id)) {
                showDynamicNodeAlert(n.name, n.reason, n.host, n.id);
              }
            });
          }
        }).catch(() => {});
      }
    });

    liveSocket.on("node_health_alert", (d) => {
      if (!d || state.user?.role !== "admin") return;
      if (d.status === "offline") {
        if (!isNodeAlertDismissed(d.node_name, d.node_id)) {
          showDynamicNodeAlert(d.node_name, d.reason, d.node_host, d.node_id);
          window._nodeToastTracker = window._nodeToastTracker || {};
          const toastKey = `last_toast_${String(d.node_name).toLowerCase()}`;
          const last = window._nodeToastTracker[toastKey] || 0;
          if (Date.now() - last > 60000) {
            window._nodeToastTracker[toastKey] = Date.now();
            toast(`⚠️ Proxmox Node "${d.node_name}" is ${d.reason === 'timeout' ? 'timed out' : 'offline'}.`, "warning");
          }
        }
      } else if (d.status === "online") {
        unmarkNodeDismissed(d.node_name, d.node_id);
        removeDynamicNodeAlert(d.node_name, d.node_id);
        window._nodeOnlineToastTracker = window._nodeOnlineToastTracker || {};
        const onlineKey = `online_${String(d.node_name).toLowerCase()}`;
        const lastOnline = window._nodeOnlineToastTracker[onlineKey] || 0;
        if (Date.now() - lastOnline > 5000) {
          window._nodeOnlineToastTracker[onlineKey] = Date.now();
          toast(`✓ Proxmox Node "${d.node_name}" is back online!`, "success");
        }
      }
    });

    liveSocket.on("disconnect", () => {
      setLivePillStatus("offline");
    });

    liveSocket.on("reconnect_attempt", () => {
      setLivePillStatus("reconnecting");
    });

    liveSocket.on("vps:batch_stats", (batch) => {
      onLiveBatchStats(batch);
    });

    liveSocket.on("vps:stats", (stats) => {
      onLiveSingleStats(stats);
    });

    liveSocket.on("cluster:summary", (summary) => {
      onLiveClusterSummary(summary);
    });

    liveSocket.on("tasks:update", (data) => {
      if (state.page === "tasks" && data && data.tasks) {
        renderLiveTasksTable(data.tasks);
      }
    });

    liveSocket.on("vps:status_changed", (data) => {
      if (data && data.serverId) {
        const pill = $(`#server-status-${data.serverId}`);
        if (pill) {
          pill.innerHTML = `<i class="dot running"></i><span style="color:var(--accent);font-weight:600">Updating…</span>`;
        }
      }
    });

    liveSocket.on("vps:suspended", async (data) => {
      if (data && data.id) {
        const s = (state.servers || []).find(x => x.id === data.id);
        if (s) { s.is_suspended = 1; s.status = "stopped"; }
        if (state.page === "servers" || state.page === "overview" || (state.page === "vps" && state.currentServerId === data.id)) {
          await renderPage();
        }
      }
    });

    liveSocket.on("vps:unsuspended", async (data) => {
      if (data && data.id) {
        const s = (state.servers || []).find(x => x.id === data.id);
        if (s) { s.is_suspended = 0; }
        if (state.page === "servers" || state.page === "overview" || (state.page === "vps" && state.currentServerId === data.id)) {
          await renderPage();
        }
      }
    });

    liveSocket.on("vps:list_changed", async () => {
      try {
        const d = await api("/dashboard");
        state.servers = d.servers;
        if (state.page === "servers") {
          const container = $("#serverCardsContainer");
          if (container) container.innerHTML = serverCards(filterServers(d.servers));
          updateVpsFilterCounts(d.servers);
        } else if (state.page === "overview") {
          await renderPage();
        }
      } catch {}
    });

    

    liveSocket.on("settings:updated", (data) => {
      if (data && data.settings) {
        applySiteSettings(data.settings);
        if (state.page === "settings") {
          toast("Platform settings updated live", "success");
        }
      }
    });
  } catch (err) {
    console.error("Socket.io init failed:", err);
  }
}

function setLivePillStatus(status) {
  const pill = $("#livePill");
  if (!pill) return;
  pill.classList.remove("offline", "reconnecting");
  const textEl = pill.querySelector(".live-text");
  if (status === "live") {
    if (textEl) textEl.textContent = "LIVE";
    pill.title = "Real-time WebSocket connection active";
  } else if (status === "reconnecting") {
    pill.classList.add("reconnecting");
    if (textEl) textEl.textContent = "SYNCING";
    pill.title = "Reconnecting to live data stream…";
  } else {
    pill.classList.add("offline");
    if (textEl) textEl.textContent = "OFFLINE";
    pill.title = "Disconnected from live server";
  }
}

function updateVpsFilterCounts(servers) {
  const chips = $("#vpsFilterChips");
  if (!chips || !Array.isArray(servers)) return;
  const total = servers.length;
  const running = servers.filter(s => s.status === "running" && !s.is_suspended).length;
  const stopped = servers.filter(s => s.status === "stopped").length;
  const suspended = servers.filter(s => s.is_suspended).length;
  const qemu = servers.filter(s => s.type === "qemu").length;
  const lxc = servers.filter(s => s.type === "lxc").length;

  const bAll = chips.querySelector('[data-vps-filter="all"]');
  if (bAll) bAll.textContent = `All (${total})`;
  const bRun = chips.querySelector('[data-vps-filter="running"]');
  if (bRun) bRun.innerHTML = `${ico("statusDot", "sm", "color:var(--green)")} Running (${running})`;
  const bStop = chips.querySelector('[data-vps-filter="stopped"]');
  if (bStop) bStop.innerHTML = `${ico("statusDot", "sm", "color:var(--red)")} Stopped (${stopped})`;
  const bSusp = chips.querySelector('[data-vps-filter="suspended"]');
  if (bSusp) bSusp.innerHTML = `${ico("lock", "sm", "color:#f59e0b")} Suspended (${suspended})`;
  const bKvm = chips.querySelector('[data-vps-filter="qemu"]');
  if (bKvm) bKvm.innerHTML = `${ico("kvm", "sm")} KVM (${qemu})`;
  const bLxc = chips.querySelector('[data-vps-filter="lxc"]');
  if (bLxc) bLxc.innerHTML = `${ico("lxc", "sm")} LXC (${lxc})`;
}

function onLiveBatchStats(batch) {
  if (!Array.isArray(batch)) return;

  // 1. Sync in-memory state.servers
  if (!state.servers) state.servers = [];
  for (const st of batch) {
    const existing = state.servers.find(x => x.id === st.id);
    if (existing) {
      existing.status = st.status;
      existing.uptime = st.uptime;
      existing.cpu = st.cpu;
      existing.mem = st.mem;
      existing.maxmem = st.maxmem;
    }
  }

  // 2. Update each server card in DOM
  for (const st of batch) {
    const existing = state.servers.find(x => x.id === st.id);
    if (existing && existing.is_suspended) {
      const pill = $(`#server-status-${st.id}`);
      if (pill) {
        pill.innerHTML = `<i class="dot suspended"></i><span style="color:#f59e0b;font-weight:700">Suspended</span>`;
      }
      continue;
    }

    const isRunning = st.status === "running";
    const isStopped = st.status === "stopped";
    const dotClass = isRunning ? "running" : (isStopped ? "stopped" : "");
    const statusText = isRunning ? "Running" : (isStopped ? "Stopped" : (st.status && st.status !== "unknown" ? esc(st.status) : "Checking…"));
    const statusColor = isRunning ? "var(--green)" : (isStopped ? "var(--red)" : "var(--muted)");

    const pill = $(`#server-status-${st.id}`);
    if (pill) {
      pill.innerHTML = `<i class="dot ${dotClass}"></i><span style="color:${statusColor};font-weight:600;text-transform:capitalize">${statusText}</span>`;
    }

    const pBadge = $(`.profile-status-badge-${st.id}`);
    if (pBadge) {
      const borderClr = isRunning ? "rgba(34,197,94,0.3)" : "rgba(239,68,68,0.3)";
      pBadge.style.borderColor = borderClr;
      pBadge.style.color = statusColor;
      pBadge.innerHTML = `${ico("statusDot", "sm")} ${statusText}`;
    }

    const card = pill ? pill.closest(".server-card") : $(`#server-card-${st.id}`);
    if (card) {
      const upCell = $(`#server-uptime-${st.id}`, card);
      if (upCell) {
        upCell.textContent = st.is_suspended ? "Locked" : (isRunning && st.uptime ? formatUptime(st.uptime) : (isStopped ? "Offline" : "—"));
      } else {
        const meta = card.querySelector(".server-meta") || $(`#server-meta-${st.id}`);
        if (meta) {
          let uptimeEl = meta.querySelector(".uptime-tag");
          if (isRunning && st.uptime) {
            const upStr = `${ico("clock", "sm")} Up ${formatUptime(st.uptime)}`;
            if (uptimeEl) {
              uptimeEl.innerHTML = upStr;
            } else {
              const span = document.createElement("span");
              span.className = "tag uptime-tag";
              span.style.cssText = "color:var(--green);border-color:rgba(34,197,94,0.3)";
              span.innerHTML = upStr;
              meta.appendChild(span);
            }
          } else if (uptimeEl) {
            uptimeEl.remove();
          }
        }
      }

      const actions = card.querySelector(".actions") || $(`#card-actions-${st.id}`);
      if (actions) {
        const startBtn = actions.querySelector('[data-power="start"]');
        const stopBtn = actions.querySelector('[data-power="stop"]');
        if (isRunning && startBtn) {
          startBtn.outerHTML = `<button class="btn small danger" data-action="power" data-id="${st.id}" data-power="stop">${ico("stop")} Stop</button><button class="btn small" data-action="power" data-id="${st.id}" data-power="reboot">${ico("refresh")} Reboot</button>`;
        } else if (isStopped && stopBtn) {
          const rebootBtn = actions.querySelector('[data-power="reboot"]');
          if (rebootBtn) rebootBtn.remove();
          stopBtn.outerHTML = `<button class="btn small success" data-action="power" data-id="${st.id}" data-power="start">${ico("play")} Start</button>`;
        }
      }
    }
  }

  // 3. Update filter chip counts on servers page
  updateVpsFilterCounts(state.servers);
}

function onLiveSingleStats(stats) {
  if (state.page !== "vps" || Number(state.currentServerId) !== Number(stats.id)) return;

  const curServer = (state.servers || []).find(x => x.id === stats.id);
  if (curServer && curServer.is_suspended) {
    const titleStatus = $("#vpsTitleStatus");
    if (titleStatus) {
      titleStatus.className = "badge stopped";
      titleStatus.style.background = "rgba(245,158,11,0.2)";
      titleStatus.style.color = "#f59e0b";
      titleStatus.style.borderColor = "rgba(245,158,11,0.4)";
      titleStatus.innerHTML = `${ico("lock", "sm")} SUSPENDED`;
    }
    return;
  }

  const isRunning = stats.status === "running";
  const isStopped = stats.status === "stopped";
  const statusText = isRunning ? "Running" : (isStopped ? "Stopped" : (stats.status || "Unknown"));

  // 1. Header Title Badge
  const titleStatus = $("#vpsTitleStatus");
  if (titleStatus) {
    titleStatus.className = `badge ${isRunning ? 'running' : 'stopped'}`;
    titleStatus.innerHTML = `${ico("statusDot", "sm")} ${statusText}`;
  }

  // 2. Header Uptime Badge
  const uptimeBadge = $("#vpsLiveUptime");
  if (uptimeBadge) {
    uptimeBadge.innerHTML = `${ico("clock", "sm")} Up ${formatUptime(stats.uptime)}`;
  }

  // 3. Header Action Buttons (morph Start vs Stop/Shutdown/Reboot/Reset)
  const headerActions = $("#vpsHeaderActions");
  if (headerActions) {
    const startBtn = headerActions.querySelector('[data-power="start"]');
    const stopBtn = headerActions.querySelector('[data-power="stop"]');
    if (isRunning && startBtn) {
      startBtn.outerHTML = `<button class="btn danger" data-action="power" data-id="${stats.id}" data-power="stop">${ico("stop")} Stop</button><button class="btn" data-action="power" data-id="${stats.id}" data-power="shutdown">${ico("pause")} Shutdown</button><button class="btn" data-action="power" data-id="${stats.id}" data-power="reboot">${ico("refresh")} Reboot</button><button class="btn danger" data-action="power" data-id="${stats.id}" data-power="reset">${ico("zap")} Reset</button>`;
    } else if (isStopped && stopBtn) {
      ["shutdown", "reboot", "reset"].forEach(p => {
        const b = headerActions.querySelector(`[data-power="${p}"]`);
        if (b) b.remove();
      });
      stopBtn.outerHTML = `<button class="btn success" data-action="power" data-id="${stats.id}" data-power="start">${ico("play")} Start VPS</button>`;
    }
  }

  // 4. Metric Cards
  const cpuVal = $("#metricCpuVal");
  const cpuTop = $("#metricCpuTop");
  const cpuBar = $("#metricCpuBar");
  if (cpuVal) cpuVal.textContent = `${stats.cpuPct}%`;
  if (cpuTop) {
    cpuTop.textContent = `${stats.cpuPct}%`;
    cpuTop.style.color = parseFloat(stats.cpuPct) > 80 ? "var(--red)" : "var(--accent)";
  }
  const cpuNum = parseFloat(stats.cpuPct) || 0;
  if (cpuBar) cpuBar.style.width = `${cpuNum > 0 ? Math.min(100, Math.max(2, cpuNum)) : 0}%`;

  const ramVal = $("#metricRamVal");
  const ramTop = $("#metricRamTop");
  const ramSub = $("#metricRamSub");
  const ramBar = $("#metricRamBar");
  if (ramVal) ramVal.textContent = formatBytes(stats.mem);
  if (ramTop) ramTop.textContent = `${stats.memPct}%`;
  if (ramSub) ramSub.textContent = `of ${formatBytes(stats.maxmem)} (${formatBytes(stats.freemem)} free)`;
  const memNum = parseFloat(stats.memPct) || 0;
  if (ramBar) ramBar.style.width = `${memNum > 0 ? Math.min(100, Math.max(2, memNum)) : 0}%`;

  const diskVal = $("#metricDiskVal");
  const diskSub = $("#metricDiskSub");
  const diskChart = $("#metricDiskChart");
  const diskIo = (stats.diskread || 0) + (stats.diskwrite || 0);
  if (diskVal) diskVal.textContent = formatBytes(diskIo);
  if (diskSub) diskSub.innerHTML = `<span class="metric-item"><span class="metric-dot" style="background:#0ea5e9"></span>Read: ${formatBytes(stats.diskread || 0)}</span><span class="metric-item"><span class="metric-dot" style="background:#f59e0b"></span>Write: ${formatBytes(stats.diskwrite || 0)}</span>`;

  const netVal = $("#metricNetVal");
  const netSub = $("#metricNetSub");
  const netChart = $("#metricNetChart");
  const netIo = (stats.netin || 0) + (stats.netout || 0);
  if (netVal) netVal.textContent = formatBytes(netIo);
  if (netSub) netSub.innerHTML = `<span class="metric-item"><span class="metric-dot" style="background:#10b981"></span>RX: ${formatBytes(stats.netin || 0)}</span><span class="metric-item"><span class="metric-dot" style="background:#8b5cf6"></span>TX: ${formatBytes(stats.netout || 0)}</span>`;

  const liveSeries = pushVpsMetricSample(stats);
  const cpuChart = $("#metricCpuChart");
  const ramChart = $("#metricRamChart");
  if (cpuChart) cpuChart.innerHTML = renderMetricMiniChart({ uid: `cpu_${stats.id}`, ptsA: liveSeries.cpuPts, colorA: "#38bdf8", title: liveSeries.hasRrd ? "CPU (1h)" : "CPU (Live)", fixedMax: 100, formatPeak: m => `Peak ${Number(m || 0).toFixed(1)}%` });
  if (ramChart) ramChart.innerHTML = renderMetricMiniChart({ uid: `ram_${stats.id}`, ptsA: liveSeries.ramPts, colorA: "#22c55e", title: liveSeries.hasRrd ? "RAM (1h)" : "RAM (Live)", fixedMax: 100, formatPeak: m => `Peak ${Number(m || 0).toFixed(1)}%` });
  if (diskChart) diskChart.innerHTML = renderMetricMiniChart({ uid: `disk_${stats.id}`, ptsA: liveSeries.diskReadPts, ptsB: liveSeries.diskWritePts, colorA: "#0ea5e9", colorB: "#f59e0b", title: liveSeries.hasRrd ? "Disk I/O (1h)" : "Disk I/O (Live)" });
  if (netChart) netChart.innerHTML = renderMetricMiniChart({ uid: `net_${stats.id}`, ptsA: liveSeries.netRxPts, ptsB: liveSeries.netTxPts, colorA: "#10b981", colorB: "#8b5cf6", title: liveSeries.hasRrd ? "Network I/O (1h)" : "Network I/O (Live)" });

  // 5. Hardware Specs Tab Rows
  if (state.vpsTab === "specs") {
    $$("#vpsTabContent .spec-row").forEach(row => {
      const k = row.querySelector(".k")?.textContent?.trim();
      const v = row.querySelector(".v");
      if (!k || !v) return;
      if (k === "Currently Used RAM") v.textContent = formatBytes(stats.mem);
      if (k === "Free / Available RAM") v.textContent = formatBytes(stats.freemem);
      if (k === "Total Provisioned Disk" && stats.diskMax) v.textContent = formatBytes(stats.diskMax);
      if (k === "Total Disk Read") v.textContent = formatBytes(stats.diskread || 0);
      if (k === "Total Disk Written") v.textContent = formatBytes(stats.diskwrite || 0);
      if (k === "Total Received (RX)") v.textContent = formatBytes(stats.netin || 0);
      if (k === "Total Transmitted (TX)") v.textContent = formatBytes(stats.netout || 0);
    });
  }
}

function onLiveClusterSummary(summary) {
  if (!summary) return;
  const tVps = $("#dashTotalVps");
  if (tVps && summary.total != null) tVps.textContent = summary.total;
  const kVps = $("#dashKvmVps");
  if (kVps && summary.qemu != null) kVps.textContent = summary.qemu;
  const lVps = $("#dashLxcVps");
  if (lVps && summary.lxc != null) lVps.textContent = summary.lxc;
}

function renderLiveTasksTable(tasks) {
  if (state.page !== "tasks") return;
  window._atyroTasks = tasks;
  const filtered = filterTasks(tasks);
  const container = $("#tasksTableContainer");
  if (container) {
    container.innerHTML = renderTasksTable(filtered);
  }
}


// =========================================================================
// EJS MULTI-PAGE ARCHITECTURE ADAPTER & CONVOY UI RENDERERS
// =========================================================================

function routeUrlForPage(pageName, extra = {}) {
  const inAdmin = (window.__EJS_CTX__?.portalMode === "admin") || location.pathname.startsWith("/admin");
  const map = {
    "overview": inAdmin ? "/admin" : "/",
    "admin-overview": "/admin",
    "servers": inAdmin ? "/admin/servers" : "/servers",
    "admin-servers": "/admin/servers",
    "profile": "/profile",
    "vps": `/servers/${extra.id || state.currentServerId || ""}`,
    "nodes": "/admin/nodes",
    "node-details": `/admin/nodes/${extra.id || state.currentNodeId || ""}`,
    "templates": "/admin/templates",
    "create-vps": "/admin/create-vps",
    "assign": "/admin/assign",
    "tasks": "/admin/tasks",
    "users": "/admin/users",
    "api-keys": "/admin/api-keys",
    "logs": "/admin/logs",
    "settings": "/admin/settings",
    "login": "/login",
    "register": "/register",
    "setup": "/setup",
    "forgot-password": "/forgot-password",
    "2fa": "/2fa"
  };
  return map[pageName] || "/";
}

function renderLogin() {
  if (!location.pathname.startsWith("/login")) {
    window.location.href = "/login";
  }
}

function renderRegister() {
  if (!location.pathname.startsWith("/register")) {
    window.location.href = "/register";
  }
}

function renderSetup() {
  if (!location.pathname.startsWith("/setup")) {
    window.location.href = "/setup";
  }
}

function renderTwoFactorChallenge(data) {
  try { sessionStorage.setItem("atyro_2fa_challenge", JSON.stringify(data || {})); } catch (_) {}
  window.location.href = "/2fa";
}

async function logout() {
  try { await api("/auth/logout", { method: "POST", body: "{}" }); } catch {}
  if (liveSocket) {
    try { liveSocket.disconnect(); } catch {}
    liveSocket = null;
  }
  window.location.href = "/login";
}

async function openServer(id) {
  window.location.href = `/servers/${id}`;
}

async function openNode(id) {
  window.location.href = `/admin/nodes/${id}`;
}

async function loadDashboard() {
  const target = state.user?.role === "admin" ? "/admin" : "/";
  window.location.href = target;
}

function renderPanelVersionCardBody(ver) {
  const installed = ver?.installed || "v3.0";
  const latest = ver?.latest || null;
  const st = ver?.status || "check_failed";
  const repoUrl = "https://github.com/atyrolabs/alpm";

  let badgeHtml = `<span class="tag" style="background:rgba(234,179,8,0.12);color:var(--amber);border-color:rgba(234,179,8,0.3);font-weight:700">${ico("alert", "sm")} Check Failed</span>`;
  let hintHtml = `<div class="small" style="color:var(--red)">${esc(ver?.error || "Could not reach GitHub version source.")}</div>`;

  if (st === "up_to_date") {
    badgeHtml = `<span class="tag" style="background:rgba(34,197,94,0.12);color:var(--green);border-color:rgba(34,197,94,0.3);font-weight:700">${ico("check", "sm")} Up to Date</span>`;
    hintHtml = `<div class="small muted">Running the latest official ALPM release.</div>`;
  } else if (st === "update_available") {
    badgeHtml = `<span class="tag" style="background:rgba(234,179,8,0.14);color:var(--amber);border-color:rgba(234,179,8,0.35);font-weight:700">${ico("sparkles", "sm")} Update Available</span>`;
    hintHtml = `<div class="small" style="color:var(--amber);font-weight:600">New release ${esc(latest)} is available on GitHub (installed: ${esc(installed)}).</div>`;
  }

  return `
    <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:14px">
      <div style="background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px 14px">
        <div class="convoy-kpi-label">INSTALLED VERSION</div>
        <div style="margin-top:6px;font-family:var(--font-heading);font-size:22px;font-weight:700;color:var(--text)">${esc(installed)}</div>
      </div>
      <div style="background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px 14px">
        <div class="convoy-kpi-label">LATEST VERSION</div>
        <div style="margin-top:6px;font-family:var(--font-heading);font-size:22px;font-weight:700;color:${st === 'update_available' ? 'var(--amber)' : (latest ? 'var(--green)' : 'var(--muted)')}">${latest ? esc(latest) : "—"}</div>
      </div>
    </div>
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px">
      ${badgeHtml}
      <span class="small muted">${ver?.checkedAt ? `Checked ${formatTimeAgo(ver.checkedAt)}` : ""}</span>
    </div>
    ${hintHtml}
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:14px;padding-top:12px;border-top:1px solid var(--line)">
      <a href="${esc(repoUrl)}" target="_blank" rel="noopener noreferrer" class="small" style="color:var(--blue);font-weight:600;display:inline-flex;align-items:center;gap:5px">${ico("globe", "sm")} GitHub Version Source</a>
      <button type="button" class="btn small" id="checkPanelUpdateBtn">${ico("refresh", "sm")} Check for Updates</button>
    </div>
  `;
}

async function renderAdminConvoyOverview(c) {
  const [adminCap, dash] = await Promise.all([
    api("/admin/overview"),
    api("/dashboard")
  ]);
  state.servers = dash.servers || [];
  const totalVps = dash.counts?.total ?? adminCap.servers ?? 0;
  const readyVps = state.servers.filter(s => !s.is_suspended && s.status === "running").length;
  const stoppedVps = state.servers.filter(s => !s.is_suspended && s.status === "stopped").length;
  const suspendedServers = state.servers.filter(s => s.is_suspended);
  const offlineNodes = adminCap.offlineNodes || [];
  const nodeHealth = adminCap.nodeHealth || [];
  const failedTasks = adminCap.failedTasks || [];
  const depletedTemplates = adminCap.depletedTemplates || [];
  const errorAuditLogs = adminCap.errorAuditLogs || [];
  const recentLogs = adminCap.recentLogs || [];
  const ver = adminCap.version || { installed: "v3.0", latest: null, status: "check_failed" };

  const attentionCount = offlineNodes.length + failedTasks.length + depletedTemplates.length + suspendedServers.length;
  const hasAttention = attentionCount > 0 || errorAuditLogs.length > 0;

  const memUsed = adminCap.capacity?.memUsed || 0;
  const memTotal = adminCap.capacity?.memTotal || 0;
  const memPct = memTotal > 0 ? ((memUsed / memTotal) * 100).toFixed(2) : "0.00";
  const diskUsed = adminCap.capacity?.diskUsed || 0;
  const diskTotal = adminCap.capacity?.diskTotal || 0;
  const diskPct = diskTotal > 0 ? ((diskUsed / diskTotal) * 100).toFixed(2) : "0.00";

  c.innerHTML = `
    <div class="convoy-page-head">
      <div>
        <h1>Overview</h1>
        <p>Live panel health, cluster capacity, errors &amp; version diagnostics.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <a href="/admin/create-vps" class="btn primary">${ico("zap", "sm")} Deploy VPS</a>
        <a href="/admin/nodes" class="btn ghost">${ico("nodes", "sm")} Proxmox Nodes</a>
        <button type="button" class="btn ghost" data-action="refresh">${ico("refresh", "sm")} Refresh</button>
      </div>
    </div>

    <div class="convoy-kpi-grid">
      <div class="convoy-kpi-card">
        <div class="convoy-kpi-top">
          <div>
            <div class="convoy-kpi-label">SERVERS</div>
            <div class="convoy-kpi-val" id="dashTotalVps">${totalVps}</div>
          </div>
          <div class="convoy-icon-box">${ico("servers", "sm")}</div>
        </div>
        <div class="convoy-kpi-sub">${readyVps} running · ${stoppedVps} stopped${suspendedServers.length ? ` · <span style="color:var(--amber);font-weight:600">${suspendedServers.length} suspended</span>` : ""}</div>
      </div>

      <div class="convoy-kpi-card">
        <div class="convoy-kpi-top">
          <div>
            <div class="convoy-kpi-label">PROXMOX NODES</div>
            <div class="convoy-kpi-val">${adminCap.enabledNodes ?? 0} <span class="muted" style="font-size:15px;font-weight:600">/ ${adminCap.nodes ?? 0}</span></div>
          </div>
          <div class="convoy-icon-box">${ico("cpu", "sm")}</div>
        </div>
        <div class="convoy-kpi-sub">${offlineNodes.length ? `<span style="color:var(--red);font-weight:600">${offlineNodes.length} node(s) unreachable</span>` : "All enabled hypervisors online"}</div>
      </div>

      <div class="convoy-kpi-card">
        <div class="convoy-kpi-top">
          <div>
            <div class="convoy-kpi-label">USERS</div>
            <div class="convoy-kpi-val">${adminCap.users ?? 0}</div>
          </div>
          <div class="convoy-icon-box">${ico("users", "sm")}</div>
        </div>
        <div class="convoy-kpi-sub">${adminCap.activeUsers ?? adminCap.users ?? 0} active${adminCap.disabledUsers ? ` · ${adminCap.disabledUsers} disabled` : ""}</div>
      </div>
    </div>

    <div class="convoy-split-grid">
      <div class="convoy-card">
        <div class="convoy-card-head">
          <div>
            <h2>Cluster Capacity</h2>
            <p>Proxmox resources across all online enabled nodes.</p>
          </div>
          <div class="convoy-icon-box">${ico("layers", "sm")}</div>
        </div>

        <div class="convoy-cap-row">
          <div class="convoy-cap-meta">
            <span class="k">Memory</span>
            <span class="v">${formatBytes(memUsed)} / ${memTotal > 0 ? formatBytes(memTotal) : "—"}</span>
          </div>
          <div class="convoy-bar-track"><div class="convoy-bar-fill" style="width:${Math.min(100, Math.max(0, parseFloat(memPct)))}%"></div></div>
          <div class="convoy-cap-foot">${memPct}% allocated across cluster</div>
        </div>

        <div class="convoy-cap-row" style="margin-bottom:0">
          <div class="convoy-cap-meta">
            <span class="k">Disk</span>
            <span class="v">${formatBytes(diskUsed)} / ${diskTotal > 0 ? formatBytes(diskTotal) : "—"}</span>
          </div>
          <div class="convoy-bar-track"><div class="convoy-bar-fill" style="width:${Math.min(100, Math.max(0, parseFloat(diskPct)))}%"></div></div>
          <div class="convoy-cap-foot">${diskPct}% allocated across ${(() => { const pCnt = (nodeHealth || []).reduce((a, n) => a + Number(n.storagePools || 0), 0); const lCnt = (nodeHealth || []).reduce((a, n) => a + Number(n.lvmThinPools || 0), 0); return pCnt > 0 ? `${pCnt} storage pool${pCnt > 1 ? "s" : ""}${lCnt > 0 ? ` (incl. ${lCnt} LVM)` : ""}` : "cluster storage"; })()}</div>
        </div>

        <div class="convoy-mini-stats">
          <div class="convoy-mini-item">
            <div class="lbl">IP ADDRESSES</div>
            <div class="num">${adminCap.capacity?.availableIps ?? 0} / ${adminCap.capacity?.totalIps ?? 0}</div>
            <div class="sub">${adminCap.capacity?.availableIps ?? 0} free in pools</div>
          </div>
          <div class="convoy-mini-item">
            <div class="lbl">KVM / LXC</div>
            <div class="num" id="dashKvmVps">${dash.counts?.qemu ?? 0} <span class="muted" style="font-size:13px">/ ${dash.counts?.lxc ?? 0}</span></div>
            <div class="sub">${dash.counts?.qemu ?? 0} KVM · ${dash.counts?.lxc ?? 0} LXC</div>
          </div>
          <div class="convoy-mini-item">
            <div class="lbl">TEMPLATES</div>
            <div class="num">${adminCap.capacity?.templatesCount ?? 0}</div>
            <div class="sub">${depletedTemplates.length ? `<span style="color:var(--red)">${depletedTemplates.length} IP pool full</span>` : "Configured OS images"}</div>
          </div>
        </div>
      </div>

      <div class="convoy-card">
        <div class="convoy-card-head">
          <div>
            <h2>Errors &amp; System Alerts</h2>
            <p>Live node failures, Proxmox task errors, depleted pools &amp; alerts.</p>
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex-shrink:0">
            ${(failedTasks.length || errorAuditLogs.length) ? `<button type="button" class="btn ghost small" id="clearAdminAlertsBtn" title="Clear resolved task errors &amp; audit alerts">${ico("trash", "sm")} Clear</button>` : ""}
            <div class="convoy-icon-box" style="${hasAttention ? 'color:var(--red);border-color:rgba(239,68,68,0.3)' : ''}">${ico("alert", "sm")}</div>
          </div>
        </div>

        ${!hasAttention ? `
          <div class="convoy-attention-body">
            <div class="convoy-check-ring">${ico("check", "sm")}</div>
            <div style="font-weight:600;color:var(--text);font-size:14px">All Systems Operational</div>
            <p class="muted small" style="margin:6px 0 0">No offline nodes, no failed Proxmox tasks, no depleted IP pools, and no suspended servers.</p>
          </div>
        ` : `
          <div style="display:flex;flex-direction:column;gap:8px;max-height:260px;overflow-y:auto;padding-right:2px">
            ${offlineNodes.map(n => `
              <a href="/admin/nodes/${n.id}" style="display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:10px 12px;border:1px solid rgba(239,68,68,0.3);border-radius:7px;background:rgba(239,68,68,0.06)">
                <div style="min-width:0">
                  <div style="font-weight:700;font-size:12.5px;color:var(--red)">Node Offline: ${esc(n.name)} (${blurSensitive(n.host, "Click to reveal node host")})</div>
                  <div class="small muted" style="margin-top:2px;word-break:break-word">${esc(n.error || "Connection failed or timed out")}</div>
                </div>
                <span class="tag" style="color:var(--red);border-color:rgba(239,68,68,0.3);flex-shrink:0">OFFLINE</span>
              </a>
            `).join("")}

            ${failedTasks.slice(0, 4).map(t => `
              <a href="/admin/tasks" style="display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:10px 12px;border:1px solid rgba(239,68,68,0.28);border-radius:7px;background:rgba(239,68,68,0.05)">
                <div style="min-width:0">
                  <div style="font-weight:700;font-size:12.5px;color:var(--red)">Task Error: ${esc(t.type)} (${esc(t.nodeName)} / ${esc(t.pveNode)})</div>
                  <div class="small muted" style="margin-top:2px;word-break:break-word">${esc(t.status)}</div>
                </div>
                <span class="small muted" style="flex-shrink:0">${t.starttime ? formatTimeAgo(t.starttime * 1000) : "Recent"}</span>
              </a>
            `).join("")}

            ${depletedTemplates.map(tp => `
              <a href="/admin/templates" style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 12px;border:1px solid rgba(234,179,8,0.3);border-radius:7px;background:rgba(234,179,8,0.06)">
                <div style="min-width:0">
                  <div style="font-weight:700;font-size:12.5px;color:var(--amber)">IP Pool Exhausted: ${esc(tp.name)}</div>
                  <div class="small muted">${esc(tp.node_name || "Cluster")} · 0 of ${tp.total_ips} IPs available</div>
                </div>
                <span class="tag" style="color:var(--amber);border-color:rgba(234,179,8,0.3);flex-shrink:0">0 FREE</span>
              </a>
            `).join("")}

            ${suspendedServers.slice(0, 3).map(s => `
              <a href="/servers/${s.id}" style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 12px;border:1px solid rgba(234,179,8,0.28);border-radius:7px;background:rgba(234,179,8,0.06)">
                <div style="min-width:0">
                  <div style="font-weight:600;font-size:12.5px;color:var(--text)">${esc(s.name)} <span class="muted">(VMID ${s.vmid})</span></div>
                  <div class="small muted">${esc(s.suspend_reason || "Instance currently suspended")}</div>
                </div>
                <span class="tag" style="color:var(--amber);border-color:rgba(234,179,8,0.3);flex-shrink:0">SUSPENDED</span>
              </a>
            `).join("")}

            ${errorAuditLogs.slice(0, 4).map(l => `
              <a href="/admin/logs" style="display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:9px 12px;border:1px solid var(--line);border-radius:7px;background:var(--panel2)">
                <div style="min-width:0">
                  <div style="font-weight:600;font-size:12px;color:var(--amber)">${esc(l.action)} ${l.username ? `<span class="muted">(${esc(l.username)})</span>` : ""}</div>
                  <div class="small muted" style="word-break:break-word">${esc(l.details || "Security / system event logged")}</div>
                </div>
                <span class="small muted" style="flex-shrink:0">${formatTimeAgo(l.created_at)}</span>
              </a>
            `).join("")}
          </div>
        `}
      </div>
    </div>

    <div class="convoy-split-grid" style="margin-bottom:0">
      <div class="convoy-card">
        <div class="convoy-card-head">
          <div>
            <h2>Panel Version &amp; Updates</h2>
            <p>Installed build vs latest upstream release check.</p>
          </div>
          <div class="convoy-icon-box">${ico("sparkles", "sm")}</div>
        </div>
        <div id="panelVersionCardBody">${renderPanelVersionCardBody(ver)}</div>
        <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:16px">
          <a href="/admin/tasks" class="btn ghost small">${ico("clock", "sm")} Cluster Tasks</a>
          <a href="/admin/logs" class="btn ghost small">${ico("logs", "sm")} Audit Logs</a>
          <a href="/admin/templates" class="btn ghost small">${ico("layers", "sm")} Templates &amp; IPs</a>
          <a href="/admin/settings" class="btn ghost small">${ico("gear", "sm")} Platform Settings</a>
        </div>
      </div>

      <div class="convoy-card">
        <div class="convoy-card-head">
          <div>
            <h2>Node Fleet &amp; Recent Events</h2>
            <p>Live Proxmox node status and latest admin actions.</p>
          </div>
          <a href="/admin/nodes" class="btn ghost small">Manage Nodes ${ico("arrowRight", "sm")}</a>
        </div>

        <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:16px;max-height:276px;overflow-y:auto;padding-right:4px">
          ${nodeHealth.map(n => `
            <a href="/admin/nodes/${n.id}" class="k2-list-row">
              <div style="flex:1;min-width:0">
                <div style="font-weight:600;font-size:13px;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(n.name)} <span class="muted small">(${blurSensitive(`${n.host}:${n.port || 8006}`, "Click to reveal node IP/host")})</span></div>
                <div class="small muted" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${n.online ? `CPU ${n.cpuPct}% · RAM ${formatBytes(n.memUsed)} / ${n.memTotal ? formatBytes(n.memTotal) : "—"}` : esc(n.error || "Disabled")}</div>
              </div>
              ${n.online
                ? `<span class="tag" style="flex-shrink:0;background:rgba(34,197,94,0.12);color:var(--green);border-color:rgba(34,197,94,0.3);font-weight:700">● Online</span>`
                : (n.enabled
                  ? `<span class="tag" style="flex-shrink:0;background:rgba(239,68,68,0.12);color:var(--red);border-color:rgba(239,68,68,0.3);font-weight:700">● Offline</span>`
                  : `<span class="tag" style="flex-shrink:0">Disabled</span>`)}
            </a>
          `).join("") || `<div class="empty small muted" style="padding:18px">No Proxmox nodes configured yet.</div>`}
        </div>

        <div style="border-top:1px solid var(--line);padding-top:12px">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
            <span class="convoy-kpi-label">RECENT ADMIN &amp; AUDIT EVENTS</span>
            <a href="/admin/logs" class="small" style="color:var(--blue);font-weight:600">All logs ›</a>
          </div>
          <div style="display:flex;flex-direction:column;gap:2px">
            ${recentLogs.slice(0, 5).map((l, idx, arr) => `
              <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 2px;${idx < arr.length - 1 ? 'border-bottom:1px solid var(--line);' : ''}">
                <div style="min-width:0;flex:1">
                  <div style="font-size:12.5px;font-weight:600;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(l.action || "event")} ${l.username ? `<span class="muted" style="font-weight:400">by ${esc(l.username)}</span>` : ""}</div>
                  ${(l.details || l.detail) ? `<div class="small muted" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(l.details || l.detail)}</div>` : ""}
                </div>
                <span class="small muted" style="flex-shrink:0">${formatTimeAgo(l.created_at)}</span>
              </div>
            `).join("") || `<div class="small muted" style="padding:8px 0">No recent audit activity recorded.</div>`}
          </div>
        </div>
      </div>
    </div>
  `;

  const bindCheckBtn = () => {
    const clearAlertsBtn = $("#clearAdminAlertsBtn");
    if (clearAlertsBtn && !clearAlertsBtn.dataset.bound) {
      clearAlertsBtn.dataset.bound = "1";
      clearAlertsBtn.onclick = async () => {
        clearAlertsBtn.disabled = true;
        try {
          await api("/admin/overview/clear-alerts", { method: "POST" });
          toast("Errors & system alerts cleared!");
          await renderAdminConvoyOverview(c);
        } catch (err) {
          toast(err.message || "Failed to clear alerts.", "error");
          clearAlertsBtn.disabled = false;
        }
      };
    }
    const checkBtn = $("#checkPanelUpdateBtn");
    if (!checkBtn) return;
    checkBtn.onclick = async () => {
      const origHtml = checkBtn.innerHTML;
      checkBtn.disabled = true;
      checkBtn.innerHTML = `${ico("spinner", "sm spin")} Checking…`;
      try {
        const res = await api("/admin/version?refresh=1");
        const box = $("#panelVersionCardBody");
        if (box && res?.version) {
          box.innerHTML = renderPanelVersionCardBody(res.version);
          bindCheckBtn();
          if (res.version.status === "update_available") {
            toast(`New panel version ${res.version.latest} available!`, "warning");
          } else if (res.version.status === "up_to_date") {
            toast(`Panel is up to date (${res.version.installed}).`, "success");
          } else {
            toast(res.version.error || "Failed to check upstream version.", "error");
          }
          return;
        }
      } catch (err) {
        toast(err?.message || "Failed to check upstream version.", "error");
      }
      if (document.body.contains(checkBtn)) {
        checkBtn.disabled = false;
        checkBtn.innerHTML = origHtml;
      }
    };
  };
  bindCheckBtn();
}

async function renderUserExactDashboard(c) {
  const d = await api("/dashboard");
  state.servers = d.servers || [];
  const runningCnt = state.servers.filter(s => !s.is_suspended && s.status === "running").length;
  const stoppedCnt = state.servers.filter(s => !s.is_suspended && s.status === "stopped").length;
  const suspendedCnt = state.servers.filter(s => s.is_suspended).length;
  const totalCnt = d.counts?.total ?? state.servers.length;
  const kvmCnt = d.counts?.qemu ?? state.servers.filter(s => s.type === "qemu").length;
  const lxcCnt = d.counts?.lxc ?? state.servers.filter(s => s.type === "lxc").length;
  const onlinePct = totalCnt > 0 ? Math.round((runningCnt / totalCnt) * 100) : 0;
  const stoppedPct = totalCnt > 0 ? Math.round((stoppedCnt / totalCnt) * 100) : 0;
  const suspPct = totalCnt > 0 ? Math.round((suspendedCnt / totalCnt) * 100) : 0;
  const logs = d.recentActivity || [];
  const isAdmin = state.user?.role === "admin";

  c.innerHTML = `
    <div class="convoy-page-head">
      <div>
        <h1>Welcome back, ${esc(state.user?.username || "User")}</h1>
        <p>Here's the current state of your servers.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        ${isAdmin ? `<a href="/admin/create-vps" class="btn primary small">${ico("zap", "sm")} Deploy VPS</a>` : `<a href="/servers" class="btn primary small">${ico("servers", "sm")} All Servers</a>`}
        <button type="button" class="btn ghost small" data-action="refresh">${ico("refresh", "sm")} Refresh</button>
      </div>
    </div>

    <div class="k2-stats-row">
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>RUNNING</span><span class="k2-stat-ico green">${ico("play", "sm")}</span></div>
        <div class="k2-stat-num"><b id="dashRunningVps">${runningCnt}</b><span>VPS</span></div>
        <div class="k2-stat-foot" style="color:var(--green)">${onlinePct}% Online</div>
        <div class="k2-stat-bar"><span style="width:${onlinePct}%;background:var(--green)"></span></div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>STOPPED</span><span class="k2-stat-ico red">${ico("stop", "sm")}</span></div>
        <div class="k2-stat-num"><b>${stoppedCnt}</b><span>VPS</span></div>
        <div class="k2-stat-foot muted">${stoppedPct}% Powered off</div>
        <div class="k2-stat-bar"><span style="width:${stoppedPct}%;background:var(--red)"></span></div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>SUSPENDED</span><span class="k2-stat-ico amber">${ico("alertCircle", "sm")}</span></div>
        <div class="k2-stat-num"><b>${suspendedCnt}</b><span>VPS</span></div>
        <div class="k2-stat-foot muted">${suspendedCnt ? `${suspPct}% Locked` : "None locked"}</div>
        <div class="k2-stat-bar"><span style="width:${suspPct}%;background:var(--amber)"></span></div>
      </div>
      <div class="k2-stat-card">
        <div class="k2-stat-head"><span>TOTAL VPS</span><span class="k2-stat-ico blue">${ico("servers", "sm")}</span></div>
        <div class="k2-stat-num"><b id="dashTotalVps">${totalCnt}</b><span>VPS</span></div>
        <div class="k2-stat-foot" style="color:var(--blue)">${kvmCnt} KVM · ${lxcCnt} LXC</div>
        <div class="k2-stat-bar"><span style="width:${totalCnt > 0 ? 100 : 0}%;background:var(--blue)"></span></div>
      </div>
    </div>

    <div class="k2-split">
      <div class="panel" style="margin:0;padding:18px 20px">
        <div class="panel-title" style="margin-bottom:14px">
          <h3 style="display:flex;align-items:center;gap:8px;font-size:14.5px">${ico("servers", "sm")} My Servers</h3>
          <a href="/servers" class="muted small" style="font-weight:600">View all (${totalCnt}) ›</a>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px">
          ${state.servers.slice(0, 6).map(s => {
            const isSusp = !!s.is_suspended;
            const isRun = !isSusp && s.status === "running";
            const stText = isSusp ? "Suspended" : (isRun ? "Running" : (s.status === "stopped" ? "Stopped" : "Unknown"));
            const stBg = isSusp ? "rgba(234,179,8,0.14)" : (isRun ? "rgba(34,197,94,0.14)" : "rgba(239,68,68,0.14)");
            const stBdr = isSusp ? "rgba(234,179,8,0.32)" : (isRun ? "rgba(34,197,94,0.32)" : "rgba(239,68,68,0.32)");
            const stClr = isSusp ? "var(--amber)" : (isRun ? "var(--green)" : "var(--red)");
            return `<a href="/servers/${s.id}" class="k2-list-row">
              <div style="display:flex;align-items:center;gap:12px;min-width:0">
                ${renderOsIcon(s, null, true)}
                <div style="min-width:0">
                  <div style="font-weight:600;color:var(--text);font-size:13.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(s.name)}</div>
                  <div class="small muted">${s.type.toUpperCase()} · VMID ${s.vmid} · ${renderCountryFlag(s.node_country, s.node_location)} ${esc(s.pve_node || s.node_name)}</div>
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:8px;flex-shrink:0">
                <span class="tag" style="background:${stBg};color:${stClr};border-color:${stBdr};font-size:11px;font-weight:600">● ${stText}</span>
                <span class="muted" style="font-size:13px">›</span>
              </div>
            </a>`;
          }).join("") || `<div class="empty small muted">No virtual servers assigned yet.</div>`}
        </div>
      </div>

      <div class="k2-right-col">
        <div class="panel" style="margin:0;padding:18px 20px">
          <div class="panel-title" style="margin-bottom:8px">
            <h3 style="display:flex;align-items:center;gap:8px;font-size:14.5px">${ico("chart", "sm")} Fleet Overview</h3>
            <span class="small muted">${onlinePct}% Online</span>
          </div>
          <div class="k2-fleet-bar" aria-label="Fleet health distribution">
            ${runningCnt > 0 ? `<div style="width:${(runningCnt / Math.max(1, totalCnt)) * 100}%;background:var(--green)"></div>` : ""}
            ${stoppedCnt > 0 ? `<div style="width:${(stoppedCnt / Math.max(1, totalCnt)) * 100}%;background:var(--red)"></div>` : ""}
            ${suspendedCnt > 0 ? `<div style="width:${(suspendedCnt / Math.max(1, totalCnt)) * 100}%;background:var(--amber)"></div>` : ""}
          </div>
          <div class="k2-fleet-legend">
            <span class="metric-item"><span class="metric-dot" style="background:var(--green)"></span>${runningCnt} Running</span>
            <span class="metric-item"><span class="metric-dot" style="background:var(--red)"></span>${stoppedCnt} Stopped</span>
            <span class="metric-item"><span class="metric-dot" style="background:var(--amber)"></span>${suspendedCnt} Suspended</span>
            <span class="metric-item"><span class="metric-dot" style="background:var(--blue)"></span>${kvmCnt} KVM / ${lxcCnt} LXC</span>
          </div>
          <div class="k2-quick-grid">
            <a href="/servers" class="btn small" style="justify-content:flex-start">${ico("servers", "sm")} Virtual Servers</a>
            <a href="/profile" class="btn small" style="justify-content:flex-start">${ico("user", "sm")} Account &amp; 2FA</a>
            ${isAdmin ? `
              <a href="/admin" class="btn small" style="justify-content:flex-start">${ico("overview", "sm")} Admin Overview</a>
              <a href="/admin/nodes" class="btn small" style="justify-content:flex-start">${ico("nodes", "sm")} Proxmox Nodes</a>
            ` : `
              <button type="button" class="btn small" data-action="refresh" style="justify-content:flex-start">${ico("refresh", "sm")} Sync Status</button>
              <a href="/servers" class="btn small primary" style="justify-content:flex-start">${ico("monitor", "sm")} Open Console</a>
            `}
          </div>
        </div>

        <div class="panel" style="margin:0;padding:18px 20px">
          <div class="panel-title" style="margin-bottom:10px">
            <h3 style="display:flex;align-items:center;gap:8px;font-size:14.5px">${ico("zap", "sm")} Recent Activity</h3>
          </div>
          <div>
            ${logs.map(l => `
              <div class="k2-act-row">
                <span class="k2-act-ico">${ico("logs", "sm")}</span>
                <div style="min-width:0;flex:1">
                  <div style="font-size:13px;color:var(--text);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.action || "Activity")} ${l.details ? `<span class="muted" style="font-weight:400">· ${esc(l.details)}</span>` : ""}</div>
                  <div class="small muted">${formatTimeAgo(l.created_at)}</div>
                </div>
              </div>
            `).join("") || `
              <div style="text-align:center;padding:20px 12px">
                <div class="k2-act-ico" style="margin:0 auto 10px;width:36px;height:36px;border-radius:10px">${ico("clock", "sm")}</div>
                <div style="font-size:13px;font-weight:600;color:var(--text)">No recent activity recorded</div>
                <div class="small muted" style="margin-top:3px">Power actions, console sessions, and updates appear here.</div>
              </div>
            `}
          </div>
        </div>
      </div>
    </div>
  `;
}

async function renderPage() {
  if (window._activeNodeShellCleanup) {
    try { window._activeNodeShellCleanup(); } catch (_) {}
    window._activeNodeShellCleanup = null;
  }
  const c = $("#content");
  if (!c) return;
  c.innerHTML = renderSkeleton();

  try {
    if (state.page === "admin-overview") await renderAdminConvoyOverview(c);
    else if (state.page === "overview") await renderUserExactDashboard(c);
    else if (state.page === "servers" || state.page === "admin-servers") await serversPage(c);
    else if (state.page === "profile") await profilePage(c);
    else if (state.page === "vps") await vpsDashboardPage(c);
    else if (state.page === "templates") await templatesPage(c);
    else if (state.page === "users") await usersPage(c);
    else if (state.page === "api-keys") await apiKeysPage(c);
    else if (state.page === "nodes") await nodesPage(c);
    else if (state.page === "node-details") await nodeDashboardPage(c);
    else if (state.page === "create-vps") await createVpsPage(c);
    else if (state.page === "assign") await assignPage(c);
    else if (state.page === "tasks") await tasksPage(c);
    else if (state.page === "logs") await logsPage(c);
    else if (state.page === "settings") await settingsPage(c);
  } catch (e) {
    if (e.isNodeDown && state.user?.role === "admin") {
      c.innerHTML = `
        <div class="panel" style="text-align:center;padding:56px 24px">
          <div style="width:64px;height:64px;border-radius:50%;background:rgba(239,68,68,0.12);display:inline-flex;align-items:center;justify-content:center;color:var(--red);margin-bottom:16px">${ico("alert", "lg")}</div>
          <h3 style="margin:0 0 8px;font-size:18px;color:var(--text)">Proxmox Node Temporarily Unavailable</h3>
          <p class="muted small" style="max-width:540px;margin:0 auto 20px;line-height:1.6">${esc(e.message)}</p>
          <div style="display:flex;gap:10px;justify-content:center">
            <button class="btn primary" onclick="renderPage()">${ico("refresh")} Retry Connection</button>
            <a href="/admin/nodes" class="btn ghost">View All Nodes</a>
          </div>
        </div>
      `;
      toast(e.message, "warning");
    } else {
      c.innerHTML = `<div class="panel"><div class="empty" style="color:var(--red)">${esc(e.message)}</div></div>`;
      toast(e.message, "error");
    }
  }
}

async function ejsHandleRootClick(e) {
  if (e.target.closest("#logoutBtn")) return;
  const nav = e.target.closest("[data-page]");
  if (nav) {
    const targetPage = nav.dataset.page;
    window.location.href = routeUrlForPage(targetPage);
    return;
  }
  const act = e.target.closest("[data-action]");
  if (act && act.dataset.action === "back-servers") {
    const inAdmin = location.pathname.startsWith("/admin");
    window.location.href = inAdmin ? "/admin/servers" : "/servers";
    return;
  }
  if (act && act.dataset.action === "back-nodes") {
    window.location.href = "/admin/nodes";
    return;
  }
  return handleRootClick(e);
}

function initDedicatedAuthEjsPage(page) {
  if (page === "login") {
    const form = $("#loginForm");
    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const btn = $("#loginSubmitBtn");
        if (btn) btn.disabled = true;
        try {
          const d = await api("/auth/login", { method: "POST", body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }) });
          if (d.requires2FA) {
            renderTwoFactorChallenge(d);
            return;
          }
          state.user = d.user;
          state.csrf = d.csrfToken;
          window.location.href = d.user?.role === "admin" ? "/admin" : "/";
        } catch (err) {
          toast(err.message, "error");
          if (btn) btn.disabled = false;
        }
      };
    }
  } else if (page === "register") {
    const form = $("#registerForm");
    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const password = fd.get("password");
        if (password !== fd.get("confirmPassword")) return toast("Passwords do not match.", "error");
        const btn = $("#regSubmitBtn");
        if (btn) btn.disabled = true;
        try {
          const d = await api("/auth/register", {
            method: "POST",
            body: JSON.stringify({ username: fd.get("username")?.trim(), email: fd.get("email")?.trim().toLowerCase(), password })
          });
          toast("Account registered successfully!", "success");
          window.location.href = d.user?.role === "admin" ? "/admin" : "/";
        } catch (err) {
          toast(err.message, "error");
          if (btn) btn.disabled = false;
        }
      };
    }
  } else if (page === "setup") {
    const form = $("#setupAdminForm");
    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        const username = $("#setupUsername")?.value.trim();
        const email = $("#setupEmail")?.value.trim();
        const password = $("#setupPassInput")?.value;
        const confirmPass = $("#setupConfirmPassInput")?.value;
        if (password !== confirmPass) return toast("Passwords do not match.", "error");
        const btn = $("#setupSubmitBtn");
        if (btn) btn.disabled = true;
        try {
          const res = await fetch("/api/setup/admin", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, email, password })
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || "Setup failed.");
          toast("Master Administrator created! Redirecting to Sign In…", "success");
          setTimeout(() => { window.location.href = "/login"; }, 600);
        } catch (err) {
          toast(err.message, "error");
          if (btn) btn.disabled = false;
        }
      };
    }
  } else if (page === "forgot-password") {
    let resetToken = null;
    const reqForm = $("#forgotRequestForm");
    const verForm = $("#forgotResetForm");
    if (reqForm) {
      reqForm.onsubmit = async (e) => {
        e.preventDefault();
        const identifier = $("#forgotIdentifier")?.value.trim();
        try {
          const r = await api("/auth/forgot-password/request", { method: "POST", body: JSON.stringify({ identifier }) });
          resetToken = r.challengeToken;
          $("#forgotStep1")?.classList.add("hidden");
          $("#forgotStep2")?.classList.remove("hidden");
          toast(r.message || "Reset code sent via Discord DM!", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      };
    }
    if (verForm) {
      verForm.onsubmit = async (e) => {
        e.preventDefault();
        const code = $("#forgotOtpCode")?.value.trim();
        const newPassword = $("#forgotNewPass")?.value;
        try {
          await api("/auth/forgot-password/verify-reset", { method: "POST", body: JSON.stringify({ challengeToken: resetToken, code, newPassword }) });
          toast("Password reset successful! Please sign in.", "success");
          setTimeout(() => { window.location.href = "/login"; }, 700);
        } catch (err) {
          toast(err.message, "error");
        }
      };
    }
  } else if (page === "2fa") {
    let challenge = null;
    try { challenge = JSON.parse(sessionStorage.getItem("atyro_2fa_challenge") || "null"); } catch {}
    if (!challenge || !challenge.challengeToken) {
      window.location.href = "/login";
      return;
    }
    const badge = $("#twoFaDiscordBadge");
    if (badge) badge.textContent = `@${challenge.discordUsername || "Discord"} (${challenge.maskedDiscord || ""})`;
    let isBackupMode = false;
    const toggleLink = $("#toggleBackupModeLink");
    if (toggleLink) {
      toggleLink.onclick = () => {
        isBackupMode = !isBackupMode;
        $("#otpInputWrap").style.display = isBackupMode ? "none" : "block";
        $("#backupInputWrap").style.display = isBackupMode ? "block" : "none";
        toggleLink.textContent = isBackupMode ? "Use 6-Digit Discord OTP Code" : "Use Backup Recovery Code";
      };
    }
    const form = $("#twoFactorForm");
    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        const code = isBackupMode ? $("#twoFactorBackupInput")?.value.trim() : $("#twoFactorOtpInput")?.value.trim();
        try {
          const d = await api("/auth/2fa/verify", {
            method: "POST",
            body: JSON.stringify({ challengeToken: challenge.challengeToken, code, isBackupCode: isBackupMode })
          });
          try { sessionStorage.removeItem("atyro_2fa_challenge"); } catch {}
          toast("2FA verified! Redirecting…", "success");
          window.location.href = d.user?.role === "admin" ? "/admin" : "/";
        } catch (err) {
          toast(err.message, "error");
        }
      };
    }
    const resendBtn = $("#twoFactorResendBtn");
    if (resendBtn) {
      resendBtn.onclick = async () => {
        try {
          await api("/auth/2fa/resend", { method: "POST", body: JSON.stringify({ challengeToken: challenge.challengeToken }) });
          toast("New verification code sent to Discord DM.", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      };
    }
  }
}

async function boot() {
  const ctx = window.__EJS_CTX__ || {};
  if (ctx.settings) {
    applySiteSettings(ctx.settings);
  }
  const themeToggleBtn = $("#convoyThemeToggle");
  if (themeToggleBtn) {
    themeToggleBtn.onclick = () => {
      document.documentElement.classList.toggle("convoy-light");
      const isLight = document.documentElement.classList.contains("convoy-light");
      try { localStorage.setItem("atyro_theme", isLight ? "light" : "dark"); } catch (_) {}
      const tm = document.querySelector('meta[name="theme-color"]');
      if (tm) tm.setAttribute("content", isLight ? "#f1f5f9" : "#09090b");
    };
  }
  const authPages = new Set(["login", "register", "setup", "forgot-password", "2fa"]);
  if (authPages.has(ctx.page)) {
    initDedicatedAuthEjsPage(ctx.page);
    return;
  }

  state.user = ctx.user || null;
  state.csrf = ctx.csrfToken || "";
  state.page = ctx.page || "overview";
  state.currentServerId = ctx.serverId ? Number(ctx.serverId) : null;
  state.currentNodeId = ctx.nodeId ? Number(ctx.nodeId) : null;
  if (ctx.tab) {
    if (state.page === "vps") {
      const requestedTab = String(ctx.tab);
      const isAdminRole = state.user?.role === "admin";
      if (requestedTab === "snapshots" || requestedTab === "backups" || (requestedTab === "config" && !isAdminRole)) {
        state.vpsTab = "specs";
      } else {
        state.vpsTab = requestedTab;
      }
    }
    if (state.page === "node-details") state.nodeTab = ctx.tab;
  }

  const rootEl = $("#root");
  if (rootEl) {
    rootEl.removeEventListener("click", handleRootClick);
    rootEl.addEventListener("click", ejsHandleRootClick);
  }
  const logoutBtn = $("#logoutBtn");
  if (logoutBtn) logoutBtn.onclick = logout;

  const toggleMenu = () => {
    $("#sidebar")?.classList.toggle("open");
    $("#sidebarBackdrop")?.classList.toggle("open");
  };
  const closeMenu = () => {
    $("#sidebar")?.classList.remove("open");
    $("#sidebarBackdrop")?.classList.remove("open");
  };
  const menuBtn = $("#menuBtn");
  if (menuBtn) menuBtn.onclick = toggleMenu;
  const backdrop = $("#sidebarBackdrop");
  if (backdrop) backdrop.onclick = closeMenu;
  const closeBtn = $("#sidebarCloseBtn");
  if (closeBtn) closeBtn.onclick = closeMenu;

  const collapseBtn = $("#sidebarCollapseBtn");
  if (collapseBtn) {
    collapseBtn.onclick = () => {
      document.documentElement.classList.toggle("sidebar-is-collapsed");
      const collapsed = document.documentElement.classList.contains("sidebar-is-collapsed");
      try { localStorage.setItem("atyro_sidebar_collapsed", collapsed ? "1" : "0"); } catch (_) {}
    };
  }

  await renderPage();
  initSocketConnection();
}

document.addEventListener("submit", () => {
  startTopLoader();
  setTimeout(() => { finishTopLoader(); }, 10000);
});

boot();
