import {
  CLASS_NAMES, TRAFFIC_METRICS, TRAFFIC_KEYS, CHART_WINDOW_MS, MAX_SAMPLE_GAP_MS,
  vectorInfo, state, ui, trafficHistory, baselineHistory, esc, fmtNum, fmtRatePps, toast, api, updateChrome, closeMobileNav,
} from "./core.js";

export function recordChartSample(history, time, values){
  history.push({time, values});
  while(history[0].time < time - CHART_WINDOW_MS) history.shift();
}

export function acceptSnapshot(snap){
  if(snap.status?.available === false){
    markSnapshotUnavailable(snap.status.daemon_error || "Daemon status could not be verified");
    return;
  }
  const attached = snap.status?.attached === true;
  const previous = state.traffic;
  const sample = attached ? snap.traffic ?? null : null;
  const now = Date.now();
  state.snapshotError = "";
  state.rates = null;
  if(!attached || (sample && ui.chartAttachment !== null && sample.attachment !== ui.chartAttachment)){
    trafficHistory.length = 0;
    baselineHistory.length = 0;
  }
  if(sample && previous && sample.attachment === previous.attachment){
    const seconds = Number(BigInt(sample.sample_ns) - BigInt(previous.sample_ns)) / 1e9;
    const delta = TRAFFIC_KEYS.map(key => BigInt(sample[key]) - BigInt(previous[key]));
    if(seconds > 0 && seconds <= MAX_SAMPLE_GAP_MS / 1000 && delta.every(value => value >= 0n))
      state.rates = Object.fromEntries(TRAFFIC_KEYS.map((key, i) => [key, Number(delta[i]) / seconds]));
  }
  ui.chartAttachment = attached ? sample?.attachment ?? ui.chartAttachment : null;
  if(attached){
    const previousModes = new Map(state.modes.map(mode => [mode.class, mode.mode_num]));
    for(const mode of snap.modes || []){
      if(Number.isInteger(previousModes.get(mode.class)) && mode.mode_num > previousModes.get(mode.class)){
        const attack = mode.mode_num === 2;
        toast(`${vectorInfo(mode.class).label}: ${attack ? "attack detected" : "suspect traffic"}`,
              attack ? "err" : "info", 6000);
      }
    }
    recordChartSample(trafficHistory, now, state.rates || {});
    const baselines = Object.fromEntries((snap.modes || []).filter(mode => mode.baseline_pps != null && mode.baseline_pps !== "")
      .map(mode => [mode.class, Number(mode.baseline_pps)]));
    recordChartSample(baselineHistory, now, baselines);
  }
  if(!snap.status?.running){
    state.diffCount = null;
    state.reviewFetchedAt = 0;
  }
  state.status = snap.status;
  if(snap.auth_role) state.authRole = snap.auth_role;
  if(snap.auth_user != null) state.authUser = snap.auth_user;
  state.modes = attached ? snap.modes || [] : [];
  state.traffic = sample;
  state.serviceProbe = snap.service_probe && snap.service_probe.available ? snap.service_probe : null;
  state.storage = snap.storage || null;
  if (!attached) state.lastTrafficSampleAt = 0;
  else if (sample && (!previous || sample.attachment !== previous.attachment || sample.sample_ns !== previous.sample_ns))
    state.lastTrafficSampleAt = now;
  state.blockedCount = snap.blocked_count ?? null;
  state.host = snap.host || state.host;
  updateChrome(state.status);
}

export function markSnapshotUnavailable(error){
  state.snapshotError = error || "The console could not refresh live status";
  state.status = null;
  state.diffCount = null;
  state.traffic = state.rates = null;
  state.serviceProbe = null;
  state.storage = null;
  state.modes = [];
  state.blockedCount = null;
  const now = Date.now();
  recordChartSample(trafficHistory, now, {});
  recordChartSample(baselineHistory, now, {});
  updateChrome(null);
}

export function buildTrafficChartSVG(samples, metrics, options){
  const {width, span, rightLabel, scaleLabel, empty, label, maxGap=Infinity} = options;
  const height = width < 440 ? 212 : 292;
  const left = 56, right = width - 12, top = 30, bottom = height - 28;
  const plotW = right - left, plotH = bottom - top;
  const end = samples.at(-1)?.time ?? 0;
  let max = 0;
  for(const {values} of samples){
    for(const key of Object.keys(metrics)){
      if(Number.isFinite(values[key])) max = Math.max(max, values[key]);
    }
  }
  const targetStep = Math.max(1, max / 4);
  const magnitude = 10 ** Math.floor(Math.log10(targetStep));
  const step = [1, 2, 2.5, 5, 10].find(value => value * magnitude >= targetStep) * magnitude;
  const yMax = step * 4;
  let grid = `<text class="chart-axis" x="${left}" y="14">${esc(scaleLabel)}</text>`;
  for(let i = 0; i <= 4; i++){
    const y = top + (plotH * i) / 4;
    grid += `<line class="chart-grid" x1="${left}" y1="${y}" x2="${right}" y2="${y}"/>
      <text class="chart-axis" x="${left - 8}" y="${y + 4}" text-anchor="end">${esc(fmtRatePps(yMax * (1 - i / 4), 1_000))}</text>`;
  }
  const offset = ms => {
    const seconds = ms / 1000;
    if(seconds % 3600 === 0) return `−${seconds / 3600}h`;
    if(seconds % 60 === 0) return `−${seconds / 60}m`;
    return seconds >= 120 ? `−${Math.floor(seconds / 60)}m ${seconds % 60}s` : `−${seconds}s`;
  };
  grid += `<text class="chart-axis" x="${left}" y="${height - 7}">${offset(span)}</text>
    <text class="chart-axis" x="${left + plotW / 2}" y="${height - 7}" text-anchor="middle">${offset(span / 2)}</text>
    <text class="chart-axis" x="${right}" y="${height - 7}" text-anchor="end">${esc(rightLabel)}</text>`;

  let paths = "";
  for(const [key, {color, dash}] of Object.entries(metrics)){
    let path = "";
    let segment = [];
    const points = [];
    for(const {time, values, breakBefore} of samples){
      if(breakBefore || !Number.isFinite(values[key]) || time - segment.at(-1)?.time > maxGap){
        if(segment.length === 1) points.push(segment[0]);
        segment = [];
      }
      if(!Number.isFinite(values[key])) continue;
      const x = (right - Math.min(span, end - time) / span * plotW).toFixed(1);
      const y = (bottom - values[key] / yMax * plotH).toFixed(1);
      path += ` ${segment.length ? "L" : "M"} ${x},${y}`;
      segment.push({time, x, y});
    }
    if(!path) continue;
    if(segment.length) points.push(segment.at(-1));
    paths += `<path class="chart-line" data-series="${esc(key)}" d="${path.trim()}" stroke="${color}" stroke-width="2"${dash ? ' stroke-dasharray="4 4"' : ""}/>`;
    for(const {x, y} of points)
      paths += `<circle cx="${x}" cy="${y}" r="2.5" fill="${color}"/>`;
  }
  if(!paths) return `<p class="chart-empty">${esc(empty)}</p>`;
  return `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${esc(label)}">${grid}${paths}</svg>`;
}

export function updateOverviewChart(){
  const chart = document.getElementById("dash-chart");
  if(!chart) return;
  const live = ui.focusedClass === "live";
  const info = vectorInfo(ui.focusedClass);
  const mode = state.modes.find(row => row.class === ui.focusedClass);
  document.getElementById("h-chart").textContent = live ? "Live XDP traffic" : `${info.label} detection baseline`;
  document.getElementById("chart-subtitle").textContent = live
    ? "Last 80 seconds"
    : "Estimated normal rate · last 80 seconds";
  const freshness = document.getElementById("chart-freshness");
  freshness.hidden = !live || !state.lastTrafficSampleAt;
  if (!freshness.hidden) {
    const lastSample = new Date(state.lastTrafficSampleAt).toLocaleTimeString();
    const stale = !state.traffic || Date.now() - state.lastTrafficSampleAt > MAX_SAMPLE_GAP_MS;
    freshness.textContent = `Last sample ${lastSample}${stale ? " · stale" : ""}`;
  }
  const policyLink = document.getElementById("chart-policy-link");
  policyLink.hidden = live || !CLASS_NAMES.includes(ui.focusedClass);
  policyLink.dataset.cls = ui.focusedClass;
  policyLink.textContent = `Configure ${info.label}`;
  document.getElementById("chart-legend").hidden = !live;
  const baseline = mode?.baseline_pps != null && mode.baseline_pps !== "" ? Number(mode.baseline_pps) : NaN;
  document.getElementById("chart-baseline-value").textContent = live || !state.status?.attached || state.snapshotError
    ? "" : Number.isFinite(baseline) ? `Current baseline ${fmtRatePps(baseline)} pps` : "Current baseline unavailable";
  const empty = state.snapshotError ? "Live telemetry unavailable" :
    !state.status?.running ? "Waiting for the LAPIS daemon" :
    !state.status.attached ? "Attach interfaces to start monitoring" :
    !live ? "Waiting for a baseline sample" :
    state.traffic ? "Waiting for a second counter sample" : "Waiting for XDP counters";
  const samples = live ? trafficHistory : baselineHistory;
  chart.innerHTML = buildTrafficChartSVG(samples,
    live ? TRAFFIC_METRICS : {[ui.focusedClass]: {color:"var(--accent)"}}, {
      width: Math.max(240, chart.clientWidth),
      span: CHART_WINDOW_MS,
      scaleLabel: "Packets per second",
      rightLabel: "now",
      empty,
      label: live ? "Live XDP packets per second" : "Detection baseline packets per second",
      maxGap: MAX_SAMPLE_GAP_MS,
    });
}

/* Native <dialog> confirmation guardrail */

export const compactHistory = matchMedia("(max-width: 640px)");
compactHistory.addEventListener("change", () => {
  if(ui.currentPage === "history") ui.navTo?.("history", false);
});

export function buildGrafanaEmbedUrl(baseUrl, {range=ui.historyRange, kiosk=ui.historyKiosk}={}){
  const u = new URL(baseUrl);
  u.searchParams.set("from", `now-${range}`);
  u.searchParams.set("to", "now");
  u.searchParams.set("theme", document.documentElement.getAttribute("data-theme") || "dark");
  if(kiosk) u.searchParams.set("kiosk", "1");
  else u.searchParams.delete("kiosk");
  return u.toString();
}

export function updateHistoryFrame(forceReload=false){
  const url = document.body.dataset.grafanaUrl;
  const frame = document.getElementById("grafana-frame");
  const ext = document.getElementById("grafana-open-link");
  if(!url) return;
  if(ext) ext.href = buildGrafanaEmbedUrl(url, {kiosk:false});
  if(!frame) return;
  const nextSrc = buildGrafanaEmbedUrl(url);
  if(forceReload || frame.src !== nextSrc) frame.src = nextSrc;
}

export const HISTORY_METRICS = {
  pass: TRAFFIC_METRICS.pass,
  drop: TRAFFIC_METRICS.drop,
  tx: {label:"XDP transmit", color:"var(--warn)", dot:"sdot-warn"},
};

export function updateNativeHistoryChart(){
  const chart = document.getElementById("hist-chart");
  if(!chart || !ui.historyChartData) return;
  const {series, window_s: windowS} = ui.historyChartData;
  const samples = series.map(point => ({
    time:point.t_rel * 1000, values:point, breakBefore:point.break_before,
  }));
  // Offsets are relative to the latest record, which can be a detection window.
  if(samples.at(-1)?.time < 0) samples.push({time:0, values:{}});
  chart.innerHTML = buildTrafficChartSVG(samples, HISTORY_METRICS, {
    width: Math.max(240, chart.clientWidth),
    span: (windowS || 900) * 1000,
    scaleLabel: "Packets per verdict sample",
    rightLabel: "Latest record",
    empty: "No XDP verdicts in this range",
    label: "Historical XDP verdicts in packets per sample",
  });
}

window.addEventListener("resize", () => {
  if(ui.currentPage === "dashboard") updateOverviewChart();
  if(ui.currentPage === "history") updateNativeHistoryChart();
  if(innerWidth > 860) closeMobileNav();
});

export async function loadNativeHistory(gen, signal){
  const box = document.getElementById("hist-native-body");
  if(!box) return;
  const loadId = ++ui.historyLoadId;
  box.setAttribute("aria-busy", "true");
  const data = await api("GET", `/api/history?range=${encodeURIComponent(ui.historyRange)}`, null, signal);
  if(gen !== ui.navGen || loadId !== ui.historyLoadId || data.aborted) return;
  box.removeAttribute("aria-busy");
  if(!data.ok){
    box.innerHTML = `<div class="notice" role="alert">${esc(data.error || "Failed to read telemetry log")}</div>`;
    return;
  }
  if(!data.available){
    box.innerHTML = `<section class="card operator-guide">
      <div class="card-head"><h2 class="card-title">No telemetry log found</h2></div>
      <div class="card-body guide-body">
        <p>Start <code class="mono">lapis_run</code> with a JSONL telemetry log (or pass <code class="mono">--telemetry-log /path/to/lapis.jsonl</code> to the WebUI) to view historical traffic and attack timelines directly here.</p>
      </div>
    </section>`;
    return;
  }
  const s = data.summary || {};
  const hasVerdicts = s.epochs > 0;
  const hasWindows = data.vectors?.length > 0;
  const dropPct = s.total_rx > 0 ? `${(s.total_drop / s.total_rx * 100).toFixed(1)}% of recorded packets` : "No packets recorded";
  const count = value => hasVerdicts ? fmtNum(value) : "—";
  const vecRows = (data.vectors || []).map(v => {
    const vi = vectorInfo(v.class);
    const dot = v.max_mode === 2 ? "sdot-neg" : v.max_mode === 1 ? "sdot-warn" : "sdot-pos";
    const lbl = v.max_mode === 2 ? "Attack" : v.max_mode === 1 ? "Suspect" : "Normal";
    return `<tr>
      <td class="proto-name hist-head-cell">${esc(vi.label)}</td>
      <td class="mono muted" data-label="Layer">${esc(vi.layer)}</td>
      <td data-label="Highest state"><span class="status-inline ${v.max_mode === 2 ? "c-neg" : v.max_mode === 1 ? "c-warn" : ""}"><span class="sdot ${dot}"></span><span>${lbl}</span></span></td>
      <td class="num" data-label="Offered">${esc(fmtNum(v.offered || 0))}</td>
      <td class="num ${v.would_drop > 0 ? "c-neg" : "muted"}" data-label="Would drop">${esc(fmtNum(v.would_drop || 0))}</td>
      <td class="num ${v.attack_windows > 0 ? "c-neg" : "muted"}" data-label="Attack windows">${esc(fmtNum(v.attack_windows || 0))}</td>
      <td class="num muted" data-label="Peak callback">${esc(fmtNum(v.max_cb_ns || 0))} ns</td>
    </tr>`;
  }).join("") || '<tr><td colspan="7"><div class="empty">No valid detection windows in this range</div></td></tr>';

  const incRows = (data.incidents || []).map(inc => {
    const vi = vectorInfo(inc.class);
    const isAtk = inc.mode === 2;
    return `<tr>
      <td class="mono muted" data-label="Epoch">${esc(inc.epoch)}</td>
      <td class="mono muted" data-label="Offset">${esc(inc.t_rel)}s</td>
      <td class="proto-name hist-head-cell">${esc(vi.label)}</td>
      <td data-label="State"><span class="status-inline ${isAtk ? "c-neg" : "c-warn"}"><span class="sdot ${isAtk ? "sdot-neg" : "sdot-warn"}"></span><span>${isAtk ? "Attack" : "Suspect"}</span></span></td>
      <td class="num" data-label="Offered">${esc(fmtNum(inc.offered || 0))}</td>
      <td class="num ${inc.would_drop > 0 ? "c-neg" : "muted"}" data-label="Would drop">${esc(fmtNum(inc.would_drop || 0))}</td>
    </tr>`;
  }).join("") || '<tr><td colspan="6"><div class="empty">No attack or suspect epochs recorded in this window</div></td></tr>';

  box.innerHTML = `
    <p class="history-scope">
      The range ends at the latest record in the local log.${data.tail_limited ? " Results cover only the last 2 MiB of this log." : ""}
      Source <code class="mono">${esc(data.source)}</code>
    </p>
    <div class="grid-4 section-gap">
      <div class="stat"><span class="stat-label">Recorded packets</span><span class="stat-fig">${esc(count(s.total_rx))}</span><span class="stat-delta">${hasVerdicts ? `${fmtNum(s.epochs)} verdict samples` : "Verdicts unavailable"}</span></div>
      <div class="stat"><span class="stat-label">Passed</span><span class="stat-fig">${esc(count(s.total_pass))}</span><span class="stat-delta">Passed to the network stack</span></div>
      <div class="stat"><span class="stat-label">Dropped</span><span class="stat-fig ${s.total_drop > 0 ? "c-neg" : ""}">${esc(count(s.total_drop))}</span><span class="stat-delta">${hasVerdicts ? esc(dropPct) : "Verdicts unavailable"}</span></div>
      <div class="stat"><span class="stat-label">Alert windows</span><span class="stat-fig ${s.attack_windows > 0 ? "c-neg" : s.suspect_windows > 0 ? "c-warn" : ""}">${hasWindows ? esc(fmtNum(s.attack_windows + s.suspect_windows)) : "—"}</span><span class="stat-delta">${hasWindows ? `${fmtNum(s.attack_windows)} attack · ${fmtNum(s.suspect_windows)} suspect` : "Detection unavailable"}</span></div>
    </div>
    <section class="card" aria-labelledby="h-hist-chart">
      <div class="card-head">
        <div>
          <h2 class="card-title" id="h-hist-chart">Historical XDP verdicts</h2>
          <p class="card-sub">Packet counts per sample · averaged when downsampled</p>
        </div>
        <div class="row">
          ${Object.values(HISTORY_METRICS).map(({dot, label, dash}) =>
            `<span class="status-inline"><span class="legend-mark ${dot} ${dash ? "dashed" : ""}" aria-hidden="true"></span>${label}</span>`
          ).join("")}
        </div>
      </div>
      <div class="chart-wrap"><div id="hist-chart"></div><p class="card-sub">Recorded packets include XDP pass, drop, transmit, and redirect verdicts.</p></div>
    </section>
    <div class="hist-tables">
      <section class="card">
        <div class="card-head"><h2 class="card-title">Detection by class</h2></div>
        <div class="table-wrap"><table class="policy-table hist-table">
          <thead><tr><th>Vector</th><th>Layer</th><th>Highest state</th><th class="num">Offered</th><th class="num">Would drop</th><th class="num">Attack windows</th><th class="num">Peak callback time</th></tr></thead>
          <tbody>${vecRows}</tbody>
        </table></div>
      </section>
      <section class="card">
        <div class="card-head"><h2 class="card-title">Latest alert windows</h2></div>
        <div class="table-wrap"><table class="policy-table hist-table">
          <thead><tr><th>Epoch</th><th>Offset</th><th>Vector</th><th>State</th><th class="num">Offered</th><th class="num">Would drop</th></tr></thead>
          <tbody>${incRows}</tbody>
        </table></div>
      </section>
    </div>`;
  ui.historyChartData = data;
  updateNativeHistoryChart();
}


ui.updateHistoryFrame = updateHistoryFrame;
