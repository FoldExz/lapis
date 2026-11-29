import {
  CLASS_NAMES, MODEL_LABELS, TRAFFIC_METRICS, TRAFFIC_KEYS, modeLabels, pages, state, ui,
  vectorInfo, activeClasses, detectionState, esc, fmtNum, fmtRatePps, api, updateChrome, configPersistenceMessage,
} from "./core.js";
import {
  compactHistory, acceptSnapshot, markSnapshotUnavailable, updateOverviewChart, buildGrafanaEmbedUrl, loadNativeHistory,
} from "./charts.js";

pages.history = async function(gen, signal){
  const url = document.body.dataset.grafanaUrl;
  const hasGrafana = url && new URL(url).origin !== window.location.origin;
  const canEmbed = hasGrafana && !compactHistory.matches;
  const showGrafana = canEmbed && ui.historyMode === "grafana";
  const ranges = [["15m","15m"],["1h","1h"],["6h","6h"],["24h","24h"]];
  const extUrl = hasGrafana ? buildGrafanaEmbedUrl(url, {kiosk:false}) : "";
  const embedSrc = canEmbed ? buildGrafanaEmbedUrl(url) : "";

  document.getElementById("page-content").innerHTML = `
    <div class="page-enter">
      <div class="page-head">
        <div>
          <h1 class="page-title">History</h1>
          <p class="page-sub">${showGrafana ? "Prometheus data from Grafana" : "Recorded XDP verdicts and detection windows from the local log"}</p>
        </div>
        <div class="history-toolbar">
          <div class="seg-group" role="group" aria-label="Time range">
            ${ranges.map(([val, lbl]) => `<button type="button" class="seg-btn" data-action="hist-range" data-range="${val}" aria-pressed="${ui.historyRange === val}">${lbl}</button>`).join("")}
          </div>
          ${canEmbed ? `<div class="seg-group" role="group" aria-label="History source">
            <button type="button" class="seg-btn" data-action="hist-source" data-src="native" aria-pressed="${ui.historyMode === "native"}">Built-in</button>
            <button type="button" class="seg-btn" data-action="hist-source" data-src="grafana" aria-pressed="${ui.historyMode === "grafana"}">Grafana</button>
          </div>` : ""}
          <button type="button" class="btn btn-sec btn-sm" data-action="hist-reload">Reload</button>
          ${hasGrafana ? `<a id="grafana-open-link" class="btn btn-sec btn-sm" href="${esc(extUrl)}" target="_blank" rel="noopener noreferrer">Open in Grafana</a>` : ""}
        </div>
      </div>
      ${showGrafana
        ? `<iframe id="grafana-frame" class="history-frame" title="LAPIS dashboard in Grafana" src="${esc(embedSrc)}"
            sandbox="allow-scripts allow-same-origin allow-forms" referrerpolicy="no-referrer"></iframe>`
        : `<div id="hist-native-body"><div class="empty" aria-busy="true"><span class="spinner" aria-label="Loading"></span></div></div>`}
    </div>`;

  if(!showGrafana){
    await loadNativeHistory(gen, signal);
  }
};

pages.guide = function(){
  const isHost = state.status?.topology === "host";
  const topoLabel = state.status?.running
    ? (isHost ? "Active topology: Host 1-NIC" : "Active topology: Inline 2-NIC")
    : "Two supported deployment topologies";
  document.getElementById("page-content").innerHTML = `
    <div class="page-enter">
      <div class="page-head">
        <div>
          <h1 class="page-title">Operator guide</h1>
          <p class="page-sub">${esc(topoLabel)}</p>
        </div>
      </div>

      <div class="grid-2">
        <section class="card" aria-labelledby="guide-connect">
          <div class="card-head">
            <h2 class="card-title" id="guide-connect">1. Attach XDP data interfaces</h2>
            <button type="button" class="btn-link" data-action="nav" data-page="interfaces">Open Interfaces</button>
          </div>
          <div class="card-body guide-body">
            <p>${isHost
              ? "<strong>Host (1-NIC — active daemon mode):</strong> Attach one interface protecting local services and outbound clients on this host. LAPIS pairs RX XDP with TCX or clsact egress observation on that interface."
              : "<strong>Inline (2-NIC — active daemon mode):</strong> Choose an <strong>Outside</strong> interface facing untrusted ingress and an <strong>Inside</strong> interface facing the protected network."}</p>
            <p>${isHost
              ? "For <strong>Inline (2-NIC)</strong> gateway protection instead, start <code class=\"mono\">lapis_run</code> without <code class=\"mono\">--host</code> and attach an Outside + Inside pair."
              : "For <strong>Host (1-NIC)</strong> endpoint protection instead, start <code class=\"mono\">lapis_run --host IFACE</code> so XDP and egress hooks protect local host addresses."}</p>
            <p>Keep SSH and WebUI management on a separate out-of-band interface (or configure a management reserve). Select <strong>Auto</strong> and click <strong>Attach XDP</strong>; Auto prefers Native driver XDP and falls back to Generic SKB if unsupported.</p>
          </div>
        </section>

        <section class="card" aria-labelledby="guide-traffic">
          <div class="card-head">
            <h2 class="card-title" id="guide-traffic">2. Monitor live & historical traffic</h2>
            <div class="row">
              <button type="button" class="btn-link" data-action="nav" data-page="dashboard">Overview</button>
              <span class="muted">·</span>
              <button type="button" class="btn-link" data-action="nav" data-page="history">History</button>
            </div>
          </div>
          <div class="card-body guide-body">
            <p><strong>Overview</strong> shows XDP packet rates and the timestamp of the last counter sample. <strong>Passed</strong> measures packets forwarded to the kernel stack, while <strong>Service success</strong> appears when application probe telemetry is available.</p>
            <p>Use <strong>Observe</strong> to review detections before enabling mitigation in <strong>Enforce</strong>. In <strong>History</strong>, inspect local verdict logs or switch to Grafana for Prometheus time series.</p>
          </div>
        </section>

        <section class="card" aria-labelledby="guide-policy">
          <div class="card-head">
            <h2 class="card-title" id="guide-policy">3. Review and apply policy changes</h2>
            <div class="row">
              <button type="button" class="btn-link" data-action="nav" data-page="config">DDoS policy</button>
              <span class="muted">·</span>
              <button type="button" class="btn-link" data-action="nav" data-page="commit">Commit</button>
            </div>
          </div>
          <div class="card-body guide-body">
            <ol>
              <li>Tune vector engines, GCRA L1–L4 budgets, L3/L4 gates, or protected UDP ports under <strong>DDoS policy</strong> (<strong>Vectors & thresholds</strong>, <strong>Services & exceptions</strong>, <strong>Global limits</strong>) and click <strong>Stage to candidate</strong>.</li>
              <li>In <strong>Commit</strong>, compare the running and candidate policies, validate the candidate, then set a timeout and click <strong>Apply temporarily</strong>.</li>
              <li>Complete the TCP probe if Commit requires one. Check the protected services, then select <strong>Confirm and save</strong> before the timer expires. LAPIS restores the previous policy if the trial expires.</li>
            </ol>
          </div>
        </section>

        <section class="card" aria-labelledby="guide-troubleshoot">
          <div class="card-head">
            <h2 class="card-title" id="guide-troubleshoot">4. Runtime blocklist & diagnostics</h2>
            <button type="button" class="btn-link" data-action="nav" data-page="acl">Blocklist</button>
          </div>
          <div class="card-body guide-body">
            <dl>
              <dt>Blocklist</dt><dd>Use <strong>Add block</strong> to choose a temporary or permanent block. Apply a temporary block immediately with a timer. Stage a permanent block for <strong>Commit</strong> and confirm the trial to save it. The running mode controls whether matches are counted or dropped.</dd>
              <dt>Daemon offline</dt><dd>Verify <code class="mono">lapis_run</code> is active and its <code class="mono">--control-socket</code> matches the WebUI <code class="mono">--socket</code>.</dd>
              <dt>Missing samples</dt><dd>Check the XDP attachment and verify that traffic crosses the Outside and Inside interfaces.</dd>
            </dl>
          </div>
        </section>
      </div>
    </div>`;
};

pages.dashboard = async function(gen, signal){
  const snap = await api("GET", "/api/snapshot", null, signal);
  if(gen !== ui.navGen || snap.aborted) return;
  if(snap.ok && snap.status) acceptSnapshot(snap);
  else markSnapshotUnavailable(snap.error);

  const classes = activeClasses();
  const tabBtns = ["live", ...classes].map(c => {
    const info = c === "live" ? null : vectorInfo(c);
    return `<button type="button" class="tab-btn" data-action="focus-class" data-cls="${esc(c)}" aria-pressed="${c === ui.focusedClass}" ${info ? `title="${esc(info.label)} (${esc(info.layer)}) detection baseline"` : ""}>${esc(info ? info.label : "Live")}</button>`;
  }).join("");
  const chartLegend = Object.values(TRAFFIC_METRICS).map(({label, dot, dash}) =>
    `<span class="status-inline"><span class="legend-mark ${dot} ${dash ? "dashed" : ""}" aria-hidden="true"></span>${label}</span>`
  ).join("");

  document.getElementById("page-content").innerHTML = `
    <div class="page-enter overview">
      <div class="page-head overview-head">
        <h1 class="page-title">Overview</h1>
        <button type="button" class="btn-link overview-history" data-action="nav" data-page="history">View history</button>
        <dl class="overview-interfaces" id="overview-interfaces" aria-label="Attached XDP interfaces" hidden>
          <div><dt id="overview-outside-label">Outside</dt><dd id="overview-outside"></dd></div>
          <div id="overview-inside-role"><dt>Inside</dt><dd id="overview-inside"></dd></div>
        </dl>
      </div>

      <div id="dash-notice" role="status"></div>
      <div id="dash-stats" class="grid-4 overview-stats" aria-label="Current telemetry"></div>

      <div class="grid-dash">
        <section class="card overview-chart" aria-labelledby="h-chart">
          <div class="card-head">
            <div>
              <h2 class="card-title" id="h-chart"></h2>
              <p class="card-sub" id="chart-subtitle"></p>
              <p class="card-sub" id="chart-freshness" hidden></p>
            </div>
            <div class="chart-tabs" id="chart-tabs" role="group" aria-label="Traffic or protocol baseline">${tabBtns}</div>
          </div>
          <div class="chart-wrap">
            <div id="dash-chart"></div>
            <div class="chart-legend" id="chart-legend">${chartLegend}</div>
            <div class="row">
              <span id="chart-baseline-value" class="card-sub"></span>
              <button type="button" id="chart-policy-link" class="btn-link" data-action="dash-tune-proto" hidden></button>
            </div>
          </div>
        </section>

        <div class="overview-side">
          <section class="card detection-card" aria-labelledby="h-detection">
            <div class="card-head">
              <div>
                <h2 class="card-title" id="h-detection">Detection</h2>
                <p class="card-sub" id="dash-detection-status"></p>
              </div>
              <button type="button" class="btn-link" data-action="nav" data-page="config">DDoS policy</button>
            </div>
            <div id="dash-modes"></div>
          </section>
          <section class="card detection-card" id="dash-probe-card" aria-labelledby="h-probe" hidden>
            <div class="card-head">
              <div>
                <h2 class="card-title" id="h-probe">Service probes</h2>
                <p class="card-sub" id="dash-probe-status"></p>
              </div>
            </div>
            <div id="dash-probe-body"></div>
          </section>
          <section class="card storage-card" aria-labelledby="h-storage">
            <div class="card-head">
              <div>
                <h2 class="card-title" id="h-storage">Storage &amp; logging</h2>
                <p class="card-sub" id="dash-storage-status"></p>
              </div>
            </div>
            <div class="table-wrap" id="dash-storage"></div>
          </section>
          <details class="card runtime-details">
            <summary>Runtime details</summary>
            <div class="table-wrap" id="dash-info"></div>
          </details>
        </div>
      </div>
    </div>`;

  updateDashboard();
};


export function updateDashboard(){
  const statsEl = document.getElementById("dash-stats");
  if(!statsEl) return;
  const st = state.status || {};
  const online = !state.snapshotError && st.running === true;
  const attached = online && st.attached === true;
  const pending = online && st.pending_confirm === true;
  const fp = st.flags_parsed || {};
  const mode = st.running_mode;
  const isHost = st.topology === "host" || (attached && !st.in_if);
  const interfaces = document.getElementById("overview-interfaces");
  interfaces.hidden = !(attached && st.out_if);
  if(!interfaces.hidden){
    document.getElementById("overview-outside-label").textContent = isHost ? "Host" : "Outside";
    document.getElementById("overview-outside").textContent = st.out_if;
    document.getElementById("overview-inside").textContent = st.in_if;
    document.getElementById("overview-inside-role").hidden = isHost || !st.in_if;
  }

  let notice = "";
  if(state.snapshotError){
    notice = '<span class="sdot sdot-warn" aria-hidden="true"></span><strong>Live status unavailable</strong><span>Retrying automatically</span>';
  } else if(!online){
    notice = `<span class="sdot sdot-neg" aria-hidden="true"></span><strong>Daemon offline</strong>
      <span>Check the control socket and daemon process.</span><span class="spacer"></span>
      <button type="button" class="btn btn-sec btn-sm" data-action="nav" data-page="guide">Troubleshoot</button>`;
  } else if(!attached){
    notice = `<span class="sdot sdot-warn" aria-hidden="true"></span><strong>XDP detached</strong>
      <span>Attach the data interfaces to collect live telemetry.</span><span class="spacer"></span>
      <button type="button" class="btn btn-sec btn-sm" data-action="nav" data-page="interfaces">Select interfaces</button>`;
  } else if(st.health === "degraded" || st.health === "warming"){
    notice = `<span class="sdot sdot-warn" aria-hidden="true"></span><strong>${st.health === "degraded" ? "XDP degraded" : "XDP warming up"}</strong>
      <span>${esc(st.health_reason && st.health_reason !== "none" ? st.health_reason.replaceAll("_", " ") : "Detection data may be incomplete.")}</span><span class="spacer"></span>
      <button type="button" class="btn btn-sec btn-sm" data-action="nav" data-page="interfaces">Inspect interfaces</button>`;
  } else if(st.logging === "degraded" || ["warning", "error"].includes(state.storage?.state)){
    notice = '<span class="sdot sdot-warn" aria-hidden="true"></span><strong>Storage or logging needs attention</strong><span>Inspect Storage &amp; logging below for write failures and remaining space.</span>';
  } else if(!state.storage?.ok || state.storage.state === "unknown"){
    notice = '<span class="sdot sdot-warn" aria-hidden="true"></span><strong>Storage status unavailable</strong><span>Live packet counters remain available.</span>';
  }
  const noticeEl = document.getElementById("dash-notice");
  const noticeHtml = notice ? `<div class="notice">${notice}</div>` : "";
  if(noticeEl.innerHTML !== noticeHtml) noticeEl.innerHTML = noticeHtml;
  updateStorage(online ? state.storage : null);

  const modes = attached ? state.modes : [];
  const known = modes.filter(row => [0,1,2].includes(row.mode_num));
  const attacks = known.filter(row => row.mode_num === 2).length;
  const suspects = known.filter(row => row.mode_num === 1).length;
  const alertCount = attacks + suspects;
  const detection = attacks ? `${attacks} attack${suspects ? ` · ${suspects} suspect` : ""}` :
    suspects ? `${suspects} suspect` : known.length ? "No alerts in reported classes" : "Waiting for detection data";

  const rx = state.rates?.rx;
  const drop = state.rates?.drop;
  const ratio = rx > 0 && Number.isFinite(drop) ? `${(drop / rx * 100).toFixed(1)}% of received` : "";
  const rateStatus = !attached ? "Unavailable" : !state.traffic ? "Counters unavailable" : "Sampling counters";
  const stats = TRAFFIC_KEYS.map(key => {
    const value = state.rates?.[key];
    const measured = attached && Number.isFinite(value);
    return {key, label:TRAFFIC_METRICS[key].label, fig:measured ? fmtRatePps(value) : "—", unit:measured ? "pps" : "",
      cls:key === "drop" && measured && value > 0 ? "c-neg" : "",
      sub:!measured ? rateStatus : key === "drop" ? ratio || "No packets received" :
        key === "rx" ? (isHost ? "Host ingress" : "Both interfaces") : "Passed to network stack"};
  });
  stats.push({key:"alerts", label:"Alert classes", fig:known.length ? fmtNum(alertCount) : "—",
    cls:attacks ? "c-neg" : suspects ? "c-warn" : "",
    sub:known.length ? `${known.length} classes reporting` : "Detection unavailable"});
  const probe = state.serviceProbe;
  const probeFresh = probe?.freshness === "fresh";
  const probeState = probe?.freshness === "stale" ? "Stale" : "Unknown";
  if(probe && probe.available){
    const sr = Number(probe.min_sr_pct);
    const p99 = probe.max_p99_ms != null ? ` · P99 ${probe.max_p99_ms} ms` : "";
    stats.push({
      key:"service",
      label:"Service success",
      fig:probeFresh && Number.isFinite(sr) ? `${sr.toFixed(1)}%` : probeState,
      unit:"",
      cls:probeFresh ? (sr >= 99.5 ? "c-pos" : sr >= 95 ? "c-warn" : "c-neg") : "c-warn",
      sub:probeFresh ? `Min ${String(probe.worst_proto || "").toUpperCase()} (${fmtNum(probe.total_success)}/${fmtNum(probe.total_requested)})${p99}` :
        probeState === "Stale" ? "Probe report is over 60s old. Current service health is unknown." : "Probe freshness could not be verified.",
    });
  }
  statsEl.classList.toggle("has-probe", Boolean(probe && probe.available));
  statsEl.innerHTML = stats.map(({key, label, fig, unit, cls, sub}) => `
    <div class="stat overview-stat">
      <span class="stat-label">${esc(label)}</span>
      <span id="traffic-${key}" class="stat-fig ${cls}">${esc(fig)}${unit ? ` <span class="stat-unit">${esc(unit)}</span>` : ""}</span>
      <span class="stat-delta">${esc(sub)}</span>
    </div>`).join("");

  const probeCard = document.getElementById("dash-probe-card");
  if(probeCard){
    probeCard.hidden = !(probe && probe.available);
    if(!probeCard.hidden){
      const overall = Number(probe.overall_sr_pct);
      const age = probe.age_s != null && (probeFresh || probeState === "Stale") ? ` · updated ${probe.age_s}s ago` : "";
      document.getElementById("dash-probe-status").textContent =
        `${probeFresh ? "Overall" : `${probeState} · Last result`} ${Number.isFinite(overall) ? overall.toFixed(1) : "—"}% (${fmtNum(probe.total_success)}/${fmtNum(probe.total_requested)})${age}`;
      const pRows = Object.entries(probe.protocols || {}).map(([name, row]) => {
        const srCls = probeFresh ? (row.sr_pct >= 99.5 ? "c-pos" : row.sr_pct >= 95 ? "c-warn" : "c-neg") : "";
        return `<tr>
          <th scope="row" class="proto-name">${esc(name.toUpperCase())}</th>
          <td class="num ${srCls}">${esc(Number(row.sr_pct).toFixed(1))}%</td>
          <td class="num">${esc(fmtNum(row.success))}/${esc(fmtNum(row.requested))}</td>
          <td class="num">${row.p99_ms != null ? esc(`${row.p99_ms} ms`) : "—"}</td>
        </tr>`;
      }).join("");
      document.getElementById("dash-probe-body").innerHTML = `<div class="table-wrap"><table class="detection-table">
        <thead><tr><th scope="col">Service</th><th scope="col" class="num">Success</th><th scope="col" class="num">Req</th><th scope="col" class="num">P99</th></tr></thead>
        <tbody>${pRows}</tbody>
      </table></div>`;
    }
  }

  updateOverviewChart();
  const detectionEl = document.getElementById("dash-detection-status");
  const caveat = attached && (st.health === "degraded" || st.health === "warming") ? modeLabels[mode] : "";
  detectionEl.textContent = caveat ? `${detection} · ${caveat}` : detection;
  const modeRows = [...modes].sort((a, b) => (b.mode_num ?? -1) - (a.mode_num ?? -1)).map(row => {
    const [label, dot, tone] = detectionState(row.mode_num);
    const baseline = row.baseline_pps != null && row.baseline_pps !== "" ? Number(row.baseline_pps) : NaN;
    return `<tr>
      <th scope="row" class="proto-name">${esc(vectorInfo(row.class).label)}</th>
      <td><span class="status-inline ${tone}"><span class="sdot ${dot}" aria-hidden="true"></span>${label}</span></td>
      <td class="num">${Number.isFinite(baseline) ? esc(fmtRatePps(baseline)) : "—"}</td>
    </tr>`;
  }).join("");
  document.getElementById("dash-modes").innerHTML = modeRows
    ? `<div class="table-wrap"><table class="detection-table">
        <thead><tr><th scope="col">Class</th><th scope="col">State</th><th scope="col" class="num">Baseline (pps)</th></tr></thead>
        <tbody>${modeRows}</tbody>
      </table></div>` : "";

  const reviewStatus = !online ? "Unavailable" :
    st.commit_preparing ? (st.commit_preparation === "cancelling" ? "Cancelling preparation" : "Preparing policy trial") :
    pending && st.confirm_recovery === "saving" ? (st.persistence === "retrying" ? "Saving failed. Retrying" : "Saving configuration") :
    pending && st.confirm_recovery && st.confirm_recovery !== "none" ? "Recovering policy state" :
    pending ? `Trial · ${Math.max(0, Math.ceil(st.confirm_remaining_s || 0))}s left` :
    state.diffCount === null ? "Comparison unavailable" :
    state.diffCount > 0 ? `${state.diffCount} staged changes` : "Candidate matches running";
  const rows = [
    ["Topology", online ? (isHost ? "Host (1-NIC)" : "Inline (2-NIC)") : "—"],
    [isHost ? "Host interface" : "Outside interface", attached ? st.out_if : "—"],
    ...(isHost ? [] : [["Inside interface", attached ? st.in_if : "—"]]),
    ["Running policy revision", online ? st.revision || "—" : "—"],
    ["Configuration", reviewStatus],
    ["Detection window", online && st.window_ms ? `${fmtNum(st.window_ms)} ms` : "—"],
    ["TCP challenge", typeof fp.challenge === "boolean" && online ? (fp.challenge ? "Enabled in policy" : "Off") : "—"],
    ["Unregistered UDP policy", typeof fp.udp_default_drop === "boolean" && online ? (fp.udp_default_drop ? "Drop on Enforce" : "Allow") : "—"],
    ["Other IPv4 policy", typeof fp.unsupported_drop === "boolean" && online ? (fp.unsupported_drop ? "Drop on Enforce" : "Pass") : "—"],
    ["Blocklist entries visible", attached && state.blockedCount !== null ? fmtNum(state.blockedCount) : "—"],
    ["Operating system", state.host.os || "—"],
    ["Kernel", state.host.kernel || "—"],
    ["Web UI memory", state.host.webui_rss_mb ? `${state.host.webui_rss_mb} MB` : "—"],
    ["Host load (1m)", state.host.load_1m ?? "—"],
  ];
  document.getElementById("dash-info").innerHTML = `<table><tbody>${rows.map(([label, value]) =>
    `<tr><th scope="row">${esc(label)}</th><td class="num">${esc(value)}</td></tr>`).join("")}</tbody></table>`;
}

function updateStorage(storage){
  const status = document.getElementById("dash-storage-status");
  const body = document.getElementById("dash-storage");
  if(!status || !body) return;
  const labels = {ok:"Healthy", warning:"Needs attention", error:"Storage or logging error", unknown:"Unavailable"};
  const available = storage?.ok === true;
  const storageState = available ? storage.state : "unknown";
  status.textContent = labels[storageState] || "Unavailable";
  status.classList.toggle("c-warn", ["warning", "unknown"].includes(storageState));
  status.classList.toggle("c-neg", storageState === "error");
  const number = value => Number.isSafeInteger(value) && value >= 0 ? fmtNum(value) : "—";
  const bytes = value => {
    if(!Number.isSafeInteger(value) || value < 0) return "—";
    if(value < 1024) return `${value} B`;
    const unit = value < 1024**2 ? "KiB" : value < 1024**3 ? "MiB" : "GiB";
    const divisor = unit === "KiB" ? 1024 : unit === "MiB" ? 1024**2 : 1024**3;
    return `${(value / divisor).toFixed(1)} ${unit}`;
  };
  const rows = [["event", "Event log"], ["audit", "Audit log"], ["config", "Configuration"]].map(([key, label]) => {
    const record = available ? storage[key] || {} : {};
    return `<tr><th scope="row">${label}</th><td>
      <span>${esc(labels[record.state] || "Unavailable")}</span>
      ${record.persistence_errno ? `<span class="storage-detail">${esc(configPersistenceMessage(storage))} Cleared after a successful write.</span>` : ""}
      ${record.available_bytes != null ? `<span class="storage-detail">${esc(bytes(record.available_bytes))} free</span>` : ""}
      ${record.available_inodes != null ? `<span class="storage-detail">${esc(number(record.available_inodes))} free inodes</span>` : ""}
      ${record.write_errors != null ? `<span class="storage-detail">${esc(number(record.write_errors))} write failures</span>` : ""}
      ${record.dropped_records != null ? `<span class="storage-detail">${esc(number(record.dropped_records))} skipped records</span>` : ""}
      ${record.queue_capacity != null ? `<span class="storage-detail">${esc(number(record.queued_records))}/${esc(number(record.queue_capacity))} records buffered</span>` : ""}
      ${record.worker_lag_ms >= 2000 ? `<span class="storage-detail">Log writer delayed ${esc(number(record.worker_lag_ms))} ms</span>` : ""}
      ${record.sample_age_ms >= 2000 ? `<span class="storage-detail">${Number.isSafeInteger(record.sample_age_ms) ? `Storage sample ${esc(number(record.sample_age_ms))} ms old` : "Storage sample unavailable"}</span>` : ""}
      ${record.reopen_errors ? `<span class="storage-detail">${esc(number(record.reopen_errors))} reopen failures</span>` : ""}
    </td></tr>`;
  });
  body.innerHTML = `<table class="storage-table"><tbody>${rows.join("")}</tbody></table>`;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * PAGE: Interfaces (Network Zones & XDP Attachment)
 * ═══════════════════════════════════════════════════════════════════════════ */
pages.interfaces = async function(gen, signal){
  const [data, st] = await Promise.all([
    api("GET", "/api/interfaces", null, signal),
    api("GET", "/api/status", null, signal),
  ]);
  if(gen !== ui.navGen || data.aborted || st.aborted) return;
  state.ifaces = data.interfaces || [];
  state.status = st;
  updateChrome(st);

  const isHost = st.topology === "host";
  const roleInfo = r => ({
    hint_outside:       [isHost ? "Host candidate" : "Outside candidate", "sdot-acc"],
    hint_inside:        ["Inside candidate", "sdot-acc"],
    hint_ambiguous:     ["Overlapping subnets", "sdot-warn"],
    hint_default_route: ["Default route", "sdot-warn"],
    attached_outside:   [isHost ? "Host (XDP)" : "Outside (XDP)", "sdot-pos"],
    attached_inside:    ["Inside (XDP)", "sdot-pos"],
    available:          ["Available", ""],
  }[r] || [r || "Available", ""]);

  const rows = state.ifaces.map(i => {
    const [rLabel, rDot] = i.name.startsWith("tailscale") ? ["Management (OOB)", "sdot-warn"] : roleInfo(i.role);
    const ipStr = i.ipv4 ? `${i.ipv4}/${i.prefix ?? ""}` : "—";
    const capLabel = i.native_xdp === "supported" ? "native ready" : i.native_xdp === "unsupported" ? "generic only" : "unverified";
    const linkUp = String(i.state || "").toUpperCase() === "UP";
    return `<tr>
      <td class="proto-name iface-name">${esc(i.name)}</td>
      <td class="iface-role" data-label="Zone / Role"><span class="status-inline"><span class="sdot ${rDot}"></span><span>${esc(rLabel)}</span></span></td>
      <td class="mono" data-label="IPv4">${esc(ipStr)}</td>
      <td class="mono ${linkUp ? "c-pos" : "muted"}" data-label="Link">${esc(i.state || "—")}</td>
      <td class="mono sec" data-label="Driver">${esc(i.driver || "—")}</td>
      <td class="num muted" data-label="MTU">${esc(i.mtu || "—")}</td>
      <td class="mono muted" data-label="MAC">${esc(i.mac || "—")}</td>
      <td class="mono" data-label="XDP">${i.xdp_attached ? `prog ${esc(i.xdp_prog_id)}` : `<span class="muted">${esc(capLabel)}</span>`}</td>
      <td class="num ${i.default_route ? "c-warn" : "muted"}" data-label="Default gw">${i.default_route ? "yes" : i.default_route === false ? "no" : "—"}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="9"><div class="empty">${data.error ? esc(data.error) : "No interfaces discovered"}</div></td></tr>`;

  const att = st.attached === true;
  const inventoryError = !data.ok ? data.error : st.error || st.daemon_error;
  const canAttach = data.ok && st.running && !att;
  const eligible = state.ifaces.filter(i => i.name !== "lo" && !i.name.startsWith("tailscale"));
  const opts = eligible.map(i =>
    `<option value="${esc(i.name)}">${esc(i.name)} — ${esc(i.ipv4 || "no IPv4")}${i.default_route ? " · default route" : ""}</option>`
  ).join("");
  const attSummary = att
    ? (isHost || !st.in_if ? `${esc(st.out_if)} (Host 1-NIC)` : `${esc(st.out_if)} -> ${esc(st.in_if)}`)
    : (isHost ? "Standby · Host 1-NIC" : "Standby · Inline 2-NIC");

  document.getElementById("page-content").innerHTML = `
    <div class="page-enter">
      <div class="page-head">
        <div>
          <h1 class="page-title">Interfaces</h1>
          <p class="page-sub">Network zone inventory and eBPF/XDP data-plane attachment (${isHost ? "Host 1-NIC mode" : "Inline 2-NIC mode"})</p>
        </div>
        <button type="button" class="btn btn-sec" data-action="nav" data-page="interfaces">Refresh</button>
      </div>

      ${inventoryError ? `<p class="notice" role="alert">${esc(inventoryError)}. Attach is unavailable until LAPIS responds.</p>` : ""}

      <section class="card" aria-labelledby="h-iface-tbl">
        <div class="card-head">
          <div class="row">
            <h2 class="card-title" id="h-iface-tbl">Host network interfaces</h2>
            <span class="mono muted">${state.ifaces.length} interfaces</span>
          </div>
          <span class="status-inline"><span class="sdot ${att ? "sdot-pos" : "sdot-warn"}"></span><span class="mono">${attSummary}</span></span>
        </div>
        <div class="table-wrap">
          <table class="policy-table iface-table">
            <thead><tr><th>Interface</th><th>Zone / Role</th><th>IPv4</th><th>Link</th><th>Driver</th><th class="num">MTU</th><th>MAC</th><th>XDP</th><th class="num">Default gw</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>

      <section class="card" aria-labelledby="h-attach">
        <div class="card-head">
          <div>
            <h2 class="card-title" id="h-attach">${isHost ? "XDP host interface" : "XDP interface pair"}</h2>
            <div class="card-sub">${att
              ? (isHost || !st.in_if ? `Attached: ${esc(st.out_if)}` : `Attached: ${esc(st.out_if)} -> ${esc(st.in_if)}`)
              : (isHost ? "Select the single host data-plane interface (1-NIC)" : "Select outside and inside data-plane interfaces (2-NIC)")}</div>
          </div>
          <span class="status-inline"><span class="sdot ${att ? "sdot-pos" : "sdot-warn"}"></span><span class="mono">${att ? "Attached" : "Standby"}</span></span>
        </div>
        <div class="card-body">
          <div class="form-inline pair-form">
            <div class="field">
              <label for="att-out">${isHost ? "Host · protected interface" : "Outside · traffic source"}</label>
              <select id="att-out" ${att ? "disabled" : ""}><option value="">Select interface</option>${opts}</select>
            </div>
            <div class="field" id="att-in-field" ${isHost ? "hidden" : ""}>
              <label for="att-in">Inside · protected network</label>
              <select id="att-in" ${att || isHost ? "disabled" : ""}><option value="">Select interface</option>${opts}</select>
            </div>
            <div class="field">
              <label for="att-mode">XDP mode</label>
              <select id="att-mode" aria-describedby="att-mode-hint" ${att ? "disabled" : ""}>
                <option value="auto">Auto</option><option value="native">Native</option><option value="generic">Generic</option>
              </select>
            </div>
          </div>
          <p id="att-mode-hint" class="field-hint hint-gap" role="status"></p>
          <div class="row action-gap">
            <button type="button" class="btn btn-pri" data-action="attach" data-unavailable="${!canAttach}" disabled>Attach XDP</button>
            ${att ? '<span class="field-hint">Detach XDP from a root shell with <code>lapisctl DETACH</code>.</span>' : ""}
          </div>
          <p class="field-hint hint-gap">${isHost
            ? "Host 1-NIC mode attaches XDP on ingress and TCX/clsact on egress for the selected interface. Keep SSH and WebUI reachable."
            : "Inline 2-NIC mode matches Outside and Inside candidates against policy subnets. Keep SSH and WebUI management on a separate interface."}</p>
        </div>
      </section>
    </div>`;

  for(const [id, name, role] of [["att-out", st.out_if, "hint_outside"], ["att-in", st.in_if, "hint_inside"]]){
    if(isHost && id === "att-in") continue;
    const candidates = eligible.filter(i => i.role === role && !i.default_route);
    const selection = att ? name : candidates.length === 1 ? candidates[0].name : "";
    if(eligible.some(i => i.name === selection)) document.getElementById(id).value = selection;
  }
  if(st.xdp_policy === "generic" || st.xdp_policy === "native")
    document.getElementById("att-mode").value = st.xdp_policy;
  for(const id of isHost ? ["att-out", "att-mode"] : ["att-out", "att-in", "att-mode"])
    document.getElementById(id).addEventListener("change", updateAttachMode);
  updateAttachMode();
};

export function updateAttachMode(){
  const select = document.getElementById("att-mode");
  const hint = document.getElementById("att-mode-hint");
  const st = state.status;
  const isHost = st.topology === "host";
  if(st.attached){
    const current = isHost ? st.xdp_out : (st.xdp_out && st.xdp_in);
    if(isHost && st.xdp_out) select.value = st.xdp_out;
    else if(current && st.xdp_out === st.xdp_in) select.value = st.xdp_out;
    hint.textContent = isHost && st.xdp_out ? `Host: ${st.xdp_out}.` :
      current ? `Outside: ${st.xdp_out}. Inside: ${st.xdp_in}.` : "XDP is attached.";
    if(Number(st.native_fallback)) hint.textContent += " Auto used Generic where Native was unavailable.";
    return;
  }
  const outVal = document.getElementById("att-out").value;
  const inVal = document.getElementById("att-in")?.value || "";
  const names = isHost ? [outVal] : [outVal, inVal];
  const interfaces = state.ifaces.filter(iface => names.includes(iface.name));
  const unsupported = interfaces.filter(iface => iface.native_xdp === "unsupported").map(iface => iface.name);
  const restricted = ["native", "generic"].includes(st.xdp_policy);
  for(const option of select.options)
    option.disabled = (restricted && option.value !== st.xdp_policy) || (option.value === "native" && unsupported.length > 0);
  if(select.selectedOptions[0]?.disabled && !restricted) select.value = "auto";
  const attachButton = document.querySelector('[data-action="attach"]');
  attachButton.disabled = attachButton.dataset.unavailable === "true" ||
    names.some(name => !name) || (!isHost && names[0] === names[1]) || (st.xdp_policy === "native" && unsupported.length > 0);
  if(unsupported.length){
    hint.textContent = `Native XDP is unavailable on ${unsupported.join(", ")}.` +
      (st.xdp_policy === "native" ? " The daemon requires Native." : " Use Auto or Generic.");
  } else if(restricted){
    hint.textContent = `The daemon startup policy requires ${st.xdp_policy} XDP.`;
  } else if(interfaces.some(iface => !iface.native_xdp || iface.native_xdp === "unknown")){
    hint.textContent = "Native support is unverified for the selected interfaces. Auto tries Native, then falls back to Generic when needed.";
  } else{
    hint.textContent = "Auto prefers Native. Generic uses the kernel networking path.";
  }
}

