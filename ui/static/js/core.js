export const VALID_PAGES = new Set(["dashboard","history","interfaces","config","services","acl","commit","guide"]);
export const MODEL_LABELS = {
  0:"Rule (LAPIS-R)", 1:"PC-DT", 2:"PC-RF", 3:"PC-MLP",
  4:"WM-DT", 5:"WM-RF", 6:"WM-MLP",
};
export const MODEL_CLI = ["r","dt","rf","mlp","prop-dt","prop-rf","prop-mlp"];
export const CLASS_NAMES = ["arp","icmp","tcp","udp","dns"];
export const CLASS_LABEL = {arp:"ARP", icmp:"ICMP", tcp:"TCP", udp:"UDP", dns:"DNS"};
export const VECTOR_CATALOG = {
  arp:       {label:"ARP",       layer:"L2",     category:"Link flood"},
  icmp:      {label:"ICMP",      layer:"L3",     category:"Volumetric"},
  tcp:       {label:"TCP",       layer:"L4",     category:"State / SYN"},
  udp:       {label:"UDP",       layer:"L4",     category:"Volumetric"},
  dns:       {label:"DNS",       layer:"L4/Amp", category:"Amplification"},
  syn:       {label:"TCP SYN",   layer:"L4",     category:"State exhaustion"},
  ack:       {label:"TCP ACK",   layer:"L4",     category:"State / Flag"},
  rst:       {label:"TCP RST",   layer:"L4",     category:"State / Flag"},
  synack:    {label:"SYN-ACK",   layer:"L4",     category:"Reflection"},
  frag:      {label:"IP Frag",   layer:"L3",     category:"Fragmentation"},
  ntp:       {label:"NTP",       layer:"L4/Amp", category:"Amplification"},
  ssdp:      {label:"SSDP",      layer:"L4/Amp", category:"Amplification"},
  cldap:     {label:"CLDAP",     layer:"L4/Amp", category:"Amplification"},
  memcached: {label:"Memcached", layer:"L4/Amp", category:"Amplification"},
  gre:       {label:"GRE",       layer:"L3",     category:"Tunnel flood"},
  quic:      {label:"QUIC",      layer:"L4",     category:"UDP flood"},
};
export function vectorInfo(cls){
  const key = String(cls || "").toLowerCase();
  return VECTOR_CATALOG[key] || {label:CLASS_LABEL[key] || key.toUpperCase() || "UNKNOWN", layer:"L3/L4", category:"XDP vector"};
}
export function activeClasses(){
  const list = [...CLASS_NAMES];
  for(const m of state.modes || []){
    if(m.class && !list.includes(m.class)) list.push(m.class);
  }
  return list;
}
export const TRAFFIC_METRICS = {
  rx: {label:"Received", color:"var(--text)", dot:"received"},
  pass: {label:"Passed", color:"var(--muted)", dot:"passed", dash:true},
  drop: {label:"Dropped", color:"var(--neg)", dot:"sdot-neg"},
};
export const TRAFFIC_KEYS = Object.keys(TRAFFIC_METRICS);
export const CHART_WINDOW_MS = 80_000;
export const MAX_SAMPLE_GAP_MS = 7000;

export const BLOCK_PROTOCOLS = {tcp:"TCP", udp:"UDP", "tcp-udp":"TCP + UDP", "icmp-echo":"ICMP Echo Request", dns:"DNS (port 53)"};
export const modeLabels = {observe:"Observe", enforce:"Enforce"};
export const REFL_SERVICES = {
  53:"DNS", 123:"NTP", 137:"NetBIOS", 161:"SNMP", 389:"CLDAP",
  520:"RIP", 1900:"SSDP", 5353:"mDNS", 11211:"Memcached",
};

export const pages = {};
export const trafficHistory = [];
export const baselineHistory = [];

export const ui = {
  currentPage: "dashboard",
  navGen: 0,
  activeAbort: null,
  refreshTimer: null,
  refreshBusy: false,
  trialGeneration: "",
  trialResult: "",
  cdTimer: null,
  commitTotalS: 30,
  lastPendingState: null,
  commitActionBusy: false,
  openProtoAfterNav: null,
  chartAttachment: null,
  focusedClass: "live",
  dlgResolve: null,
  drawerSaving: false,
  historyRange: "15m",
  historyKiosk: true,
  historyMode: document.body.dataset.grafanaUrl ? "grafana" : "native",
  historyLoadId: 0,
  historyChartData: null,
  policyView: "matrix",
  showSourceExceptions: false,
  // Late-bound cross-module hooks registered by feature modules
  navTo: null,
  refresh: null,
  canLeaveDraft: null,
  computeDiffCount: null,
  updateHistoryFrame: null,
  updatePolicyLiveCells: null,
  openBlockFromPalette: null,
};

export function configPersistenceMessage(storage = state.storage) {
  if (storage?.ok !== true || !storage.config?.persistence_errno) return "";
  const messages = {
    quota_exceeded: "Configuration write failed: storage quota exceeded.",
    no_space: "Configuration write failed: no free space or inodes.",
    read_only: "Configuration write failed: storage is read-only.",
    permission_denied: "Configuration write failed: access denied.",
    io_error: "Configuration write failed: storage I/O error.",
    write_failed: "Configuration write failed. Check daemon and storage health."
  };
  return messages[storage.config.persistence_error] || messages.write_failed;
}

export const state = {
  authUser: "",
  authRole: "operator",
  status: null,
  config: null,
  review: null,
  diffCount: null,
  reviewFetchedAt: 0,
  ifaces: [],
  blocked: [],
  blockedError: "",
  blockedCount: null,
  snapshotError: "",
  lastTrafficSampleAt: 0,
  modes: [],
  traffic: null,
  serviceProbe: null,
  storage: null,
  rates: null,
  host: {webui_rss_mb: 0, load_1m: 0},
  aclFilter: "",
  aclClassFilter: "all",
  diffFilter: "",
  vectorFilter: "",
};

export function esc(v){
  return String(v ?? "").replace(/[&<>"']/g, c => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  }[c]));
}

export function fmtNum(n){
  return Number(n || 0).toLocaleString("en-US");
}

export function toast(msg, kind="info", ms=4000){
  const box = document.getElementById("toasts");
  const el = document.createElement("div");
  const dotCls = kind === "ok" ? "sdot-pos" : (kind === "err" ? "sdot-neg" : "sdot-acc");
  el.className = "toast";
  el.innerHTML = `<span class="sdot ${dotCls}" aria-hidden="true"></span><span>${esc(msg)}</span>`;
  box.appendChild(el);
  setTimeout(() => el.remove(), ms);
}

export async function api(method, path, body=null, signal=null){
  const opts = {
    method,
    credentials: "same-origin",
    headers: {"X-Requested-With": "lapis-webui"},
  };
  if(method === "GET"){
    const deadline = AbortSignal.timeout(6500);
    opts.signal = signal ? AbortSignal.any([signal, deadline]) : deadline;
  } else if(signal) {
    opts.signal = signal;
  }
  if(body !== null){
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  try{
    const res = await fetch(path, opts);
    if(res.status === 401){
      window.location.reload();
      return {ok:false, error:"Session expired"};
    }
    return await res.json();
  } catch(err){
    if(err && err.name === "AbortError") return {ok:false, aborted:true};
    if(err && err.name === "TimeoutError") return {ok:false, error:"Request timed out. Retry the page."};
    return {ok:false, error:String(err)};
  }
}


export function confirmModal(title, message, okLabel="Confirm", intent="danger"){
  const dlg = document.getElementById("confirm-dialog");
  if(dlg.open) return Promise.resolve(false);
  document.getElementById("dlg-title").textContent = title;
  document.getElementById("dlg-msg").textContent = message;
  const confirm = document.getElementById("dlg-ok");
  confirm.textContent = okLabel;
  confirm.classList.toggle("btn-neg", intent === "danger");
  confirm.classList.toggle("btn-pri", intent === "primary");
  dlg.showModal();
  return new Promise(res => { ui.dlgResolve = res; });
}
export function closeModal(result){
  const dlg = document.getElementById("confirm-dialog");
  if(dlg.open) dlg.close();
  if(ui.dlgResolve){ const r = ui.dlgResolve; ui.dlgResolve = null; r(result); }
}
document.getElementById("confirm-dialog").addEventListener("cancel", () => closeModal(false));

/* Slide-Over Drawer Engine (Native <dialog>, Progressive Disclosure) */
export function openDrawer({title, subtitle="", body="", footer="", wide=false, onOpen=null}){
  const dlg = document.getElementById("side-drawer");
  dlg.classList.toggle("drawer-wide", Boolean(wide));
  document.getElementById("drawer-title").innerHTML = title;
  document.getElementById("drawer-sub").textContent = subtitle;
  document.getElementById("drawer-body").innerHTML = body;
  document.getElementById("drawer-foot").innerHTML = footer;
  const form = dlg.querySelector('[data-form="drawer-stage"]');
  if(form) form.dataset.generation = state.config?.generation || "";
  if(!dlg.open) dlg.showModal();
  if(onOpen) onOpen(dlg);
}
export function closeDrawer(){
  if(ui.drawerSaving) return;
  const dlg = document.getElementById("side-drawer");
  dlg.classList.remove("drawer-wide");
  if(dlg.open) dlg.close();
}
document.getElementById("side-drawer").addEventListener("click", async e => {
  const dlg = e.currentTarget;
  if(e.target !== dlg) return;
  const b = dlg.getBoundingClientRect();
  const outside = e.clientX < b.left || e.clientX >= b.right || e.clientY < b.top || e.clientY >= b.bottom;
  if(outside && await (ui.canLeaveDraft ? ui.canLeaveDraft() : Promise.resolve(true))) closeDrawer();
});
document.getElementById("side-drawer").addEventListener("cancel", async e => {
  e.preventDefault();
  if(await (ui.canLeaveDraft ? ui.canLeaveDraft() : Promise.resolve(true))) closeDrawer();
});

export async function refreshReviewSummary(updateDraft=true){
  const gen = ui.navGen;
  state.reviewFetchedAt = Date.now();
  const review = await api("GET", "/api/review");
  if(review.aborted || gen !== ui.navGen) return null;
  if(review.ok){
    if(updateDraft){
      state.review = review;
      state.config = review.candidate;
    }
    state.diffCount = ui.computeDiffCount ? ui.computeDiffCount(review) : 0;
    state.reviewFetchedAt = Date.now();
    updateChrome(state.status || review.status);
    return review;
  }
  if(updateDraft) state.review = null;
  state.diffCount = null;
  updateChrome(state.status);
  return null;
}

/* Theme & Clock */
export function applyTheme(theme){
  document.documentElement.setAttribute("data-theme", theme);
  const btn = document.getElementById("theme-btn");
  if(btn) btn.textContent = theme === "dark" ? "Light" : "Dark";
  try{ localStorage.setItem("lapis_theme", theme); }catch(_){}
  if(ui.currentPage === "history") ui.updateHistoryFrame?.();
}
export function toggleTheme(){
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(cur === "dark" ? "light" : "dark");
}

export function updateChrome(st){
  const pathEl   = document.getElementById("top-path");
  const stateEl  = document.getElementById("top-state");
  const commitEl = document.getElementById("top-commit");
  const pendEl   = document.getElementById("pending-tag");
  const blkEl    = document.getElementById("nav-blk-count");
  if(blkEl){
    blkEl.hidden = !(state.blockedCount > 0);
    if(state.blockedCount > 0) blkEl.textContent = String(state.blockedCount);
  }

  if(!st || st.error || st.ok === false || st.available === false){
    pathEl.textContent = "—";
    setChromeStatus("sdot-neg", "Status unavailable");
    if(commitEl) commitEl.hidden = true;
    pendEl.hidden = true;
    return;
  }
  if(!st.running){
    pathEl.textContent = "detached";
    setChromeStatus("sdot-warn", "Daemon offline");
    if(commitEl) commitEl.hidden = true;
    pendEl.hidden = true;
    return;
  }

  const isHost = st.topology === "host";
  pathEl.textContent = !st.attached ? (isHost ? "Standby · Host 1-NIC" : "Standby · Inline 2-NIC") :
    st.in_if ? `${st.out_if} → ${st.in_if}` : `${st.out_if} (Host)`;
  const mode = st.running_mode;
  const [dotCls, label] = !st.attached ? ["sdot-warn", "XDP detached"] :
    st.health === "degraded" ? ["sdot-neg", "XDP degraded"] :
    st.health === "warming" ? ["sdot-warn", "Warming up"] :
    mode === "enforce" ? ["sdot-pos", "Enforce"] :
    mode === "observe" ? ["sdot-acc", "Observe"] : ["", "Mode unknown"];
  setChromeStatus(dotCls, label);

  const pending = st.pending_confirm === true || st.commit_preparing === true;
  const saving = pending && st.confirm_recovery === "saving";
  const recovering = pending && st.confirm_recovery && st.confirm_recovery !== "none";
  if(commitEl){
    commitEl.hidden = false;
    if(pending){
      commitEl.className = "commit-chip trial";
      const phase = st.commit_preparing ? (st.commit_preparation === "cancelling" ? "Cancelling" : "Preparing") :
        saving ? (st.persistence === "retrying" ? "Save retrying" : "Saving") :
        recovering ? "Recovering" : `Trial · ${Math.max(0, Math.ceil(st.confirm_remaining_s || 0))}s`;
      commitEl.innerHTML = `<span class="sdot sdot-warn"></span><span>${phase}</span>`;
    } else if(state.diffCount > 0){
      commitEl.className = "commit-chip dirty";
      commitEl.innerHTML = `<span class="sdot sdot-warn"></span><span>${state.diffCount} staged</span>`;
    } else {
      commitEl.className = "commit-chip";
      commitEl.innerHTML = state.diffCount === null ? "<span>Review</span>" :
        `<span class="sdot sdot-pos"></span><span>In sync</span>`;
    }
    commitEl.setAttribute("aria-label", `Configuration commit status, ${commitEl.textContent.trim()}`);
  }
  if(pending){
    pendEl.hidden = false;
    pendEl.textContent = st.commit_preparing ? "preparing" : saving ? "saving" : recovering ? "recovery" : "trial";
  } else if(state.diffCount > 0){
    pendEl.hidden = false;
    pendEl.textContent = String(state.diffCount);
  } else {
    pendEl.hidden = true;
  }

  function setChromeStatus(dot, label){
    if(stateEl.dataset.label === label) return;
    stateEl.dataset.label = label;
    stateEl.innerHTML = `<span class="sdot ${dot}" aria-hidden="true"></span><span>${label}</span>`;
  }
}

/* ── Navigation & Single-Snapshot Auto-Refresh ───────────────────────────── */
export function setNavCollapsed(collapsed){
  document.getElementById("app").classList.toggle("nav-collapsed", collapsed);
  const btn = document.querySelector(".nav-toggle");
  if(btn){
    const label = collapsed ? "Show sidebar" : "Hide sidebar";
    btn.setAttribute("aria-expanded", String(!collapsed));
    btn.setAttribute("aria-label", label);
    btn.title = `${label} (Ctrl+B)`;
  }
  try{ localStorage.setItem("lapis_nav", collapsed ? "collapsed" : "open"); }catch(_){}
}
export function toggleNavCollapsed(){
  setNavCollapsed(!document.getElementById("app").classList.contains("nav-collapsed"));
}

export function closeMobileNav(restoreFocus=false){
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("backdrop").classList.remove("open");
  const toggle = document.querySelector(".menu-toggle");
  toggle.setAttribute("aria-expanded", "false");
  document.getElementById("main-wrap").inert = false;
  if(restoreFocus) toggle.focus();
}

export function fmtRatePps(val, compactAt=1_000_000){
  if(!Number.isFinite(val)) return "—";
  if(val >= compactAt){
    const [scale, suffix] = val >= 1_000_000_000 ? [1_000_000_000, "G"] :
      val >= 1_000_000 ? [1_000_000, "M"] : [1_000, "k"];
    return `${(val / scale).toLocaleString("en-US", {maximumFractionDigits:1})}${suffix}`;
  }
  return val.toLocaleString("en-US", {maximumFractionDigits: val < 10 ? 1 : 0});
}


export function detectionState(mode){
  return [["Normal","sdot-pos",""], ["Suspect","sdot-warn","c-warn"], ["Attack","sdot-neg","c-neg"]][mode] ||
    ["Unavailable","","muted"];
}


export async function stageCommands(commands, generation){
  return api("POST", "/api/stage", {commands, generation});
}

export function fmtRevTime(epochSec){
  const sec = Number(epochSec);
  if(!Number.isFinite(sec) || sec <= 0) return "—";
  const d = new Date(sec * 1000);
  const pad = n => String(n).padStart(2, "0");
  const stamp = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - sec));
  const rel = diff < 60 ? "just now" : diff < 3600 ? `${Math.floor(diff / 60)}m ago` :
    diff < 86400 ? `${Math.floor(diff / 3600)}h ago` : `${Math.floor(diff / 86400)}d ago`;
  return `${stamp} (${rel})`;
}

