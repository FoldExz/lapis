import {
  MODEL_LABELS, MODEL_CLI, CLASS_NAMES, CLASS_LABEL, BLOCK_PROTOCOLS, REFL_SERVICES, modeLabels,
  pages, state, ui, vectorInfo, detectionState, esc, fmtNum, api, confirmModal, openDrawer, updateChrome,
} from "./core.js";
import { acceptSnapshot } from "./charts.js";

/* ═══════════════════════════════════════════════════════════════════════════
 * PAGE: Security Policies & DDoS (High-Density Matrix + Slide-Over Drawers)
 * ═══════════════════════════════════════════════════════════════════════════ */
export const configLabels = {
  mode:"Operating mode", window_ms:"Analysis window (ms)", settle_ms:"Settle time (ms)",
  ttl_ver:"Verification lifetime (seconds)", block0:"Initial block duration (seconds)", blockmax:"Maximum block duration (seconds)",
  probation:"Probation period (seconds)", flow_idle:"TCP idle timeout (seconds)",
  escalate:"Escalation windows", hh_mult:"Heavy hitter multiplier", flags:"Inspection policy",
  protected:"Protected IPv4 address", gateway:"Outside gateway IPv4 address", "outside-net":"Outside network",
  "outside-mask":"Outside subnet mask", "inside-net":"Inside network", "inside-mask":"Inside subnet mask",
  l3_normal:"Normal capacity", l3_suspect:"Suspect capacity", l3_attack:"Attack capacity",
  model:"Detection model", floor:"Detection floor (pps)", hh_min:"Heavy hitter minimum packets", reserve:"Verified traffic reserve (pps)",
};

export const ipPattern = "[0-9]{1,3}(?:[.][0-9]{1,3}){3}";
export const bucketNames = {
  l1v:"L1 · Verified sources", l1u:"L1 · Unverified sources", l2:"L2 · Prefix",
  l3:"L3 · New traffic", l4:"L4 · Total limit", "arp-known":"ARP · Known sources",
  "dns-unmatched":"DNS · Unmatched responses", "icmp-error":"ICMP · Error messages",
  "icmp-unpaired":"ICMP · Unmatched echo", challenge:"TCP · Challenge",
};
export const ruleFields = {
  "atk-ratio":"Attack ratio", "sus-ratio":"Suspect ratio",
  "atk-vs":"Attack verification success", "sus-vs":"Suspect verification success",
  "atk-pool":"Attack budget utilization", "sus-pool":"Suspect budget utilization",
};

export function field(label, command, value, options={}){
  const {type="number", min=0, max=4294967295, choices, hint, role=""}=options;
  const v = String(value ?? "");
  const roleAttr = role ? ` data-role="${esc(role)}"` : "";
  const attrs = `data-command="${esc(command)}" data-original="${esc(v)}"${roleAttr}`;
  const control = choices
    ? `<select ${attrs}>${Object.entries(choices).map(([key, text]) =>
        `<option value="${esc(key)}"${key === v ? " selected" : ""}>${esc(text)}</option>`).join("")}</select>`
    : `<input ${attrs} type="${type}" required value="${esc(v)}"
        ${type === "number" ? `min="${min}" max="${max}"` : `pattern="${ipPattern}" inputmode="decimal"`}>`;
  return `<label class="field"><span>${esc(label)}</span>${control}${hint ? `<small class="field-hint">${esc(hint)}</small>` : ""}</label>`;
}

export function bucketValues(value, configuredRate){
  const [period, slack] = String(value || "0,0").split(",").map(BigInt);
  return [configuredRate ?? (period ? Number(1000000000n / period) : 0), period ? Number(slack / period + 1n) : 0];
}

export function bucketLabel(value, configuredRate){
  if(value === undefined) return "—";
  const [rate, burst] = bucketValues(value, configuredRate ?? undefined);
  return `${fmtNum(rate)} pps · burst ${fmtNum(burst)}`;
}

export function bucketFields(target, protocol, value, configuredRate){
  const [rate, burst] = bucketValues(value, configuredRate);
  const command = `gcra ${target}${protocol ? " " + protocol : ""}`;
  return `<div class="drawer-bucket" data-bucket="${esc(command)}">
    <h4>${esc(bucketNames[target])}</h4><div class="grid-2">
    ${field("Rate limit (pps)", "", rate, {max:target === "l3" || target === "l4" ? 1e8 : 1e9, role:target === "l3" ? "budget-l3" : target === "l4" ? "budget-l4" : ""})}
    ${field("Burst (packets)", "", burst)}</div></div>`;
}


export function activeExceptions(cfg){
  if(!cfg) return [];
  return Object.keys(cfg)
    .filter(k => k.startsWith("allow_"))
    .sort((a, b) => Number(a.slice(6)) - Number(b.slice(6)))
    .map(key => {
      const [net="0.0.0.0", mask="0.0.0.0"] = String(cfg[key] || "0.0.0.0,0.0.0.0").split(",");
      return {slot:key, net, mask, label:`${net} / ${mask}`};
    })
    .filter(x => !(x.net === "0.0.0.0" && x.mask === "0.0.0.0"));
}

export function activeReflPorts(cfg){
  if(!cfg) return [];
  return Object.keys(cfg)
    .filter(k => k.startsWith("refl_"))
    .sort((a, b) => Number(a.slice(5)) - Number(b.slice(5)))
    .map(k => Number(cfg[k] || 0))
    .filter(p => Number.isFinite(p) && p > 0);
}

export function dynListState(form){
  const allowEl = form?.querySelector('[data-dyn-list="allow"]');
  if(allowEl){
    const rows = [...allowEl.querySelectorAll(".dyn-row")].map(r => [
      r.querySelector('[data-dyn-field="net"]').value.trim(),
      r.querySelector('[data-dyn-field="mask"]').value.trim(),
    ]);
    const incomplete = rows.some(([n, m]) => !n || !m || (n === "0.0.0.0" && m === "0.0.0.0"));
    const keys = rows.map(([n, m]) => `${n}/${m}`);
    const dup = new Set(keys).size !== keys.length;
    return {kind:"allow", cap:Number(allowEl.dataset.capacity || 0), rows, incomplete, dup};
  }
  const reflEl = form?.querySelector('[data-dyn-list="refl"]');
  if(reflEl){
    const rows = [...reflEl.querySelectorAll(".dyn-row")].map(r =>
      r.querySelector('[data-dyn-field="port"]').value.trim()
    );
    const incomplete = rows.some(p => !p || Number(p) <= 0 || Number(p) > 65535);
    const nums = rows.map(p => String(Number(p)));
    const dup = new Set(nums).size !== nums.length;
    return {kind:"refl", cap:Number(reflEl.dataset.capacity || 0), rows, incomplete, dup};
  }
  return null;
}

export function formCommands(form){
  const commands = [];
  for(const row of form.querySelectorAll("[data-bucket]")){
    const inputs = [...row.querySelectorAll("input")];
    if(inputs.some(el => el.value !== el.dataset.original))
      commands.push(`SET ${row.dataset.bucket} ${inputs.map(el => el.value).join(" ")}`);
  }
  for(const el of form.querySelectorAll("[data-command]")){
    if(el.dataset.command && el.value !== el.dataset.original)
      commands.push(`SET ${el.dataset.command} ${el.value}`);
  }
  const dyn = dynListState(form);
  if(dyn && !dyn.incomplete && !dyn.dup){
    if(dyn.kind === "allow"){
      for(let i = 0; i < dyn.cap; i++){
        const [net, mask] = i < dyn.rows.length ? dyn.rows[i] : ["0.0.0.0", "0.0.0.0"];
        const desired = `${net},${mask}`;
        const current = String(state.config?.[`allow_${i}`] || "0.0.0.0,0.0.0.0");
        if(desired !== current) commands.push(`SET allow ${i} ${net} ${mask}`);
      }
    } else if(dyn.kind === "refl"){
      for(let i = 0; i < dyn.cap; i++){
        const port = i < dyn.rows.length ? String(Number(dyn.rows[i])) : "0";
        const current = String(Number(state.config?.[`refl_${i}`] || 0));
        if(port !== current) commands.push(`SET refl-port ${i} ${port}`);
      }
    }
  }
  return commands;
}

export function permilleHint(key, val){
  const n = Number(val);
  if(!Number.isFinite(n) || n < 0) return "Disabled (-1)";
  return key.endsWith("ratio") ? `${(n / 1000).toFixed(2)}x baseline` : `${(n / 10).toFixed(1)}%`;
}

export function updateL4BudgetMeter(form){
  const box = form?.querySelector("#l4-budget-meter");
  if(!box) return;
  const reserve = Number(form.querySelector('[data-role="budget-reserve"]')?.value || 0);
  const l3 = Number(form.querySelector('[data-role="budget-l3"]')?.value || 0);
  const l4 = Number(form.querySelector('[data-role="budget-l4"]')?.value || 0);
  const sum = l3 + reserve;
  const over = l4 > 0 && sum > l4;
  const pct = l4 > 0 ? Math.min(100, Math.round((sum / l4) * 100)) : 0;
  const cls = over ? "neg" : pct >= 85 ? "warn" : "pos";
  const msg = l4 <= 0 ? "L4 total limit disabled (0 pps)"
    : over ? `Exceeds L4 by ${fmtNum(sum - l4)} pps (L4 budget invariant requires L3 + Reserve <= L4)`
    : `${fmtNum(sum)} / ${fmtNum(l4)} pps allocated (${pct}% of L4)`;
  box.innerHTML = `
    <div class="cap-nums">
      <span class="sec">L4 budget invariant (L3 + Reserve &lt;= L4)</span>
      <span class="${over ? "c-neg" : pct >= 85 ? "c-warn" : "c-pos"}">${esc(msg)}</span>
    </div>
    <progress class="cap-prog cap-${cls}" max="100" value="${over ? 100 : pct}" aria-label="L4 budget allocation"></progress>`;
}

export function syncDynControls(form){
  const list = form?.querySelector("[data-dyn-list]");
  if(!list) return;
  const cap = Number(list.dataset.capacity || 0);
  const count = list.querySelectorAll(".dyn-row").length;
  const addBtn = form.querySelector('[data-action="dyn-add-allow"], [data-action="dyn-add-refl"]');
  const capHint = document.getElementById("dyn-cap-hint");
  const empty = list.querySelector(".dyn-empty");
  if(empty) empty.hidden = count > 0;
  if(addBtn) addBtn.disabled = (state.status?.pending_confirm === true || state.status?.commit_preparing === true) || count >= cap;
  if(capHint){
    capHint.hidden = count < cap;
    capHint.textContent = count >= cap ? `Maximum ${cap} entries reached` : "";
  }
}

export function updateDrawerCounter(form){
  if(!form || form.dataset.saving) return;
  const dyn = dynListState(form);
  const count = formCommands(form).length;
  const submit = document.getElementById("drawer-submit");
  const status = document.getElementById("drawer-status");
  const invalidDyn = Boolean(dyn && (dyn.incomplete || dyn.dup));
  if(submit) submit.disabled = invalidDyn || count === 0 || (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  if(status){
    status.textContent = dyn?.dup ? "Remove duplicate entries before staging"
      : dyn?.incomplete ? "Complete all entries or remove blank rows"
      : count === 0 ? "No pending field edits"
      : `${count} change${count === 1 ? "" : "s"} ready to stage`;
  }
  syncDynControls(form);
  updateL4BudgetMeter(form);
}


export function classHasDiff(clsIdx){
  if(!state.review) return false;
  const runC = (state.review.running?.classes || []).find(r => Number(r.class) === clsIdx);
  const candC = (state.review.candidate?.classes || []).find(r => Number(r.class) === clsIdx);
  if(!runC || !candC) return false;
  return ["model","floor","hh_min","l3","l4","reserve","l1v","l1u","l2","l3g","l4g","rule"].some(k => String(runC[k]) !== String(candC[k]));
}

export function liveModeBadge(clsName){
  const row = state.status?.attached && state.modes.find(x => x.class === clsName);
  const [label, dot, tone] = detectionState(row?.mode_num);
  return `<span class="status-inline ${tone}"><span class="sdot ${dot}" aria-hidden="true"></span>${label}</span>`;
}


export function updatePolicyLiveCells(){
  if(ui.currentPage !== "config") return;
  const mode = document.getElementById("policy-running-mode");
  if(mode) mode.innerHTML = runningPolicyMode();
  for(const cls of CLASS_NAMES){
    const cell = document.getElementById(`pol-live-${cls}`);
    if(cell) cell.innerHTML = liveModeBadge(cls);
  }
}

export function runningPolicyMode(){
  const mode = state.status?.running ? state.status.running_mode : null;
  const dot = mode === "enforce" ? "sdot-pos" : mode === "observe" ? "sdot-acc" : "";
  return `<span class="sdot ${dot}" aria-hidden="true"></span>${esc(modeLabels[mode] || "Unavailable")}`;
}

export function openProtocolDrawer(cls){
  const data = state.config;
  if(!data) return;
  const idx = CLASS_NAMES.indexOf(cls);
  const c = (data.classes || []).find(row => Number(row.class) === idx);
  if(!c) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const rules = String(c.rule || "").split(",");
  const buckets = {l1v:"l1v", l1u:"l1u", l2:"l2", l3:"l3g", l4:"l4g"};
  const modeLive = liveModeBadge(cls);
  const modelMax = Number(data.model_max ?? (MODEL_CLI.length - 1));
  const modelChoices = Object.fromEntries(MODEL_CLI.filter((_, i) => i <= modelMax).map((key, i) => [key, MODEL_LABELS[i]]));

  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <div class="row">${modeLive}</div>
        <div class="drawer-section">
          <div class="drawer-sec-title">Detection & core limits</div>
          <div class="grid-2">
            ${field(configLabels.model, `model ${cls}`, MODEL_CLI[Number(c.model)], {choices:modelChoices})}
            ${field(configLabels.floor, `floor ${cls}`, c.floor, {max:100000000})}
            ${field(configLabels.reserve, `reserve ${cls}`, c.reserve, {role:"budget-reserve"})}
            ${field(configLabels.hh_min, `hh ${cls} min`, c.hh_min)}
          </div>
          <div id="l4-budget-meter" class="drawer-meter"></div>
        </div>

        <details class="drawer-details">
          <summary><span>Packet rate budgets (GCRA L1–L4)</span><span class="mono muted">5 buckets</span></summary>
          <div class="drawer-details-body">
            <p class="field-hint">L3 plus verified reserve must fit within L4. Set rate to 0 to disable a bucket.</p>
            ${Object.entries(buckets).map(([key, source]) => bucketFields(key, cls, c[source], ["l3","l4"].includes(key) ? c[key] : undefined)).join("")}
          </div>
        </details>

        <details class="drawer-details">
          <summary><span>LAPIS-R rule thresholds</span><span class="mono muted">permille</span></summary>
          <div class="drawer-details-body">
            <p class="field-hint">Values in permille (1000 = 1.0x or 100%). Use -1 to disable a check.</p>
            <div class="grid-2">${Object.entries(ruleFields).map(([key, label], i) =>
              field(label, `rule ${cls} ${key}`, rules[i], {min:-1, max:key.endsWith("ratio") ? 100000 : 1000, hint:permilleHint(key, rules[i])})).join("")}</div>
          </div>
        </details>
      </fieldset>
    </form>`;

  openDrawer({
    title: `<span>${esc(CLASS_LABEL[cls])} DDoS & detection profile</span>`,
    subtitle: "Staged edits write to Candidate datastore until confirmed in Review & commit",
    body,
    footer: `
      <span class="drawer-status" id="drawer-status" role="status">No pending field edits</span>
      <div class="row">
        <button type="button" class="btn btn-sec" data-action="close-drawer">Cancel</button>
        <button type="submit" form="drawer-form" id="drawer-submit" class="btn btn-pri" disabled>Stage to candidate</button>
      </div>`,
    onOpen: () => updateL4BudgetMeter(document.getElementById("drawer-form")),
  });
}

export function drawerFooter(){
  return `
    <span class="drawer-status" id="drawer-status" role="status">No pending field edits</span>
    <div class="row">
      <button type="button" class="btn btn-sec" data-action="close-drawer">Cancel</button>
      <button type="submit" form="drawer-form" id="drawer-submit" class="btn btn-pri" disabled>Stage to candidate</button>
    </div>`;
}

export function trialNotice(blocked){
  if (blocked && state.status?.commit_preparing) {
    return '<div class="notice">Preparing a policy trial. Wait or cancel preparation in Commit before editing.</div>';
  }
  if (blocked && state.status?.confirm_recovery === "saving") {
    return '<div class="notice">The confirmed policy is active. Wait for saving to finish in Commit before editing.</div>';
  }
  return blocked ? '<div class="notice">Trial commit active. Confirm or revert the trial in Commit before editing.</div>' : "";
}

export function openGatesDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const flags = data.flags_parsed || {};
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <div class="drawer-section">
          ${field("Operating mode", "mode", data.mode, {choices:{observe:"Observe (monitor & alert only)", enforce:"Enforce (active drop & rate-limit)"}})}
          ${field("TCP SYN challenge gate", "flag challenge", +flags.challenge, {choices:{0:"Disabled",1:"Active — challenge unverified TCP"}, hint:"Verifies source authenticity before admitting TCP flows under load."})}
          ${field("Unregistered inbound UDP", "flag udp-defdrop", +flags.udp_default_drop, {choices:{0:"Allow all inbound UDP",1:"Drop unless matching outbound request or registered server"}})}
          ${field("Other IPv4 protocols", "flag drop-unsup", +flags.unsupported_drop, {choices:{0:"Pass through",1:"Drop unsupported IPv4 protocols"}, hint:"Applies to the protected target in Enforce; can drop routing or tunnel protocols such as OSPF and GRE."})}
        </div>
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>Mode & inspection gates</span>",
    subtitle: "Operating mode and L3 / L4 protocol admission checks",
    body,
    footer: drawerFooter(),
  });
}

export function openZonesDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <div class="drawer-section">
          <div class="drawer-sec-title">Protected host & gateway</div>
          <div class="grid-2">
            ${field(configLabels.protected, "ip protected", data.protected, {type:"text", hint:"Review UDP services after changing this address."})}
            ${field(configLabels.gateway, "ip gateway", data.gateway, {type:"text"})}
          </div>
        </div>
        <div class="drawer-section">
          <div class="drawer-sec-title">Outside & inside zone subnets</div>
          <div class="grid-2">${["outside-net","outside-mask","inside-net","inside-mask"].map(k => field(configLabels[k], `ip ${k}`, data[k], {type:"text"})).join("")}</div>
        </div>
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>Protected host & zone subnets</span>",
    subtitle: "Address boundaries for ingress / egress direction and bogon validation",
    body,
    footer: drawerFooter(),
  });
}

export function renderAllowRow(net="", mask=""){
  return `<div class="dyn-row dyn-allow-row">
    <label class="field"><span>Network</span><input type="text" data-dyn-field="net" required pattern="${ipPattern}" inputmode="decimal" placeholder="198.18.0.0" value="${esc(net)}"></label>
    <label class="field"><span>Subnet mask</span><input type="text" data-dyn-field="mask" required pattern="${ipPattern}" inputmode="decimal" placeholder="255.255.255.0" value="${esc(mask)}"></label>
    <button type="button" class="btn btn-sec btn-sm" data-action="dyn-remove">Remove</button>
  </div>`;
}

export function openExceptionsDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const cap = Object.keys(data).filter(k => k.startsWith("allow_")).length;
  const items = activeExceptions(data);
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <p class="field-hint">Subnets here bypass bogon source validation on the Outside interface. Blocklist rules and rate limits still apply.</p>
        <div class="dyn-list" id="allow-editor" data-dyn-list="allow" data-capacity="${cap}">
          ${items.map(item => renderAllowRow(item.net, item.mask)).join("")}
          <div class="dyn-empty"${items.length ? " hidden" : ""}>No source exceptions configured</div>
        </div>
        <div class="dyn-actions">
          <button type="button" class="btn btn-sec btn-sm" data-action="dyn-add-allow">Add exception</button>
          <span class="field-hint" id="dyn-cap-hint" hidden></span>
        </div>
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>Source exceptions</span>",
    subtitle: "Subnets exempt from Outside bogon source drops",
    body,
    footer: drawerFooter(),
    onOpen: () => syncDynControls(document.getElementById("drawer-form")),
  });
}

export function renderReflRow(port=""){
  const n = Number(port);
  const svc = n > 0 ? (REFL_SERVICES[n] || "UDP service") : "Enter port 1–65535";
  return `<div class="dyn-row dyn-refl-row">
    <label class="field"><span>UDP port</span><input type="number" data-dyn-field="port" required min="1" max="65535" placeholder="123" value="${esc(port)}"></label>
    <span class="dyn-refl-svc">${esc(svc)}</span>
    <button type="button" class="btn btn-sec btn-sm" data-action="dyn-remove">Remove</button>
  </div>`;
}

export function openReflectionDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const cap = Object.keys(data).filter(k => k.startsWith("refl_")).length;
  const ports = activeReflPorts(data);
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <p class="field-hint">Inbound UDP packets from these source ports are treated as amplification traffic unless matched to an outbound request.</p>
        <div class="dyn-list" id="refl-editor" data-dyn-list="refl" data-capacity="${cap}">
          ${ports.map(port => renderReflRow(port)).join("")}
          <div class="dyn-empty"${ports.length ? " hidden" : ""}>No reflection ports configured</div>
        </div>
        <div class="dyn-actions">
          <button type="button" class="btn btn-sec btn-sm" data-action="dyn-add-refl">Add port</button>
          <span class="field-hint" id="dyn-cap-hint" hidden></span>
        </div>
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>UDP reflection ports</span>",
    subtitle: "Source ports monitored for amplification attacks",
    body,
    footer: drawerFooter(),
    onOpen: () => syncDynControls(document.getElementById("drawer-form")),
  });
}

export function openTimersDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const timers = {
    window_ms:["window-ms",100,60000], settle_ms:["settle-ms",1,1000],
    ttl_ver:["ttl verified",1,86400], block0:["ttl block-min",1,86400], blockmax:["ttl block-max",1,86400],
    probation:["ttl probation",1,86400], flow_idle:["flow-idle",1,86400],
    escalate:["escalate",1,360], hh_mult:["hh mult",1,100],
  };
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <div class="grid-2">${Object.entries(timers).map(([key, [cmd, min, max]]) => field(configLabels[key], cmd, data[key], {min, max})).join("")}</div>
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>Global timing & escalation</span>",
    subtitle: "Detection windows, block backoff TTLs, and heavy-hitter multipliers",
    body,
    footer: drawerFooter(),
  });
}

export function openScalingDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <p class="field-hint">L3 new-traffic capacity scaling in permille (1–1000), monotonic from Normal &gt;= Suspect &gt;= Attack.</p>
        <div class="grid-3">${["normal","suspect","attack"].map(level =>
          field(configLabels[`l3_${level}`], `l3-scale ${level}`, data[`l3_${level}`], {min:1, max:1000})).join("")}</div>
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>L3 attack capacity scaling</span>",
    subtitle: "Dynamic L3 budget multiplier across detection states",
    body,
    footer: drawerFooter(),
  });
}

export function openSpecialBucketsDrawer(){
  const data = state.config;
  if(!data) return;
  const blocked = (state.status?.pending_confirm === true || state.status?.commit_preparing === true);
  const specialKeys = Object.keys(bucketNames).filter(k => !k.startsWith("l"));
  const body = `
    <form id="drawer-form" data-form="drawer-stage">
      <fieldset ${blocked ? "disabled" : ""} class="drawer-fieldset">
        ${trialNotice(blocked)}
        <p class="field-hint">Dedicated GCRA policers for ARP, unmatched DNS responses, ICMP errors, and TCP challenges.</p>
        ${specialKeys.map(key => bucketFields(key, "", data[key])).join("")}
      </fieldset>
    </form>`;
  openDrawer({
    title: "<span>Special traffic GCRA buckets</span>",
    subtitle: "Rate and burst limits for auxiliary protocol paths",
    body,
    footer: drawerFooter(),
  });
}

pages.config = async function(gen, signal){
  const [review, snap] = await Promise.all([
    api("GET", "/api/review", null, signal),
    api("GET", "/api/snapshot", null, signal),
  ]);
  if(gen !== ui.navGen || review.aborted || snap.aborted) return;
  if(snap.ok !== false) acceptSnapshot(snap);

  if(review.ok){
    state.review = review;
    state.config = review.candidate;
    state.status = review.status;
    state.diffCount = changeRows(review).length;
    state.reviewFetchedAt = Date.now();
    updateChrome(state.status);
  } else {
    const [cfg, st] = await Promise.all([api("GET", "/api/config", null, signal), api("GET", "/api/status", null, signal)]);
    if(gen !== ui.navGen || cfg.aborted || st.aborted) return;
    state.review = null;
    state.config = cfg;
    state.status = st;
    state.diffCount = null;
    updateChrome(st);
    if(!cfg.ok || !cfg.generation){
      document.getElementById("page-content").innerHTML = `<div class="page-head">
        <h1 class="page-title">DDoS policy</h1>
        <button type="button" class="btn btn-sec" data-action="nav" data-page="config">Reload policy</button>
        </div><div class="notice" role="alert">Candidate policy unavailable. Check the LAPIS daemon and reload.</div>`;
      return;
    }
  }
  renderPolicy();
  if(ui.showSourceExceptions){
    ui.showSourceExceptions = false;
    ui.policyView = "services";
    renderPolicy();
    openExceptionsDrawer();
  } else if(ui.openProtoAfterNav){
    const targetCls = ui.openProtoAfterNav;
    ui.openProtoAfterNav = null;
    ui.policyView = "matrix";
    renderPolicy();
    openProtocolDrawer(targetCls);
  }
};

export function renderPolicy(){
  const data = state.config;
  const st = state.status || {};
  const runCfg = state.review?.running || data;
  const blocked = st.pending_confirm === true || st.commit_preparing === true;
  const flags = data.flags_parsed || {};
  const runFlags = runCfg.flags_parsed || flags;
  const isCandEnforce = data.mode === "enforce";
  const strictAlready = isCandEnforce && flags.challenge && flags.udp_default_drop && flags.unsupported_drop;
  const diffCount = state.diffCount || 0;
  const views = [["matrix","Vectors & thresholds"],["services","Services & exceptions"],["tuning","Global limits"]];
  const activeView = ui.policyView === "network" ? "services" : ui.policyView;

  const controlBarHtml = `
    <div class="control-strip" aria-label="Candidate policy">
      <div class="mode-readout">
        <span>Running mode</span>
        <strong class="status-inline" id="policy-running-mode">${runningPolicyMode()}</strong>
      </div>
      <div class="mode-readout">
        <span id="candidate-mode-label">Candidate mode</span>
        <div class="seg-group" role="group" aria-labelledby="candidate-mode-label">
          <button type="button" class="seg-btn" data-action="quick-mode" data-mode="observe" aria-pressed="${!isCandEnforce}" ${blocked ? "disabled" : ""}>
            <span class="sdot sdot-warn"></span>Observe
          </button>
          <button type="button" class="seg-btn" data-action="quick-mode" data-mode="enforce" aria-pressed="${isCandEnforce}" ${blocked ? "disabled" : ""}>
            <span class="sdot sdot-pos"></span>Enforce
          </button>
        </div>
      </div>
      <details class="policy-gates"${document.querySelector(".policy-gates")?.open ? " open" : ""}>
        <summary>Candidate gates and presets</summary>
        <div class="policy-gates-body">
        <div class="gate-inline">
          <span class="gate-item"><span class="sdot ${flags.challenge ? "sdot-acc" : ""}"></span>TCP challenge${flags.challenge !== runFlags.challenge ? '<span class="delta-mark">*</span>' : ""}</span>
          <span class="gate-item"><span class="sdot ${flags.udp_default_drop ? "sdot-pos" : ""}"></span>UDP default-drop${flags.udp_default_drop !== runFlags.udp_default_drop ? '<span class="delta-mark">*</span>' : ""}</span>
          <span class="gate-item"><span class="sdot ${flags.unsupported_drop ? "sdot-pos" : ""}"></span>Other IPv4 drop${flags.unsupported_drop !== runFlags.unsupported_drop ? '<span class="delta-mark">*</span>' : ""}</span>
        </div>
        <div class="row">
          ${!strictAlready ? `<button type="button" class="btn btn-sec btn-sm" data-action="stage-strict" ${blocked ? "disabled" : ""}>Strict preset</button>` : ""}
          <button type="button" class="btn btn-sec btn-sm" data-action="edit-gates" ${blocked ? "disabled" : ""}>Edit gates</button>
        </div>
        </div>
      </details>
    </div>`;

  let viewHtml = "";
  if(ui.policyView === "matrix"){
    const protoRows = CLASS_NAMES.map((cls, idx) => {
      const c = (data.classes || []).find(row => Number(row.class) === idx) || {};
      const [l3Rate] = bucketValues(c.l3g, c.l3 !== undefined ? Number(c.l3) : undefined);
      const [l4Rate] = bucketValues(c.l4g, c.l4 !== undefined ? Number(c.l4) : undefined);
      const reserve = Number(c.reserve || 0);
      const alloc = l3Rate + reserve;
      const pct = l4Rate > 0 ? Math.min(100, Math.round((alloc / l4Rate) * 100)) : 0;
      const over = l4Rate > 0 && alloc > l4Rate;
      const barCls = over ? "neg" : pct >= 85 ? "warn" : "";
      const dirty = classHasDiff(idx);
      const vi = vectorInfo(cls);
      return `<tr role="row" class="${dirty ? "row-modified" : ""}">
        <th scope="row" role="rowheader" class="matrix-vector">
          <span class="proto-name">${esc(vi.label)}</span><span class="matrix-layer">${esc(vi.layer)}</span>${dirty ? '<span class="delta-mark">Draft</span>' : ""}
        </th>
        <td role="cell" id="pol-live-${cls}" data-label="Live state">${liveModeBadge(cls)}</td>
        <td role="cell" data-label="Candidate engine">${esc(MODEL_LABELS[Number(c.model)] || "Unknown")}</td>
        <td role="cell" data-label="Floor (pps)" class="num">${esc(fmtNum(c.floor || 0))}</td>
        <td role="cell" data-label="L3 / L4 (pps)">
          <div class="cap-wrap">
            <div class="cap-nums">
              <span>${esc(fmtNum(l3Rate))} / ${esc(fmtNum(l4Rate))}</span>
              <span class="${over ? "c-neg" : "muted"}">${l4Rate > 0 ? `${pct}%` : "off"}</span>
            </div>
            <progress class="cap-prog ${barCls ? `cap-${barCls}` : ""}" max="100" value="${over ? 100 : pct}" aria-label="L4 budget allocation"></progress>
          </div>
        </td>
        <td role="cell" data-label="Reserve (pps)" class="num">${esc(fmtNum(reserve))}</td>
        <td role="cell" class="num matrix-action"><button type="button" class="btn btn-sec btn-sm" data-action="edit-protocol" data-cls="${cls}" aria-label="Configure ${esc(vi.label)}">Configure</button></td>
      </tr>`;
    }).join("");

    viewHtml = `
      <section class="card" aria-labelledby="h-proto-matrix">
        <div class="card-head">
          <div>
            <h2 class="card-title" id="h-proto-matrix">Detection and packet budgets</h2>
            <div class="card-sub">Live class state alongside candidate engines and rate limits</div>
          </div>
          <span class="mono muted">Target: ${esc(data.protected || "—")}</span>
        </div>
        <div class="table-wrap matrix-wrap">
          <table class="policy-table matrix-table" role="table">
            <thead role="rowgroup">
              <tr role="row"><th scope="col">Class</th><th scope="col">Live state</th><th scope="col">Candidate engine</th><th scope="col" class="num">Floor (pps)</th><th scope="col">L3 / L4 (pps)</th><th scope="col" class="num">Reserve (pps)</th><th scope="col" class="num">Action</th></tr>
            </thead>
            <tbody role="rowgroup">${protoRows}</tbody>
          </table>
        </div>
      </section>`;
  } else if(ui.policyView === "services" || ui.policyView === "network"){
    /* Unified Protected Target, UDP Service Policy (svc_policy), Source Exceptions & Reflection Ports */
    const liveSvcs = new Map((state.review?.running_services || []).map(s => [serviceKey(s), s]));
    const draftSvcs = new Map((state.review?.candidate_services || []).map(s => [serviceKey(s), s]));
    const allSvcKeys = [...new Set([...liveSvcs.keys(), ...draftSvcs.keys()])];
    const svcDisabled = blocked ? "disabled" : "";
    const svcRows = allSvcKeys.map(key => {
      const s = draftSvcs.get(key) || liveSvcs.get(key);
      const removed = !draftSvcs.has(key);
      const added = !liveSvcs.has(key);
      const updated = !removed && !added && liveSvcs.get(key).role !== s.role;
      const modified = removed || added || updated;
      const stHtml = removed
        ? '<span class="status-inline c-neg"><span class="sdot sdot-neg"></span><span>Pending removal</span></span>'
        : added
          ? '<span class="status-inline c-acc"><span class="sdot sdot-acc"></span><span>Pending addition</span></span>'
          : updated
            ? '<span class="status-inline c-warn"><span class="sdot sdot-warn"></span><span>Pending update</span></span>'
            : '<span class="status-inline"><span class="sdot sdot-pos"></span><span>Active</span></span>';
      return `<tr class="${modified ? "row-modified" : ""}">
        <td class="mono" data-label="Protected IP">${esc(s.ip || "—")}</td>
        <td class="num" data-label="Port">${esc(s.port || "—")}</td>
        <td class="mono muted" data-label="Proto">${esc(String(s.proto || "—").toUpperCase())}</td>
        <td class="mono" data-label="Role">${esc(s.role || "—")}</td>
        <td data-label="Status">${stHtml}</td>
        <td class="num svc-action" data-label="Action">${draftSvcs.has(key) ?
          `${s.proto === "udp" && s.ip === data.protected ?
            `<button type="button" class="btn-link" ${svcDisabled} data-action="edit-service" data-port="${esc(s.port)}" data-role="${esc(s.role)}">Edit</button> · ` : ""}
          <button type="button" class="btn-link c-neg" ${svcDisabled}
            data-action="del-service" data-ip="${esc(s.ip)}" data-port="${esc(s.port)}" data-proto="${esc(s.proto)}">Remove</button>` :
          `<button type="button" class="btn-link" ${svcDisabled}
            data-action="restore-service" data-ip="${esc(s.ip)}" data-port="${esc(s.port)}" data-proto="${esc(s.proto)}" data-role="${esc(s.role)}">Restore</button>`}</td>
      </tr>`;
    }).join("") || '<tr><td colspan="6"><div class="empty">No registered UDP services</div></td></tr>';

    const candAllow = activeExceptions(data);
    const runAllow = activeExceptions(runCfg);
    const candAllowMap = new Map(candAllow.map(x => [x.label, x]));
    const runAllowMap = new Map(runAllow.map(x => [x.label, x]));
    const allowKeys = [...new Set([...candAllow.map(x => x.label), ...runAllow.map(x => x.label)])];
    const allowRows = allowKeys.map(label => {
      const item = candAllowMap.get(label) || runAllowMap.get(label);
      const inCand = candAllowMap.has(label);
      const inRun = runAllowMap.has(label);
      const modified = inCand !== inRun;
      const stHtml = !inCand
        ? '<span class="status-inline c-neg"><span class="sdot sdot-neg"></span><span>Pending removal</span></span>'
        : !inRun
          ? '<span class="status-inline c-acc"><span class="sdot sdot-acc"></span><span>Pending addition</span></span>'
          : '<span class="status-inline"><span class="sdot sdot-pos"></span><span>Active</span></span>';
      return `<tr class="${modified ? "row-modified" : ""}">
        <td class="mono">${esc(item.net)}</td>
        <td class="mono sec">${esc(item.mask)}</td>
        <td>${stHtml}</td>
      </tr>`;
    }).join("");

    const candRefl = activeReflPorts(data);
    const runRefl = activeReflPorts(runCfg);
    const candReflSet = new Set(candRefl);
    const runReflSet = new Set(runRefl);
    const reflPorts = [...new Set([...candRefl, ...runRefl])];
    const reflRows = reflPorts.map(port => {
      const inCand = candReflSet.has(port);
      const inRun = runReflSet.has(port);
      const modified = inCand !== inRun;
      const svc = REFL_SERVICES[port] || "UDP service";
      const stHtml = !inCand
        ? '<span class="status-inline c-neg"><span class="sdot sdot-neg"></span><span>Pending removal</span></span>'
        : !inRun
          ? '<span class="status-inline c-acc"><span class="sdot sdot-acc"></span><span>Pending addition</span></span>'
          : '<span class="status-inline"><span class="sdot sdot-acc"></span><span>Monitored</span></span>';
      return `<tr class="${modified ? "row-modified" : ""}">
        <td class="mono">${esc(port)}</td>
        <td class="sec">${esc(svc)}</td>
        <td>${stHtml}</td>
      </tr>`;
    }).join("");

    viewHtml = `
      <section class="card" aria-labelledby="h-svc-list">
        <div class="card-head">
          <div>
            <h2 class="card-title" id="h-svc-list">Protected UDP services</h2>
            <div class="card-sub">Explicit server and client UDP ports on ${esc(data.protected || "protected host")} (${flags.udp_default_drop ? "unregistered inbound UDP is dropped" : "unregistered inbound UDP is allowed"})</div>
          </div>
          <span class="mono muted">${allSvcKeys.length} entries</span>
        </div>
        <div class="card-body">
          <form class="form-inline" data-form="add-service">
            <input type="hidden" id="svc-ip" value="${esc(data.protected || "")}">
            <input type="hidden" id="svc-proto" value="udp">
            <div class="field compact-field">
              <label for="svc-port">UDP port</label>
              <input id="svc-port" type="number" required placeholder="53" min="1" max="65535">
            </div>
            <div class="field compact-field">
              <label for="svc-role">Role</label>
              <select id="svc-role"><option value="server">Server</option><option value="client">Client</option><option value="both">Both</option></select>
            </div>
            <button type="submit" class="btn btn-pri" ${svcDisabled}>Stage port</button>
          </form>
        </div>
        <div class="table-wrap divider-top">
          <table class="policy-table svc-table">
            <thead><tr><th>Protected IP</th><th class="num">Port</th><th>Proto</th><th>Role</th><th>Status</th><th class="num">Action</th></tr></thead>
            <tbody>${svcRows}</tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div><h2 class="card-title">Protected host & zone subnets</h2><div class="card-sub">Address boundaries for ingress/egress classification and bogon checks</div></div>
          <button type="button" class="btn btn-sec btn-sm" data-action="edit-zones" ${svcDisabled}>Edit</button>
        </div>
        <div class="table-wrap">
          <table class="policy-table">
            <thead><tr><th>Parameter</th><th>IPv4 / Mask</th><th class="num">Status</th></tr></thead>
            <tbody>
              ${[["protected","Protected host"],["gateway","Outside gateway"],["outside-net","Outside network"],["outside-mask","Outside subnet mask"],["inside-net","Inside network"],["inside-mask","Inside subnet mask"]].map(([k, lbl]) => {
                const dirty = data[k] !== runCfg[k];
                return `<tr class="${dirty ? "row-modified" : ""}"><td>${esc(lbl)}</td><td class="mono">${esc(data[k] || "—")}</td><td class="num">${dirty ? '<span class="c-warn mono">draft</span>' : '<span class="mono muted">synced</span>'}</td></tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </section>

      <div class="grid-2">
        <section class="card">
          <div class="card-head">
            <div><h2 class="card-title">Source exceptions (bogon allowlist)</h2><div class="card-sub">Exempt from bogon drops; blocklist and rate limits still apply</div></div>
            <div class="row">
              <span class="mono muted">${candAllow.length} active</span>
              <button type="button" class="btn btn-sec btn-sm" data-action="edit-exceptions" ${svcDisabled}>Edit</button>
            </div>
          </div>
          <div class="table-wrap"><table class="policy-table">
            <thead><tr><th>Network</th><th>Mask</th><th>Status</th></tr></thead>
            <tbody>${allowRows || '<tr><td colspan="3"><div class="empty">No source exceptions configured</div></td></tr>'}</tbody>
          </table></div>
        </section>
        <section class="card">
          <div class="card-head">
            <div><h2 class="card-title">UDP reflection ports</h2><div class="card-sub">Source ports monitored for amplification attacks</div></div>
            <div class="row">
              <span class="mono muted">${candRefl.length} monitored</span>
              <button type="button" class="btn btn-sec btn-sm" data-action="edit-reflection" ${svcDisabled}>Edit</button>
            </div>
          </div>
          <div class="table-wrap"><table class="policy-table">
            <thead><tr><th>UDP port</th><th>Service</th><th>Status</th></tr></thead>
            <tbody>${reflRows || '<tr><td colspan="3"><div class="empty">No reflection ports configured</div></td></tr>'}</tbody>
          </table></div>
        </section>
      </div>`;
  } else {
    const timerRows = [
      ["window_ms", "ms"], ["settle_ms", "ms"], ["ttl_ver", "s"],
      ["block0", "s"], ["blockmax", "s"], ["probation", "s"],
      ["flow_idle", "s"], ["escalate", "windows"], ["hh_mult", "x"],
    ].map(([k, unit]) => {
      const dirty = String(data[k]) !== String(runCfg[k]);
      return `<tr class="${dirty ? "row-modified" : ""}">
        <td>${esc(configLabels[k] || k)}</td>
        <td class="num">${esc(fmtNum(data[k] || 0))} ${esc(unit)}</td>
        <td class="num">${dirty ? `<span class="c-warn mono">was ${esc(fmtNum(runCfg[k] || 0))}</span>` : '<span class="mono muted">synced</span>'}</td>
      </tr>`;
    }).join("");

    const scaleRows = [["normal",""],["suspect","warn"],["attack","neg"]].map(([lvl, tone]) => {
      const k = `l3_${lvl}`;
      const val = Number(data[k] || 0);
      const pct = Math.min(100, Math.round(val / 10));
      const dirty = String(data[k]) !== String(runCfg[k]);
      return `<tr class="${dirty ? "row-modified" : ""}">
        <td>${esc(configLabels[k])}</td>
        <td>
          <div class="cap-wrap">
            <div class="cap-nums"><span>${esc(val)} permille</span><span class="muted">${pct}%</span></div>
            <progress class="cap-prog ${tone ? `cap-${tone}` : ""}" max="100" value="${pct}" aria-label="L3 capacity share"></progress>
          </div>
        </td>
        <td class="num">${dirty ? '<span class="c-warn mono">draft</span>' : '<span class="mono muted">synced</span>'}</td>
      </tr>`;
    }).join("");

    const specialRows = Object.keys(bucketNames).filter(k => !k.startsWith("l")).map(k => {
      const dirty = String(data[k]) !== String(runCfg[k]);
      return `<tr class="${dirty ? "row-modified" : ""}">
        <td>${esc(bucketNames[k])}</td>
        <td class="num">${esc(bucketLabel(data[k]))}</td>
        <td class="num">${dirty ? '<span class="c-warn mono">draft</span>' : '<span class="mono muted">synced</span>'}</td>
      </tr>`;
    }).join("");

    viewHtml = `
      <div class="grid-2">
        <section class="card">
          <div class="card-head">
            <div><h2 class="card-title">Global timing & escalation</h2><div class="card-sub">Detection windows, block backoff TTLs, and heavy-hitter multipliers</div></div>
            <button type="button" class="btn btn-sec btn-sm" data-action="edit-timers" ${blocked ? "disabled" : ""}>Edit</button>
          </div>
          <div class="table-wrap"><table class="policy-table">
            <thead><tr><th>Parameter</th><th class="num">Value</th><th class="num">Status</th></tr></thead>
            <tbody>${timerRows}</tbody>
          </table></div>
        </section>
        <div>
          <section class="card">
            <div class="card-head">
              <div><h2 class="card-title">L3 attack capacity scaling</h2><div class="card-sub">Dynamic L3 new-traffic budget throttle by threat state</div></div>
              <button type="button" class="btn btn-sec btn-sm" data-action="edit-scaling" ${blocked ? "disabled" : ""}>Edit</button>
            </div>
            <div class="table-wrap"><table class="policy-table">
              <thead><tr><th>State</th><th>L3 share</th><th class="num">Status</th></tr></thead>
              <tbody>${scaleRows}</tbody>
            </table></div>
          </section>
          <section class="card">
            <div class="card-head">
              <div><h2 class="card-title">Special traffic GCRA buckets</h2><div class="card-sub">Dedicated policers for ARP, DNS responses, ICMP errors, and SYN challenges</div></div>
              <button type="button" class="btn btn-sec btn-sm" data-action="edit-special-buckets" ${blocked ? "disabled" : ""}>Edit</button>
            </div>
            <div class="table-wrap"><table class="policy-table">
              <thead><tr><th>Bucket</th><th class="num">Rate & burst</th><th class="num">Status</th></tr></thead>
              <tbody>${specialRows}</tbody>
            </table></div>
          </section>
        </div>
      </div>`;
  }

  document.getElementById("page-content").innerHTML = `
    <div class="page-enter">
      <div class="page-head">
        <div>
          <h1 class="page-title">DDoS policy</h1>
          <p class="page-sub">Edit the candidate policy — changes take effect when applied in Commit</p>
        </div>
        <div class="row">
          <button type="button" class="btn btn-sec" data-action="validate">Validate</button>
          <button type="button" class="btn ${diffCount > 0 ? "btn-pri" : "btn-sec"}" data-action="open-diff-drawer">
            ${diffCount > 0 ? `Review changes (${diffCount})` : "Review changes"}
          </button>
        </div>
      </div>
      ${blocked ? '<div class="notice" role="alert"><span class="sdot sdot-warn"></span><span>A policy trial is active. Confirm or roll back in Commit before editing policies.</span><span class="spacer"></span><button type="button" class="btn btn-pri btn-sm" data-action="nav" data-page="commit">Open Commit</button></div>' : ""}
      ${controlBarHtml}
      <div class="view-tabs" role="tablist" aria-label="DDoS policy sections">
        ${views.map(([view, label]) => `<button type="button" class="view-tab" role="tab" id="policy-tab-${view}"
          data-action="policy-view" data-view="${view}" aria-controls="policy-panel"
          aria-selected="${view === activeView}" tabindex="${view === activeView ? 0 : -1}">${label}</button>`).join("")}
      </div>
      <div id="policy-panel" role="tabpanel" aria-labelledby="policy-tab-${activeView}">${viewHtml}</div>
    </div>`;

  document.querySelector(".view-tabs").addEventListener("keydown", event => {
    const tabs = Array.from(event.currentTarget.querySelectorAll('[role="tab"]'));
    const index = tabs.indexOf(event.target);
    if(index < 0) return;
    let next;
    if(event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if(event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
    else if(event.key === "Home") next = 0;
    else if(event.key === "End") next = tabs.length - 1;
    else return;
    event.preventDefault();
    tabs[next].click();
  });
}

export async function canLeaveDraft(){
  const form = document.querySelector('#side-drawer[open] [data-form="drawer-stage"]');
  if(ui.drawerSaving) return false;
  if(!form || !formCommands(form).length) return true;
  return confirmModal("Discard unsaved edits?", "Changes already staged remain in the candidate policy.", "Discard edits");
}


pages.services = async function(gen, signal){
  ui.policyView = "services";
  return pages.config(gen, signal);
};


export function serviceKey(s){ return `${s.ip}:${s.port}/${s.proto}`; }

export function diffCategory(label){
  if(label.startsWith("Permanent block ·")) return "Permanent blocks";
  if(label.startsWith("UDP service ·")) return "UDP service policies";
  if(/^(ARP|ICMP|TCP|UDP|DNS)\s·/.test(label)) return "Per-protocol DDoS & GCRA profiles";
  if(["Operating mode","Challenge TCP","Unregistered inbound UDP","Block other IPv4 protocols"].includes(label)) return "Enforcement & inspection gates";
  if(/^(Protected|Outside|Inside|Source exception|Reflection)/.test(label)) return "Network zones & exceptions";
  return "Global timing & rate limits";
}

export function changeRows(review){
  const {running, candidate} = review;
  const values = [];
  const display = (key, value) => key === "mode" ? (modeLabels[value] || value)
    : key === "model" ? (MODEL_LABELS[value] || value) : value;
  const add = (label, key, before, after) => {
    if(before !== after) values.push([label, display(key, before), display(key, after)]);
  };
  for(const [key, value] of Object.entries(candidate)){
    if(["ok","revision","generation","parent_revision","tree_id","abi","classes","blocks","flags","flags_parsed"].includes(key) ||
       key.startsWith("allow_") || key.startsWith("refl_")) continue;
    const label = configLabels[key] || bucketNames[key] || key;
    if(key in bucketNames) add(label, key, bucketLabel(running[key]), bucketLabel(value));
    else add(label, key, running[key], value);
  }
  const runAllow = new Set(activeExceptions(running).map(x => x.label));
  const candAllow = new Set(activeExceptions(candidate).map(x => x.label));
  let allowDiffs = 0;
  for(const lbl of new Set([...runAllow, ...candAllow])){
    if(runAllow.has(lbl) !== candAllow.has(lbl)){
      add(`Source exception · ${lbl}`, "", runAllow.has(lbl) ? "Exempt" : "—", candAllow.has(lbl) ? "Exempt" : "—");
      allowDiffs++;
    }
  }
  if(!allowDiffs && Object.keys(candidate).some(k => k.startsWith("allow_") && candidate[k] !== running[k])){
    values.push(["Source exceptions · order", "Original", "Reordered"]);
  }
  const runRefl = new Set(activeReflPorts(running));
  const candRefl = new Set(activeReflPorts(candidate));
  let reflDiffs = 0;
  for(const port of new Set([...runRefl, ...candRefl])){
    if(runRefl.has(port) !== candRefl.has(port)){
      const svc = REFL_SERVICES[port] ? ` (${REFL_SERVICES[port]})` : "";
      add(`Reflection port · UDP ${port}${svc}`, "", runRefl.has(port) ? "Monitored" : "—", candRefl.has(port) ? "Monitored" : "—");
      reflDiffs++;
    }
  }
  if(!reflDiffs && Object.keys(candidate).some(k => k.startsWith("refl_") && String(candidate[k]) !== String(running[k]))){
    values.push(["Reflection ports · order", "Original", "Reordered"]);
  }
  const flags = {challenge:"Challenge TCP", udp_default_drop:"Unregistered inbound UDP", unsupported_drop:"Block other IPv4 protocols"};
  for(const [key,label] of Object.entries(flags)){
    const name = on => on ? "Active" : "Disabled";
    add(label, key, name(running.flags_parsed[key]), name(candidate.flags_parsed[key]));
  }
  for(const c of candidate.classes){
    const old = running.classes.find(r => r.class === c.class) || {};
    const cls = CLASS_LABEL[CLASS_NAMES[Number(c.class)]] || `Class ${c.class}`;
    for(const [key,value] of Object.entries(c)){
      if(key === "class" || key === "l3g" || key === "l4g") continue;
      if(key === "rule"){
        const prev = String(old.rule).split(","), next = value.split(",");
        Object.entries(ruleFields).forEach(([,label],i) => add(`${cls} · ${label}`, key, prev[i], next[i]));
      } else if(["l1v","l1u","l2","l3","l4"].includes(key)){
        const mapKey = ["l3","l4"].includes(key) ? key + "g" : key;
        add(`${cls} · ${bucketNames[key]}`, key, bucketLabel(old[mapKey], key === mapKey ? null : old[key]), bucketLabel(c[mapKey], key === mapKey ? null : value));
      } else {
        add(`${cls} · ${configLabels[key] || key}`, key, old[key], value);
      }
    }
  }
  const oldServices = new Map(review.running_services.map(s => [serviceKey(s), s.role]));
  const nextServices = new Map(review.candidate_services.map(s => [serviceKey(s), s.role]));
  for(const key of new Set([...oldServices.keys(), ...nextServices.keys()]))
    add(`UDP service · ${key}`, "", oldServices.get(key) || "—", nextServices.get(key) || "—");
  const blockLabel = b => `${BLOCK_PROTOCOLS[b.class] || b.class} · ${b.ip === "any" ? "any source" : b.ip} → ${b.dst}` +
    (b.class === "icmp-echo" ? "" : b.ports === "any" ? " · any port" : ` · ports ${b.ports}`);
  const oldBlocks = new Set((running.blocks || []).map(blockLabel));
  const newBlocks = new Set((candidate.blocks || []).map(blockLabel));
  for(const key of new Set([...oldBlocks, ...newBlocks]))
    add(`Permanent block · ${key}`, "", oldBlocks.has(key) ? "Drop" : "—", newBlocks.has(key) ? "Drop" : "—");
  return values;
}


ui.canLeaveDraft = canLeaveDraft;
ui.updatePolicyLiveCells = updatePolicyLiveCells;
ui.computeDiffCount = r => changeRows(r).length;
